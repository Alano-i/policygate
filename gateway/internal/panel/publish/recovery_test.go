package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
)

type validatorFunc func(context.Context, []byte) error

func (f validatorFunc) Validate(ctx context.Context, data []byte) error {
	return f(ctx, data)
}

type stubRemoteHook struct {
	prepareFn   func(context.Context, bool, api.M) (*remoteaccess.Plan, error)
	reconcileFn func(context.Context)
	reapplyFn   func(context.Context, api.M, api.M) (api.M, *api.Failure)
}

func (h *stubRemoteHook) Prepare(ctx context.Context, active bool, policy api.M) (*remoteaccess.Plan, error) {
	if h.prepareFn != nil {
		return h.prepareFn(ctx, active, policy)
	}
	return nil, nil
}

func (h *stubRemoteHook) Publish(context.Context, *remoteaccess.Plan, api.M, map[string]string) (api.M, error) {
	return nil, nil
}

func (h *stubRemoteHook) DraftChanged() bool { return false }

func (h *stubRemoteHook) Reconcile(ctx context.Context) {
	if h.reconcileFn != nil {
		h.reconcileFn(ctx)
	}
}

func (h *stubRemoteHook) Reapply(ctx context.Context, m, policy api.M) (api.M, *api.Failure) {
	if h.reapplyFn != nil {
		return h.reapplyFn(ctx, m, policy)
	}
	return nil, nil
}

func TestApplyDetachesContextOnReload(t *testing.T) {
	s := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var applyErr error
	var applyCalled atomic.Bool
	s.Controller = controllerFunc(func(callCtx context.Context, sha string, data []byte) error {
		applyCalled.Store(true)
		cancel()
		applyErr = callCtx.Err()
		if sha == "" || len(data) == 0 {
			t.Error("empty apply payload")
		}
		return nil
	})

	mux := http.NewServeMux()
	s.Register(mux)
	req := httptest.NewRequest("POST", "/api/publish/apply", bytes.NewBufferString(`{"check_remote":false,"reload_momo":true}`)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if !applyCalled.Load() {
		t.Fatalf("controller Apply was not invoked: status=%d body=%s", w.Code, w.Body.String())
	}
	if applyErr != nil {
		t.Fatalf("controller Apply context was canceled: %v", applyErr)
	}
	m := s.Manifest()
	if m == nil || api.Obj(m["gateway_sync"])["ok"] != true {
		t.Fatalf("expected committed manifest with gateway_sync ok, got %v", m)
	}
	rows, err := s.ListHistory(10)
	if err != nil || len(rows) == 0 || rows[0].SHA != api.S(m, "commit_sha") {
		t.Fatalf("history missing committed sha: rows=%v err=%v", rows, err)
	}
}

func TestApplyCancelsBeforeStep5(t *testing.T) {
	s := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var applyCalled atomic.Bool
	s.Controller = controllerFunc(func(context.Context, string, []byte) error {
		applyCalled.Store(true)
		return nil
	})
	s.Remote = &stubRemoteHook{
		prepareFn: func(context.Context, bool, api.M) (*remoteaccess.Plan, error) {
			cancel()
			return nil, nil
		},
	}

	res := s.run(ctx, api.M{"check_remote": false, "reload_momo": true}, true, true, discard)
	if applyCalled.Load() {
		t.Fatal("controller Apply must not run after pre-step-5 cancellation")
	}
	if res["applied"] != false || s.Manifest() != nil {
		t.Fatalf("expected aborted publish with no live manifest, got %v", res)
	}
	if got := strings.Join(api.Strings(res["errors"]), ","); !strings.Contains(got, "请求已取消") {
		t.Fatalf("expected cancellation error, got %q", got)
	}
}

func TestReapplyDetachesContext(t *testing.T) {
	s := fixture(t)
	if res := s.Auto(context.Background(), "initial"); res["applied"] != true {
		t.Fatalf("seed publish failed: %v", res["errors"])
	}
	sha := api.S(s.Manifest(), "commit_sha")

	// Cancel during pre-check validation: must abort before reload.
	valCtx, valCancel := context.WithCancel(context.Background())
	var applyCalled atomic.Bool
	s.Validator = validatorFunc(func(callCtx context.Context, _ []byte) error {
		valCancel()
		return callCtx.Err()
	})
	s.Controller = controllerFunc(func(context.Context, string, []byte) error {
		applyCalled.Store(true)
		return nil
	})
	mux := http.NewServeMux()
	s.Register(mux)
	req := httptest.NewRequest("POST", "/api/publish/reapply?sha="+sha, bytes.NewBufferString(`{}`)).WithContext(valCtx)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 409 || applyCalled.Load() {
		t.Fatalf("expected 409 without Apply on canceled validation, got code=%d applied=%v", w.Code, applyCalled.Load())
	}

	// Cancel during Apply: detached commit context must finish and record sync ok.
	appCtx, appCancel := context.WithCancel(context.Background())
	defer appCancel()
	s.Validator = validatorFunc(func(context.Context, []byte) error { return nil })
	var applyErr error
	s.Controller = controllerFunc(func(callCtx context.Context, _ string, _ []byte) error {
		applyCalled.Store(true)
		appCancel()
		applyErr = callCtx.Err()
		return nil
	})
	req = httptest.NewRequest("POST", "/api/publish/reapply?sha="+sha, bytes.NewBufferString(`{}`)).WithContext(appCtx)
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 200 || !applyCalled.Load() || applyErr != nil {
		t.Fatalf("reapply failed after client cancel: code=%d called=%v err=%v body=%s", w.Code, applyCalled.Load(), applyErr, w.Body.String())
	}
	if !s.synced(s.Manifest()) {
		t.Fatalf("expected manifest gateway_sync ok, got %v", s.Manifest()["gateway_sync"])
	}
}

func TestStatusAndDiffReconcileOnlyWhenIdle(t *testing.T) {
	s := fixture(t)
	var calls atomic.Int32
	s.Remote = &stubRemoteHook{
		reconcileFn: func(context.Context) { calls.Add(1) },
	}
	mux := http.NewServeMux()
	s.Register(mux)

	for _, path := range []string{"/api/status", "/api/publish/diff", "/api/features"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s returned %d", path, w.Code)
		}
		if path != "/api/features" {
			var body api.M
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["publish_busy"] != false {
				t.Fatalf("%s expected publish_busy=false, got %s", path, w.Body.String())
			}
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected 3 idle Reconcile calls, got %d", got)
	}

	s.busy.Store(true)
	defer s.busy.Store(false)
	for _, path := range []string{"/api/status", "/api/publish/diff"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s while busy returned %d", path, w.Code)
		}
		var body api.M
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || body["publish_busy"] != true {
			t.Fatalf("%s expected publish_busy=true, got %s", path, w.Body.String())
		}
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("Reconcile must not run while publish busy, got %d", got)
	}
}

func TestPrivateReapplyPreservesCancelableContext(t *testing.T) {
	s := fixture(t)
	s.Config.AdminToken = "fixture-admin"
	if res := s.Auto(context.Background(), "initial"); res["applied"] != true {
		t.Fatalf("seed publish failed: %v", res["errors"])
	}
	sha := api.S(s.Manifest(), "commit_sha")
	if err := os.MkdirAll(filepath.Join(s.SecretsDir, "remote-access"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(s.SecretsDir, "remote-access/active.json"), api.M{"migrated": true}); err != nil {
		t.Fatal(err)
	}
	if !s.PrivateIsolation() {
		t.Fatal("expected private isolation enabled")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var gotErr error
	var called atomic.Bool
	s.Controller = controllerFunc(func(context.Context, string, []byte) error {
		t.Fatal("direct controller Apply must not run in private isolation")
		return nil
	})
	s.Remote = &stubRemoteHook{
		reapplyFn: func(callCtx context.Context, _, _ api.M) (api.M, *api.Failure) {
			called.Store(true)
			cancel()
			gotErr = callCtx.Err()
			return api.M{"ok": true}, nil
		},
	}

	mux := http.NewServeMux()
	s.Register(mux)
	req := httptest.NewRequest("POST", "/api/publish/reapply?sha="+sha, bytes.NewBufferString(`{}`)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if w.Code != 200 || !called.Load() {
		t.Fatalf("expected private reapply hook called with 200, got code=%d called=%v body=%s", w.Code, called.Load(), w.Body.String())
	}
	if !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("expected cancelable request context in Remote.Reapply, got %v", gotErr)
	}
}

func TestStatusPublishBusyAtomicWithManifest(t *testing.T) {
	s := fixture(t)
	if res := s.Auto(context.Background(), "initial"); res["applied"] != true {
		t.Fatalf("seed publish failed: %v", res["errors"])
	}
	const newSHA = "newcommitsha0000000000000000000000000000"
	enteredReconcile := make(chan struct{})
	s.Remote = &stubRemoteHook{
		reconcileFn: func(context.Context) {
			close(enteredReconcile)
		},
	}

	mux := http.NewServeMux()
	s.Register(mux)
	if s.busy.Load() {
		t.Fatal("expected initial publish_busy false")
	}

	s.Live.Lock()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/status", nil))
		done <- w
	}()

	<-enteredReconcile
	s.busy.Store(true)
	defer s.busy.Store(false)
	m := s.Manifest()
	m["commit_sha"] = newSHA
	m["short_sha"] = newSHA[:7]
	m["gateway_sync"] = nil
	if err := store.WriteJSON(filepath.Join(s.DataDir, "live/manifest.json"), m); err != nil {
		s.Live.Unlock()
		t.Fatal(err)
	}
	s.Live.Unlock()

	w := <-done
	if w.Code != 200 {
		t.Fatalf("GET /api/status returned %d: %s", w.Code, w.Body.String())
	}
	var body api.M
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if got := api.S(api.Obj(body["live"]), "commit_sha"); got != newSHA {
		t.Fatalf("expected live commit_sha %q, got %q", newSHA, got)
	}
	if body["publish_busy"] != true {
		t.Fatalf("expected publish_busy=true paired with new commit_sha, got %v", body["publish_busy"])
	}
}
