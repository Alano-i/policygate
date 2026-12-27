package remoteaccess

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

type fakeGatewayState struct {
	mu              sync.Mutex
	gen             string
	activeSHA       string
	applyCtxErr     error
	statusCallsPost int
	statusCtxErr    error
	onValidate      func()
	onPreStatus     func()
	onApply         func()
	applyBody       M
	applied         bool
	applyCalls      atomic.Int32
}

func udsService(t *testing.T, st *fakeGatewayState) (*Service, string) {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "pg-ra-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "g.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/remote-access/status", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		applied := st.applied
		onPreStatus := st.onPreStatus
		if applied {
			st.statusCallsPost++
			st.statusCtxErr = r.Context().Err()
		}
		resp := M{
			"ok":                              true,
			"ready":                           true,
			"singbox_running":                 true,
			"apply_in_progress":               false,
			"managed_remote_access_supported": true,
			"generation":                      st.gen,
			"active_sha256":                   st.activeSHA,
		}
		st.mu.Unlock()
		if !applied && onPreStatus != nil {
			onPreStatus()
		}
		json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("POST /v1/validate", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		onValidate := st.onValidate
		st.mu.Unlock()
		if onValidate != nil {
			onValidate()
		}
		json.NewEncoder(w).Encode(M{"ok": true})
	})
	mux.HandleFunc("POST /v1/apply", func(w http.ResponseWriter, r *http.Request) {
		st.applyCalls.Add(1)
		var body M
		_ = json.NewDecoder(r.Body).Decode(&body)
		sha := digest([]byte(str(body, "config_json")))
		gen := str(body, "generation")
		st.mu.Lock()
		onApply := st.onApply
		st.mu.Unlock()
		if onApply != nil {
			onApply()
		}
		st.mu.Lock()
		st.applyCtxErr = r.Context().Err()
		st.gen = gen
		st.activeSHA = sha
		st.applyBody = body
		st.applied = true
		st.mu.Unlock()
		json.NewEncoder(w).Encode(M{"ok": true, "applied": true, "generation": gen, "active_sha256": sha})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close(); _ = ln.Close() })

	ps, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    ps.DataDir,
		SecretsDir: ps.SecretsDir,
		AdminToken: "fixture-admin",
		Runtime: config.Runtime{
			GatewayDriver:    "native_agent",
			DeploymentMode:   "side_router",
			GatewayCtlSocket: sock,
			GatewayCtlToken:  "fixture-ctl",
		},
	}
	state := &api.State{PolicyStore: ps, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, ps)}
	a, err := New(state, &gwdriver.Manager{State: state})
	if err != nil {
		t.Fatal(err)
	}
	a.Install = func(i, idx, sync M) (M, error) {
		m := M{
			"commit_sha":         "abcdef1234567890",
			"short_sha":          "abcdef1",
			"private_generation": idx["generation"],
			"artifact_storage":   "private",
			"gateway_sync":       sync,
		}
		if err := store.WriteJSON(filepath.Join(ps.DataDir, "live/manifest.json"), m); err != nil {
			return nil, err
		}
		return m, nil
	}
	a.SaveSync = func(m M) error {
		return store.WriteJSON(filepath.Join(ps.DataDir, "live/manifest.json"), m)
	}
	return a, sock
}

func seedPrivateGeneration(t *testing.T, a *Service) (string, string, M) {
	t.Helper()
	return seedPrivateArtifact(t, a, `{"outbounds":[{"tag":"direct","type":"direct"}],"route":{}}`)
}

func seedPrivateArtifact(t *testing.T, a *Service, raw string) (string, string, M) {
	t.Helper()
	cfg := defaults()
	cfg["enabled"] = false
	gen := generation()
	plan := &Plan{Config: cfg, scope: map[string][]M{}}
	if err := a.stage(gen, plan, map[string]string{"singbox": raw, "clash": "proxies: []", "surge": "[General]"}); err != nil {
		t.Fatal(err)
	}
	sha := digest([]byte(raw))
	if err := a.save("draft", cfg); err != nil {
		t.Fatal(err)
	}
	if err := a.save("active", M{
		"config":             cfg,
		"active_generation":  gen,
		"active_sha256":      sha,
		"migrated":           true,
		"ever_enabled":       true,
		"emergency_disabled": false,
	}); err != nil {
		t.Fatal(err)
	}
	return gen, sha, cfg
}

func TestPublishDetachesContextAfterBegin(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := &fakeGatewayState{onApply: cancel}
	a, _ := udsService(t, gw)
	_, _, cfg := seedPrivateGeneration(t, a)
	raw := `{"outbounds":[{"tag":"direct","type":"direct"}],"route":{}}`
	plan, err := a.Prepare(context.Background(), false, defaults())
	if err != nil {
		t.Fatal(err)
	}
	i := M{
		"policy_yaml":       "final: DIRECT\n",
		"rules_json":        M{},
		"commit_message":    "test detached publish",
		"nodes_fingerprint": "fp",
		"singbox_compat":    M{},
		"target_kernel":     M{},
		"degradations":      []any{},
	}
	rendered := map[string]string{"singbox": raw, "clash": "proxies: []", "surge": "[General]"}
	m, err := a.Publish(ctx, plan, i, rendered)
	if err != nil {
		t.Fatalf("Publish failed after client cancel: %v (cfg=%v)", err, cfg)
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if gw.applyCtxErr != nil || gw.statusCtxErr != nil || gw.statusCallsPost < 1 {
		t.Fatalf("expected detached apply+status calls: applyErr=%v statusErr=%v calls=%d", gw.applyCtxErr, gw.statusCtxErr, gw.statusCallsPost)
	}
	if got := str(a.load("intent"), "status"); got != "committed" {
		t.Fatalf("expected committed intent, got %q", got)
	}
	if str(m, "private_generation") != str(a.load("intent"), "generation") {
		t.Fatalf("manifest mismatch: %v", m)
	}
}

func TestReapplyLegacyPrivateFallback(t *testing.T) {
	gw := &fakeGatewayState{}
	a, _ := udsService(t, gw)
	gen, sha, _ := seedPrivateArtifact(t, a, `{"outbounds":[{"type":"selector","tag":"Live","outbounds":["A","B"]},{"type":"direct","tag":"A"},{"type":"direct","tag":"B"}],"route":{}}`)
	gw.gen, gw.activeSHA = gen, sha
	m := M{"commit_sha": "abcdef1234567890", "private_generation": gen, "artifact_storage": "private", "singbox_compat": M{}}
	if err := store.WriteJSON(filepath.Join(a.DataDir, "live/manifest.json"), m); err != nil {
		t.Fatal(err)
	}
	rules := M{"regions": []M{{"id": "Live", "type": "fallback", "interval": "45s"}}}
	if err := store.WriteJSON(filepath.Join(a.DataDir, "live/rules.json"), rules); err != nil {
		t.Fatal(err)
	}
	if err := a.WritePolicy([]byte("regions:\n  list:\n    - name: Draft\n      type: fallback\n      interval: 90s\n")); err != nil {
		t.Fatal(err)
	}
	if _, fail := a.Reapply(context.Background(), m, defaults()); fail != nil {
		t.Fatal(fail)
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	spec := obj(gw.applyBody["fallback_spec"])
	groups, _ := spec["groups"].([]any)
	if len(groups) != 1 {
		t.Fatalf("expected one published fallback group, got %d", len(groups))
	}
	group := obj(groups[0])
	if group["tag"] != "Live" || num(group["interval_sec"]) != 45 || group["url"] != fallbackspec.DefaultProbeURL {
		t.Fatalf("unexpected fallback group: %v", group)
	}
	config, _ := gw.applyBody["config_json"].(string)
	if config == "" || spec["config_sha256"] != fallbackspec.ConfigDigest([]byte(config)) {
		t.Fatal("fallback spec must bind the final apply config")
	}
}

func TestReapplyDetachesContextAfterPre(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gw := &fakeGatewayState{onApply: cancel}
	a, _ := udsService(t, gw)
	gen, sha, _ := seedPrivateGeneration(t, a)
	gw.gen = gen
	gw.activeSHA = sha
	m := M{
		"commit_sha":         "abcdef1234567890",
		"short_sha":          "abcdef1",
		"private_generation": gen,
		"artifact_storage":   "private",
		"singbox_compat":     M{},
	}
	if err := store.WriteJSON(filepath.Join(a.DataDir, "live/manifest.json"), m); err != nil {
		t.Fatal(err)
	}
	syncRes, fail := a.Reapply(ctx, m, defaults())
	if fail != nil {
		t.Fatalf("Reapply failed after client cancel: %v", fail)
	}
	if syncRes["ok"] != true {
		t.Fatalf("expected sync ok, got %v", syncRes)
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if gw.applyCtxErr != nil || gw.statusCtxErr != nil || gw.statusCallsPost < 1 {
		t.Fatalf("expected detached apply+status in reapply: applyErr=%v statusErr=%v calls=%d", gw.applyCtxErr, gw.statusCtxErr, gw.statusCallsPost)
	}
}

func TestReconcileConvergesUncertainIntentAndPrepare(t *testing.T) {
	gw := &fakeGatewayState{}
	a, _ := udsService(t, gw)
	gen, sha, cfg := seedPrivateGeneration(t, a)
	gw.gen = gen
	gw.activeSHA = sha

	intent := M{
		"intent_id":               "intent-test-1",
		"status":                  "uncertain",
		"generation":              gen,
		"candidate_sha256":        sha,
		"gateway_sha256":          sha,
		"base_revocation_version": 0,
		"candidate_config":        cfg,
		"policy_yaml":             "final: DIRECT\n",
		"rules_json":              M{},
		"commit_message":          "recover test",
		"nodes_fingerprint":       "fp",
		"singbox_compat":          M{},
		"target_kernel":           M{},
		"degradations":            []any{},
		"created_at":              now(),
		"updated_at":              now(),
	}
	if err := a.save("intent", intent); err != nil {
		t.Fatal(err)
	}
	if err := a.save("active", M{"config": cfg, "migrated": true, "ever_enabled": true, "emergency_disabled": false}); err != nil {
		t.Fatal(err)
	}

	// Prepare must call Reconcile first and converge instead of failing RA_PUBLISH_UNCERTAIN_LOCKED.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	plan, err := a.Prepare(canceledCtx, true, defaults())
	if err != nil {
		t.Fatalf("expected Prepare to heal uncertain intent, got %v", err)
	}
	if plan == nil {
		t.Fatal("expected non-nil plan for private isolation")
	}
	if got := str(a.load("intent"), "status"); got != "committed" {
		t.Fatalf("expected intent status committed, got %q", got)
	}
	if got := str(a.load("active"), "active_generation"); got != gen {
		t.Fatalf("expected active_generation %q, got %q", gen, got)
	}
	if got := str(a.Manifest(), "private_generation"); got != gen {
		t.Fatalf("expected manifest private_generation %q, got %q", gen, got)
	}
}

func TestReconcileSkipsCASWhenClean(t *testing.T) {
	gw := &fakeGatewayState{}
	a, _ := udsService(t, gw)
	if err := a.save("intent", M{"status": "committed"}); err != nil {
		t.Fatal(err)
	}

	// Hold publishing flag directly: clean Reconcile must not interfere,
	// and conversely concurrent Reconcile calls must never block Publish CAS.
	var wg sync.WaitGroup
	var failedCAS atomic.Bool
	stop := make(chan struct{})
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					a.Reconcile(context.Background())
				}
			}
		}()
	}
	for range 2000 {
		if !a.publishing.CompareAndSwap(false, true) {
			failedCAS.Store(true)
			break
		}
		a.publishing.Store(false)
	}
	close(stop)
	wg.Wait()
	if failedCAS.Load() {
		t.Fatal("clean Reconcile contended on publishing CAS flag")
	}
}

func TestReapplyHealsUncertainIntentBeforeCAS(t *testing.T) {
	gw := &fakeGatewayState{}
	a, _ := udsService(t, gw)
	gen, sha, cfg := seedPrivateGeneration(t, a)
	gw.gen = gen
	gw.activeSHA = sha

	m := M{
		"commit_sha":         "abcdef1234567890",
		"short_sha":          "abcdef1",
		"private_generation": gen,
		"artifact_storage":   "private",
		"singbox_compat":     M{},
	}
	if err := store.WriteJSON(filepath.Join(a.DataDir, "live/manifest.json"), m); err != nil {
		t.Fatal(err)
	}
	if err := a.save("intent", M{
		"intent_id":                   "intent-uncertain-1",
		"status":                      "uncertain",
		"generation":                  generation(),
		"candidate_sha256":            "deadbeef",
		"gateway_sha256":              "deadbeef",
		"gateway_previous_generation": gen,
		"gateway_previous_sha256":     sha,
		"gateway_first_managed":       false,
		"base_revocation_version":     0,
		"candidate_config":            cfg,
		"created_at":                  now(),
		"updated_at":                  now(),
	}); err != nil {
		t.Fatal(err)
	}

	syncRes, fail := a.Reapply(context.Background(), m, defaults())
	if fail != nil {
		t.Fatalf("expected Reapply to heal uncertain intent before CAS, got %v", fail)
	}
	if syncRes["ok"] != true || gw.applyCalls.Load() != 1 {
		t.Fatalf("expected successful single apply, got sync=%v calls=%d", syncRes, gw.applyCalls.Load())
	}
	if got := str(a.load("intent"), "status"); got != "aborted" {
		t.Fatalf("expected healed intent status aborted, got %q", got)
	}
}

func TestReapplyCancelsBeforeApply(t *testing.T) {
	t.Run("during_validate", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		gw := &fakeGatewayState{onValidate: cancel}
		a, _ := udsService(t, gw)
		gen, sha, _ := seedPrivateGeneration(t, a)
		gw.gen = gen
		gw.activeSHA = sha
		m := M{
			"commit_sha":         "abcdef1234567890",
			"short_sha":          "abcdef1",
			"private_generation": gen,
			"artifact_storage":   "private",
			"singbox_compat":     M{},
		}
		if err := store.WriteJSON(filepath.Join(a.DataDir, "live/manifest.json"), m); err != nil {
			t.Fatal(err)
		}
		_, fail := a.Reapply(ctx, m, defaults())
		if fail == nil || fail.Status != 409 || gw.applyCalls.Load() != 0 {
			t.Fatalf("expected 409 without apply, got fail=%v calls=%d", fail, gw.applyCalls.Load())
		}
	})

	t.Run("after_pre_status", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var validated atomic.Bool
		gw := &fakeGatewayState{
			onValidate: func() { validated.Store(true) },
			onPreStatus: func() {
				if validated.Load() {
					cancel()
				}
			},
		}
		a, _ := udsService(t, gw)
		gen, sha, _ := seedPrivateGeneration(t, a)
		gw.gen = gen
		gw.activeSHA = sha
		m := M{
			"commit_sha":         "abcdef1234567890",
			"short_sha":          "abcdef1",
			"private_generation": gen,
			"artifact_storage":   "private",
			"singbox_compat":     M{},
		}
		if err := store.WriteJSON(filepath.Join(a.DataDir, "live/manifest.json"), m); err != nil {
			t.Fatal(err)
		}
		_, fail := a.Reapply(ctx, m, defaults())
		if fail == nil || fail.Status != 409 || gw.applyCalls.Load() != 0 {
			t.Fatalf("expected 409 without apply after pre-status cancel, got fail=%v calls=%d", fail, gw.applyCalls.Load())
		}
	})
}
