package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
)

func TestDeviceBoostLifecycle(t *testing.T) {
	s := fixture(t)
	ctx := context.Background()
	var applied [][]byte
	reject := false
	s.Controller = controllerFunc(func(_ context.Context, sha string, data []byte) error {
		if sha != s.Manifest()["commit_sha"] {
			t.Fatal("wrong generation")
		}
		applied = append(applied, data)
		if reject {
			return os.ErrInvalid
		}
		return nil
	})
	mux := http.NewServeMux()
	s.Register(mux)
	center := s.DeviceCenter(devices.New(s.State))
	center.Register(mux)
	subdelivery.Register(mux, s.State, http.NotFoundHandler())
	request := func(status int, method, path, body string) api.M {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		var out api.M
		if w.Code != status || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%s %d %s", path, w.Code, w.Body)
		}
		return out
	}
	if r := s.Auto(ctx, "initial"); r["gateway_synced"] != true {
		t.Fatal(r)
	}
	draft, _ := s.ReadPolicy()
	original := s.Manifest()["commit_sha"]
	const endpoint = "/api/devices/boosts"
	const create = `{"source_ip":"192.168.1.50","duration_minutes":60,"target_outbound":"🎯 全球直连","note":"  test  "}`
	created := request(200, "POST", endpoint, create)
	boost := api.Obj(created["boost"])
	path := endpoint + "/" + api.S(boost, "id")
	if len(applied) != 2 || !bytes.Contains(applied[1], []byte("192.168.1.50/32")) || boost["note"] != "test" {
		t.Fatal(created)
	}
	file := filepath.Join(s.SecretsDir, "device_boosts.json")
	if st, e := os.Stat(file); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("boost state permissions")
	}
	check := func() {
		t.Helper()
		status := request(200, "GET", "/api/status", "")
		diff := request(200, "GET", "/api/publish/diff", "")
		if status["dirty"] != false || status["gateway_synced"] != true || api.Obj(diff["diff"])["has_changes"] != false {
			t.Fatal("status or diff changed", diff)
		}
		if p := s.run(ctx, api.M{"check_remote": false}, false, false, discard); p["no_changes"] != true {
			t.Fatal(p)
		}
	}
	check()
	tokens, _ := s.LoadTokens()
	for _, target := range []string{"singbox", "clash", "surge"} {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/sub?target="+target+"&token="+api.S(api.Obj(api.Arr(tokens["tokens"])[0]), "token"), nil))
		if w.Code != 200 || strings.Contains(w.Body.String(), "192.168.1.50") != (target == "singbox") {
			t.Fatal("subscription", target, w.Code)
		}
	}
	updated := request(200, "PATCH", path, `{"extend_minutes":60,"note":"new"}`)
	if len(applied) != 2 || api.Obj(updated["boost"])["expires_at"] == boost["expires_at"] {
		t.Fatal("extension reloaded")
	}
	if err := s.WritePolicy(append(draft, []byte("\n# draft\n")...)); err != nil {
		t.Fatal(err)
	}
	request(200, "PATCH", path, `{"target_outbound":"🚀 默认代理"}`)
	if len(applied) != 3 || original != s.Manifest()["commit_sha"] || !bytes.Contains(applied[2], []byte("192.168.1.50/32")) {
		t.Fatal("target update")
	}
	if body, _ := s.ReadPolicy(); !bytes.HasSuffix(body, []byte("# draft\n")) {
		t.Fatal("draft overwritten")
	}
	if r := s.Auto(ctx, "normal"); r["gateway_synced"] != true || len(applied) != 4 || !bytes.Contains(applied[3], []byte("192.168.1.50/32")) {
		t.Fatal("publish lost boost", r)
	}
	check()
	before, _ := os.ReadFile(file)
	reject = true
	request(502, "DELETE", path, "")
	request(502, "POST", endpoint, create)
	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Fatal("rollback failed")
	}
	reject = false
	request(200, "DELETE", path, "")
	if len(applied) != 7 || !bytes.Equal(applied[6], subdelivery.Verified(s.State, s.Manifest(), "singbox")) {
		t.Fatal("revert")
	}
	check()
	request(200, "POST", endpoint, create)
	res := request(200, "POST", endpoint, strings.Replace(create, ".50\"", ".50/32\"", 1))
	if len(api.Arr(res["boosts"])) != 1 {
		t.Fatal("upsert duplicated")
	}
	list := api.Arr(res["boosts"])
	api.Obj(list[0])["expires_at"] = time.Now().Add(-time.Minute)
	if err := store.WriteJSON(file, list); err != nil {
		t.Fatal(err)
	}
	reject = true
	if center.Expire(ctx) == nil {
		t.Fatal("expected retry")
	}
	reject = false
	if err := center.Expire(ctx); err != nil {
		t.Fatal(err)
	}
	if err := center.Expire(ctx); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(file); strings.TrimSpace(string(raw)) != "[]" || len(applied) != 11 || bytes.Contains(applied[10], []byte("192.168.1.50")) {
		t.Fatal("expiry not idempotent")
	}
}

func TestDeviceBoostPendingDeleteAndClientOnly(t *testing.T) {
	s := fixture(t)
	mux := http.NewServeMux()
	s.Register(mux)
	center := s.DeviceCenter(devices.New(s.State))
	center.Register(mux)
	subdelivery.Register(mux, s.State, http.NotFoundHandler())
	ctx := context.Background()
	var applied [][]byte
	reject := false
	s.Controller = controllerFunc(func(_ context.Context, _ string, data []byte) error {
		applied = append(applied, data)
		if reject {
			return os.ErrInvalid
		}
		return nil
	})
	if res := s.Auto(ctx, "initial"); res["gateway_synced"] != true {
		t.Fatal(res)
	}
	request := func(method, path string, want int) string {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != want {
			t.Fatalf("%s got %d: %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	file := filepath.Join(s.SecretsDir, "device_boosts.json")
	boost := devices.DeviceBoost{ID: "boost_pending", SourceIP: "192.168.1.50/32", DisplayIP: "192.168.1.50", Target: "🎯 全球直连", Expires: time.Now().Add(-time.Minute)}
	save := func() {
		t.Helper()
		if err := store.WriteJSON(file, []devices.DeviceBoost{boost}); err != nil {
			t.Fatal(err)
		}
	}
	cleared := func() {
		t.Helper()
		if raw, err := os.ReadFile(file); err != nil || strings.TrimSpace(string(raw)) != "[]" {
			t.Fatal("boost still persisted", err)
		}
	}
	save()
	path := "/api/devices/boosts/" + boost.ID
	request("PATCH", path, 404)
	reject = true
	if center.Expire(ctx) == nil {
		t.Fatal("expiry should remain pending")
	}
	request("DELETE", path, 502)
	reject = false
	request("DELETE", path, 200)
	if len(applied) != 4 || !bytes.Equal(applied[3], applied[0]) {
		t.Fatal("pending delete did not restore the gateway")
	}
	cleared()
	request("DELETE", path, 404)

	boost.Expires = time.Now().Add(time.Hour)
	boost.Target = "removed group"
	save()
	if err := s.Settings.SavePanelData(api.M{"deployment_mode": "client_only", "gateway_driver": "legacy_ssh"}); err != nil {
		t.Fatal(err)
	}
	s.Controller = nil
	draft, err := s.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WritePolicy(append(draft, []byte("\n# client only\n")...)); err != nil {
		t.Fatal(err)
	}
	if res := s.Auto(ctx, "client only"); res["applied"] != true {
		t.Fatal(res)
	}
	tokens, _ := s.LoadTokens()
	token := api.S(api.Obj(api.Arr(tokens["tokens"])[0]), "token")
	if raw := request("GET", "/sub?target=singbox&token="+token, 200); raw != string(subdelivery.Verified(s.State, s.Manifest(), "singbox")) {
		t.Fatal("gateway overlay leaked into client delivery")
	}
	center.Gateway = func() devices.Gateway { t.Fatal("client-only cleanup contacted gateway"); return devices.Gateway{} }
	request("DELETE", path, 200)
	cleared()
}
