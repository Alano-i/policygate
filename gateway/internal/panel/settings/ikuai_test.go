package settings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

func TestIkuaiSettingsLifecycleAndSecurity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/Action/login" {
			http.SetCookie(w, &http.Cookie{Name: "sess_key", Value: "ok", Path: "/"})
			fmt.Fprint(w, `{"code":0,"results":{}}`)
			return
		}
		if r.URL.Path == "/Action/call" {
			fmt.Fprint(w, `{"code":0,"results":{"total":1,"data":[{"ip_addr":"192.0.2.8","mac":"aa:bb:cc:dd:ee:88","comment":"测试设备"}]}}`)
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ikPath := filepath.Join(st.SecretsDir, "ikuai.env")
	cfg := config.Settings{
		DataDir:      st.DataDir,
		SecretsDir:   st.SecretsDir,
		UnifiEnvPath: filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath: ikPath,
		AGHEnvPath:   filepath.Join(st.SecretsDir, "agh.env"),
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	svc := &Service{Manager: &gwdriver.Manager{State: state}, Devices: reg}

	mux := http.NewServeMux()
	svc.Register(mux)

	doReq := func(method, path string, body any) (*httptest.ResponseRecorder, api.M) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. 初始未配置
	rec, view := doReq("GET", "/api/settings/ikuai", nil)
	if rec.Code != 200 || view["configured"] != false {
		t.Fatalf("unexpected initial view: code=%d body=%+v", rec.Code, view)
	}

	// 2. 保存配置并检查 0600 权限与不回显密码
	const secretPass = "IkuaiSecret!2026"
	rec, view = doReq("PUT", "/api/settings/ikuai", api.M{
		"url":        srv.URL,
		"username":   "admin",
		"password":   secretPass,
		"verify_ssl": false,
	})
	if rec.Code != 200 || view["configured"] != true || view["has_password"] != true {
		t.Fatalf("save failed: code=%d body=%+v", rec.Code, view)
	}
	if strings.Contains(rec.Body.String(), secretPass) {
		t.Fatal("password leaked in PUT response")
	}
	fi, err := os.Stat(ikPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 ikuai.env, err=%v mode=%v", err, fi.Mode())
	}

	// 3. 验证全局 CollectSecrets 会脱敏 ikuai.env 密码
	redact := cfg.CollectSecrets()
	if got := redact("error with " + secretPass); strings.Contains(got, secretPass) {
		t.Fatalf("redactor failed to mask ikuai password: %q", got)
	}

	// 4. 复用已保存密码测试当前地址应当成功
	rec, testRes := doReq("POST", "/api/settings/ikuai/test", api.M{
		"url":                srv.URL,
		"username":           "admin",
		"use_saved_password": true,
	})
	if rec.Code != 200 || testRes["ok"] != true || api.Int(testRes["device_count"]) != 1 {
		t.Fatalf("test with saved password failed: code=%d body=%+v", rec.Code, testRes)
	}

	// 5. 更换新地址时禁止复用已保存密码（防 SSRF 凭据外泄）
	rec, _ = doReq("POST", "/api/settings/ikuai/test", api.M{
		"url":                "http://198.51.100.99",
		"username":           "admin",
		"use_saved_password": true,
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 when probing new host with saved password, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. Features 报告 ikuai_configured=true
	if svc.Features()["ikuai_configured"] != true {
		t.Fatalf("expected ikuai_configured=true in Features")
	}

	// 7. 删除配置并清除缓存（且在环境变量存在时仍应彻底抑制复活）
	t.Setenv("IKUAI_HOST", srv.URL)
	t.Setenv("IKUAI_USERNAME", "envuser")
	t.Setenv("IKUAI_PASSWORD", "envpass")
	rec, delRes := doReq("DELETE", "/api/settings/ikuai", nil)
	if rec.Code != 200 || delRes["ok"] != true || delRes["deleted"] != true || delRes["configured"] != false {
		t.Fatalf("delete failed: code=%d body=%+v", rec.Code, delRes)
	}
	rec, view = doReq("GET", "/api/settings/ikuai", nil)
	if rec.Code != 200 || view["configured"] != false {
		t.Fatalf("env-backed config resurrected after DELETE: %+v", view)
	}
}
