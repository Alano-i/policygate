package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

func TestRemoteAccessStatusUDSOnlyAndNoSecrets(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	// 1. Unauthenticated over UDS -> 401
	resp, _ := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token on /v1/remote-access/status, got %d", resp.StatusCode)
	}

	// 2. Authenticated over HTTP TCP -> 403 RA_UDS_ONLY
	tcpSrv := httptest.NewServer(srv.Handler(transportHTTP))
	t.Cleanup(tcpSrv.Close)
	req, _ := http.NewRequest(http.MethodGet, tcpSrv.URL+"/v1/remote-access/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	tcpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http request failed: %v", err)
	}
	defer tcpResp.Body.Close()
	var tcpBody map[string]any
	_ = json.NewDecoder(tcpResp.Body).Decode(&tcpBody)
	if tcpResp.StatusCode != http.StatusForbidden || tcpBody["error_code"] != "RA_UDS_ONLY" {
		t.Fatalf("expected 403 RA_UDS_ONLY over HTTP, got (%d): %v", tcpResp.StatusCode, tcpBody)
	}

	// 3. Apply a managed config with a valid cert/key pair and ra-main inbound
	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("-----BEGIN CERTIFICATE-----\nSYNTH\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("-----BEGIN PRIVATE KEY-----\nSYNTH\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	synthSecret := "SYNTH_GO_RA_PASS_778899"
	managedCfg := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-alpha", "password": %q}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, synthSecret, certPath, keyPath)

	sum := sha256.Sum256([]byte(managedCfg))
	expectedSHA := hex.EncodeToString(sum[:])

	resp, applyRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           managedCfg,
		"commit_sha":            "ra:gen-20261214010101-aabbccdd",
		"generation":            "gen-20261214010101-aabbccdd",
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusOK || applyRes["ok"] != true {
		t.Fatalf("managed apply failed (%d): %v", resp.StatusCode, applyRes)
	}
	if applyRes["active_sha256"] != expectedSHA || applyRes["generation"] != "gen-20261214010101-aabbccdd" || applyRes["applied_at"] == "" {
		t.Fatalf("apply response missing generation/sha/applied_at: %v", applyRes)
	}

	// 4. GET /v1/remote-access/status over UDS + Bearer succeeds and never leaks password
	resp, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if resp.StatusCode != http.StatusOK || st["ok"] != true || st["managed_remote_access_supported"] != true {
		t.Fatalf("unexpected remote-access status (%d): %v", resp.StatusCode, st)
	}
	if st["generation"] != "gen-20261214010101-aabbccdd" || st["active_sha256"] != expectedSHA || st["managed_enabled"] != true {
		t.Fatalf("unexpected status metadata: %v", st)
	}
	rawSt, _ := json.Marshal(st)
	if strings.Contains(string(rawSt), synthSecret) {
		t.Fatalf("/v1/remote-access/status leaked secret: %s", string(rawSt))
	}

	// Ensure logs and /v1/info also do not leak secret
	resp, logsBody := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/logs", token, nil)
	rawLogs, _ := json.Marshal(logsBody)
	if strings.Contains(string(rawLogs), synthSecret) {
		t.Fatalf("/v1/logs leaked secret: %s", string(rawLogs))
	}

	// Ensure expected_active_sha256 mismatch returns 409 without touching PID
	pidBefore := sup.CurrentPID()
	resp, clashRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":            managedCfg,
		"expected_active_sha256": strings.Repeat("0", 64),
		"managed_remote_access":  true,
	})
	if resp.StatusCode != http.StatusConflict || clashRes["error_code"] != "RA_EXPECTED_SHA_MISMATCH" {
		t.Fatalf("expected 409 RA_EXPECTED_SHA_MISMATCH, got (%d): %v", resp.StatusCode, clashRes)
	}
	if sup.CurrentPID() != pidBefore {
		t.Fatalf("PID changed on 409 conflict")
	}
}

func TestManagedValidateForcesDisableCertSubstitutionAndPrivateTmp(t *testing.T) {
	srv, _, udsClient, token, _ := startTestEnv(t, true)

	// Config with ra-main inbound referencing nonexistent cert/key MUST fail even if substitute_missing_certs=true or omitted
	raMissingCert := `{
		"inbounds": [{
			"type": "trojan",
			"tag": "ra-main",
			"listen": "192.0.2.10",
			"listen_port": 24443,
			"users": [{"name": "ra-u-1", "password": "SYNTH_CERT_TEST_PASS"}],
			"tls": {"enabled": true, "certificate_path": "/nonexistent/ra/chain.pem", "key_path": "/nonexistent/ra/key.pem"}
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`

	for _, body := range []map[string]any{
		{"config_json": raMissingCert, "substitute_missing_certs": true},
		{"config_json": raMissingCert},
		{"config_json": raMissingCert, "substitute_missing_certs": true, "managed_remote_access": true},
	} {
		resp, valRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, body)
		if resp.StatusCode != http.StatusOK || valRes["ok"] != false || valRes["error_code"] != "RA_CERT_MISSING" {
			t.Fatalf("expected managed missing cert validation failure (RA_CERT_MISSING), got (%d): %v", resp.StatusCode, valRes)
		}
	}

	// Verify private temp root is created under state/tmp with 0700 and left empty after valid check
	validCfg := `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	resp, okRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
		"config_json":           validCfg,
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || okRes["ok"] != true {
		t.Fatalf("expected valid config to pass, got (%d): %v", resp.StatusCode, okRes)
	}
	tmpRoot := srv.cfg.PrivateTempRoot()
	st, err := os.Stat(tmpRoot)
	if err != nil {
		t.Fatalf("expected private temp root %s to exist: %v", tmpRoot, err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("expected private temp root mode 0700, got %#o", st.Mode().Perm())
	}
	entries, err := os.ReadDir(tmpRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected private temp root to be empty after validation, entries=%v err=%v", entries, err)
	}
}

func TestIrreversibleRevocationsAcrossApplyRollbackAutoRollbackAndStartup(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	cfgWithRevoked := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-revoked", "password": "SYNTH_REVOKED_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)

	cfgClean := `{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`

	// 1. Apply v1 with ra-u-revoked
	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgWithRevoked,
		"generation":            "gen-20261214010101-11111111",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply v1 failed (%d): %v", resp.StatusCode, r1)
	}

	// 2. Apply v2 removing ra-u-revoked and persisting revocation
	resp, r2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgClean,
		"generation":            "gen-20261214010102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-revoked"},
	})
	if resp.StatusCode != http.StatusOK || r2["ok"] != true {
		t.Fatalf("apply v2 revocation failed (%d): %v", resp.StatusCode, r2)
	}

	// 3. Replaying v1 containing revoked user MUST fail with 422 RA_REVOKED_USER_REJECTED
	resp, replayRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgWithRevoked,
		"generation":            "gen-20261214010103-33333333",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusUnprocessableEntity || replayRes["error_code"] != "RA_REVOKED_USER_REJECTED" {
		t.Fatalf("expected 422 RA_REVOKED_USER_REJECTED on replay, got (%d): %v", resp.StatusCode, replayRes)
	}

	// 3b. Manual /v1/reload MUST also reject if on-disk config.json was tampered with a revoked user
	if err := atomicWriteFile(srv.cfg.ConfigPath, []byte(cfgWithRevoked), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, relRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/reload", token, nil)
	if resp.StatusCode != http.StatusUnprocessableEntity || relRes["error_code"] != "RA_REVOKED_USER_REJECTED" {
		t.Fatalf("expected 422 RA_REVOKED_USER_REJECTED on reload, got (%d): %v", resp.StatusCode, relRes)
	}
	if err := atomicWriteFile(srv.cfg.ConfigPath, []byte(cfgClean), 0o600); err != nil {
		t.Fatal(err)
	}

	// 4. Manual /v1/rollback MUST refuse to resurrect revoked user if LKG contains it
	if err := atomicWriteFile(srv.cfg.LKGPath(), []byte(cfgWithRevoked), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, rbRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, nil)
	if resp.StatusCode != http.StatusUnprocessableEntity || rbRes["error_code"] != "RA_LKG_CONTAINS_REVOKED_USER" {
		t.Fatalf("expected 422 RA_LKG_CONTAINS_REVOKED_USER on rollback, got (%d): %v", resp.StatusCode, rbRes)
	}
	activeBytes, _ := os.ReadFile(srv.cfg.ConfigPath)
	if bytes.Contains(activeBytes, []byte("ra-u-revoked")) {
		t.Fatalf("rollback resurrected revoked user into active config!")
	}

	// 5. Auto-rollback on crash when revoking a newly active user MUST NOT resurrect the revoked user
	cfgWithSecond := strings.ReplaceAll(cfgWithRevoked, "ra-u-revoked", "ra-u-second")
	resp, _ = doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgWithSecond,
		"generation":            "gen-20261214010104-44444444",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("apply second user failed: %d", resp.StatusCode)
	}
	crashingRevokeCfg := `{"__crash_on_run__": true, "inbounds": [], "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}`
	resp, crashRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           crashingRevokeCfg,
		"generation":            "gen-20261214010105-55555555",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-second"},
		"verify_timeout_sec":    2,
	})
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on crashing candidate, got (%d): %v", resp.StatusCode, crashRes)
	}
	afterCrashBytes, _ := os.ReadFile(srv.cfg.ConfigPath)
	if bytes.Contains(afterCrashBytes, []byte("ra-u-second")) {
		t.Fatalf("auto-rollback resurrected revoked user ra-u-second!")
	}

	// 6. Startup self-recovery: fresh Supervisor MUST block managed inbounds if disk config.json contains revoked user
	sup.Shutdown(context.Background())
	if err := atomicWriteFile(srv.cfg.ConfigPath, []byte(cfgWithRevoked), 0o600); err != nil {
		t.Fatal(err)
	}
	sup2 := NewSupervisor(srv.cfg, NewLogBuffer(200, token), nil)
	if err := sup2.Initialize(context.Background()); err != nil {
		t.Fatalf("startup self-recovery Initialize failed: %v", err)
	}
	t.Cleanup(func() { sup2.Shutdown(context.Background()) })
	status2 := sup2.RemoteAccessStatusSnapshot()
	if status2.ErrorCode != "RA_STARTUP_REVOKED_USER_BLOCKED" || len(status2.Listeners) != 0 {
		t.Fatalf("expected startup to block revoked managed inbound, got: %+v", status2)
	}
	activeStartupBytes, err := os.ReadFile(sup2.currentActivePath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(activeStartupBytes, []byte("ra-u-revoked")) {
		t.Fatalf("startup recovery kept revoked user in active startup config!")
	}
}

func TestRemoteAccessStatusNeverExposesUnprobedCandidateDuringApply(t *testing.T) {
	_, sup, udsClient, token, dir := startTestEnv(t, true)
	// Allow each config's experimental.clash_api.external_controller to control probe behavior.
	sup.cfg.ClashProbeURL = ""

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	cfgV1 := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-v1", "password": "SYNTH_V1_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)
	sumV1 := sha256.Sum256([]byte(cfgV1))
	shaV1 := hex.EncodeToString(sumV1[:])
	genV1 := "gen-20261214020101-11111111"

	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgV1,
		"generation":            genV1,
		"managed_remote_access": true,
		"verify_timeout_sec":    3,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("v1 apply failed (%d): %v", resp.StatusCode, r1)
	}

	// Fake Clash API endpoint that keeps returning 503 so restartAndProbe stays in-flight and eventually rolls back.
	var probeHits atomic.Int32
	failingCtl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failingCtl.Close()

	cfgV2 := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-v2", "password": "SYNTH_V2_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"},
		"experimental": {"clash_api": {"external_controller": %q}}
	}`, certPath, keyPath, failingCtl.URL)
	sumV2 := sha256.Sum256([]byte(cfgV2))
	shaV2 := hex.EncodeToString(sumV2[:])
	genV2 := "gen-20261214020102-22222222"

	done := make(chan struct{})
	var applyStatus int
	var applyBody map[string]any
	go func() {
		defer close(done)
		r, b := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
			"config_json":            cfgV2,
			"generation":             genV2,
			"expected_active_sha256": shaV1,
			"managed_remote_access":  true,
			"verify_timeout_sec":     1,
		})
		applyStatus = r.StatusCode
		applyBody = b
	}()

	sawInProgress := false
	for {
		select {
		case <-done:
			goto finished
		default:
		}
		stResp, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
		if stResp.StatusCode != http.StatusOK {
			t.Fatalf("status request failed: %d %v", stResp.StatusCode, st)
		}
		if st["generation"] == genV2 || st["active_sha256"] == shaV2 {
			t.Fatalf("unprobed candidate gen/sha leaked during restartAndProbe: %v", st)
		}
		if st["apply_in_progress"] == true {
			sawInProgress = true
			if st["ready"] != false {
				t.Fatalf("expected ready=false while apply_in_progress=true, got: %v", st)
			}
			if st["generation"] != genV1 || st["active_sha256"] != shaV1 {
				t.Fatalf("expected committed v1 during in-progress apply, got: %v", st)
			}
		}
		time.Sleep(15 * time.Millisecond)
	}

finished:
	if !sawInProgress {
		t.Fatalf("expected to observe apply_in_progress=true during slow probe (probeHits=%d)", probeHits.Load())
	}
	if applyStatus != http.StatusInternalServerError || applyBody["rolled_back"] != true {
		t.Fatalf("expected 500 + rolled_back=true after probe failure, got (%d): %v", applyStatus, applyBody)
	}
	if applyBody["generation"] != genV1 || applyBody["active_sha256"] != shaV1 {
		t.Fatalf("expected rollback apply response to stay at v1, got: %v", applyBody)
	}
	_, finalSt := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if finalSt["apply_in_progress"] != false || finalSt["ready"] != true || finalSt["generation"] != genV1 || finalSt["active_sha256"] != shaV1 {
		t.Fatalf("unexpected final status after rollback: %v", finalSt)
	}
}

func TestCorruptRevocationsFileFailClosedAcrossAllEndpointsAndStartup(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	cfgManaged := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-alpha", "password": "SYNTH_CORRUPT_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)

	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgManaged,
		"generation":            "gen-20261214030101-11111111",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("initial apply failed (%d): %v", resp.StatusCode, r1)
	}

	// Corrupt .ra_revocations.json with invalid JSON, then with JSON null.
	for _, corruptPayload := range []string{"{corrupt-json", "null"} {
		if err := os.WriteFile(srv.cfg.RevocationsPath(), []byte(corruptPayload), 0o600); err != nil {
			t.Fatal(err)
		}

		// /v1/validate MUST fail-closed
		resp, valRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
			"config_json":           cfgManaged,
			"managed_remote_access": true,
		})
		if resp.StatusCode != http.StatusOK || valRes["ok"] != false || valRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
			t.Fatalf("validate failed to fail-closed on %q: (%d) %v", corruptPayload, resp.StatusCode, valRes)
		}

		// /v1/apply (without and with revoked_users) MUST fail-closed
		for _, revUsers := range [][]string{nil, {"ra-u-alpha"}} {
			body := map[string]any{
				"config_json":           cfgManaged,
				"generation":            "gen-20261214030102-22222222",
				"managed_remote_access": true,
			}
			if revUsers != nil {
				body["revoked_users"] = revUsers
			}
			resp, appRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, body)
			if resp.StatusCode != http.StatusInternalServerError || appRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
				t.Fatalf("apply failed to fail-closed on %q (rev=%v): (%d) %v", corruptPayload, revUsers, resp.StatusCode, appRes)
			}
		}

		// /v1/reload MUST fail-closed
		resp, relRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/reload", token, nil)
		if resp.StatusCode != http.StatusUnprocessableEntity || relRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
			t.Fatalf("reload failed to fail-closed on %q: (%d) %v", corruptPayload, resp.StatusCode, relRes)
		}

		// /v1/rollback MUST fail-closed
		resp, rbRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, nil)
		if resp.StatusCode != http.StatusInternalServerError || rbRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
			t.Fatalf("rollback failed to fail-closed on %q: (%d) %v", corruptPayload, resp.StatusCode, rbRes)
		}
	}

	// Fresh startup with corrupt revocations file MUST strip ra-* inbounds
	sup.Shutdown(context.Background())
	sup2 := NewSupervisor(srv.cfg, NewLogBuffer(200, token), nil)
	if err := sup2.Initialize(context.Background()); err != nil {
		t.Fatalf("startup degraded Initialize failed: %v", err)
	}
	t.Cleanup(func() { sup2.Shutdown(context.Background()) })
	st2 := sup2.RemoteAccessStatusSnapshot()
	if st2.ErrorCode != "RA_REVOCATIONS_UNREADABLE" || len(st2.Listeners) != 0 || st2.ManagedEnabled {
		t.Fatalf("expected startup to block managed inbounds on corrupt revocations, got: %+v", st2)
	}
	startupBytes, err := os.ReadFile(sup2.currentActivePath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(startupBytes, []byte("ra-u-alpha")) || bytes.Contains(startupBytes, []byte("ra-main")) {
		t.Fatalf("startup kept managed inbound despite corrupt revocations file!")
	}
}

func TestApplyPrecheckFailureAfterRevocationEvictsRunningProcess(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	cfgLive := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-live", "password": "SYNTH_LIVE_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)

	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgLive,
		"generation":            "gen-20261214040101-11111111",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply live config failed (%d): %v", resp.StatusCode, r1)
	}
	pidBefore := sup.CurrentPID()

	// Send /v1/apply persisting revocation for ra-u-live, with a candidate that fails pre-check (422).
	invalidCandidate := `{"__fail_check__": true, "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}`
	resp, failRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           invalidCandidate,
		"generation":            "gen-20261214040102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-live"},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity || failRes["ok"] != false {
		t.Fatalf("expected 422 on invalid candidate, got (%d): %v", resp.StatusCode, failRes)
	}

	// Old process serving ra-u-live MUST have been evicted and replaced/stopped!
	if sup.CurrentPID() == pidBefore {
		t.Fatalf("old process (pid=%d) kept running with revoked user after failed pre-check!", pidBefore)
	}
	diskCfg, err := os.ReadFile(srv.cfg.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(diskCfg, []byte("ra-u-live")) || bytes.Contains(diskCfg, []byte("ra-main")) {
		t.Fatalf("active config on disk still contains revoked user after failed pre-check: %s", string(diskCfg))
	}
	_, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st["managed_enabled"] != false || st["generation"] != "" || st["error_code"] != "RA_LIVE_REVOCATION_DEGRADED" {
		t.Fatalf("expected degraded status without managed inbounds, got: %v", st)
	}
}

func TestCrashAutoRestartEnforcesRevocationGuard(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	cfgCrash := fmt.Sprintf(`{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{
				"type": "trojan",
				"tag": "ra-main",
				"listen": "192.0.2.10",
				"listen_port": 24443,
				"users": [{"name": "ra-u-crash", "password": "SYNTH_CRASH_PASS"}],
				"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
			}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}
	}`, certPath, keyPath)

	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgCrash,
		"generation":            "gen-20261214050101-11111111",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply v1 failed (%d): %v", resp.StatusCode, r1)
	}

	// Persist revocation for ra-u-crash out-of-band, then kill running child to force auto-restart loop.
	if _, err := persistRevocations(srv.cfg.RevocationsPath(), []string{"ra-u-crash"}); err != nil {
		t.Fatal(err)
	}
	sup.mu.Lock()
	proc := sup.cmd.Process
	pidBefore := sup.pid
	sup.mu.Unlock()
	if err := proc.Kill(); err != nil {
		t.Fatal(err)
	}

	waitForRestart := func(previousPID int) {
		t.Helper()
		waitUntil(t, func() bool {
			sup.mu.Lock()
			defer sup.mu.Unlock()
			if !sup.running || sup.pid == previousPID {
				return false
			}
			// Check the first observable running snapshot even if restart work is ongoing.
			if len(sup.committedListeners) != 0 || sup.committedGeneration != "" || sup.committedSHA256 != sup.runningConfigSHA256 {
				t.Fatalf("guarded restart published pid %d with stale metadata", sup.pid)
			}
			return !sup.managedPause
		})
	}
	waitForRestart(pidBefore)

	restartedBytes, err := os.ReadFile(sup.currentActivePath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(restartedBytes, []byte("ra-u-crash")) || bytes.Contains(restartedBytes, []byte("ra-main")) {
		t.Fatalf("crash auto-restart bypassed revocation guard and restarted with revoked user!")
	}
	_, st := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st["managed_enabled"] != false || st["error_code"] != "RA_STARTUP_REVOKED_USER_BLOCKED" {
		t.Fatalf("expected RA_STARTUP_REVOKED_USER_BLOCKED after guarded crash restart, got: %v", st)
	}

	// Also verify crash auto-restart strips managed inbounds when .ra_revocations.json becomes corrupt.
	_ = os.Remove(srv.cfg.RevocationsPath())
	cfgCrash2 := strings.ReplaceAll(cfgCrash, "ra-u-crash", "ra-u-crash2")
	resp, r2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfgCrash2,
		"generation":            "gen-20261214050102-22222222",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r2["ok"] != true {
		t.Fatalf("apply v2 failed (%d): %v", resp.StatusCode, r2)
	}
	if err := os.WriteFile(srv.cfg.RevocationsPath(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	sup.mu.Lock()
	proc2 := sup.cmd.Process
	pidBefore2 := sup.pid
	sup.mu.Unlock()
	if err := proc2.Kill(); err != nil {
		t.Fatal(err)
	}
	waitForRestart(pidBefore2)
	restartedBytes2, err := os.ReadFile(sup.currentActivePath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(restartedBytes2, []byte("ra-u-crash2")) || bytes.Contains(restartedBytes2, []byte("ra-main")) {
		t.Fatalf("crash auto-restart bypassed corrupt revocations guard!")
	}
	_, st2 := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st2["managed_enabled"] != false || st2["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
		t.Fatalf("expected RA_REVOCATIONS_UNREADABLE after guarded crash restart, got: %v", st2)
	}
}

func TestStrictRevocationsSchemaValidationAndInMemoryEviction(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	makeCfg := func(user string) string {
		return fmt.Sprintf(`{
			"inbounds": [
				{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
				{
					"type": "trojan",
					"tag": "ra-main",
					"listen": "192.0.2.10",
					"listen_port": 24443,
					"users": [{"name": %q, "password": "SYNTH_MEM_EVICT_PASS"}],
					"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
				}
			],
			"outbounds": [{"type": "direct", "tag": "direct"}],
			"route": {"final": "direct"}
		}`, user, certPath, keyPath)
	}

	// Part 7A: Strict schema validation rejects missing fields, null revoked_users, wrong types, unknown fields, and trailing bytes.
	malformedPayloads := []string{
		`{}`,
		`{"schema_version": 1}`,
		`{"revoked_users": {}}`,
		`{"schema_version": 0, "revoked_users": {}}`,
		`{"schema_version": 2, "revoked_users": {}}`,
		`{"schema_version": 1, "revoked_users": null}`,
		`{"schema_version": 1, "revoked_users": []}`,
		`{"schema_version": 1, "revoked_users": {"ra-u-1": null}}`,
		`{"schema_version": 1, "revoked_users": {}, "unknown_field": true}`,
		`{"schema_version": 1, "revoked_users": {}} trailing`,
	}
	validCfg := makeCfg("ra-u-schema")
	for _, payload := range malformedPayloads {
		if err := os.WriteFile(srv.cfg.RevocationsPath(), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
		resp, valRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/validate", token, map[string]any{
			"config_json":           validCfg,
			"managed_remote_access": true,
		})
		if resp.StatusCode != http.StatusOK || valRes["ok"] != false || valRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
			t.Fatalf("validate failed to reject malformed revocations %q: (%d) %v", payload, resp.StatusCode, valRes)
		}
		resp, appRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
			"config_json":           validCfg,
			"generation":            "gen-20261214070101-11111111",
			"managed_remote_access": true,
		})
		if resp.StatusCode != http.StatusInternalServerError || appRes["error_code"] != "RA_REVOCATIONS_UNREADABLE" {
			t.Fatalf("apply failed to reject malformed revocations %q: (%d) %v", payload, resp.StatusCode, appRes)
		}
	}
	_ = os.Remove(srv.cfg.RevocationsPath())

	// Part 7B-1: Active process runs ra-u-mem1, then disk config.json is DELETED before revocation pre-check fails ->
	// supervisor MUST evict/stop running process using in-memory runningManagedUsers snapshot!
	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeCfg("ra-u-mem1"),
		"generation":            "gen-20261214070201-22222222",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply mem1 failed (%d): %v", resp.StatusCode, r1)
	}
	if sup.CurrentPID() == 0 {
		t.Fatalf("expected running PID after mem1 apply")
	}
	if err := os.Remove(srv.cfg.ConfigPath); err != nil {
		t.Fatal(err)
	}
	invalidCandidate := `{"__fail_check__": true, "outbounds": [{"type": "direct", "tag": "direct"}], "route": {"final": "direct"}}`
	resp, fail1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           invalidCandidate,
		"generation":            "gen-20261214070202-33333333",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-mem1"},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid candidate, got (%d): %v", resp.StatusCode, fail1)
	}
	if sup.CurrentPID() != 0 {
		t.Fatalf("running process with revoked user ra-u-mem1 was NOT stopped after disk config deletion (pid=%d)!", sup.CurrentPID())
	}
	_, st1 := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st1["singbox_running"] != false || st1["ready"] != false || st1["error_code"] != "RA_LIVE_REVOCATION_STOPPED" {
		t.Fatalf("expected stopped/unready status after missing-file eviction, got: %v", st1)
	}

	// Part 7B-2: Active process runs ra-u-mem2, then disk config.json is MUTATED to clean {} without restarting ->
	// revocation pre-check failure MUST still detect ra-u-mem2 via in-memory snapshot and STOP old process!
	resp, r2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           makeCfg("ra-u-mem2"),
		"generation":            "gen-20261214070301-44444444",
		"managed_remote_access": true,
	})
	if resp.StatusCode != http.StatusOK || r2["ok"] != true {
		t.Fatalf("apply mem2 failed (%d): %v", resp.StatusCode, r2)
	}
	if sup.CurrentPID() == 0 {
		t.Fatalf("expected running PID after mem2 apply")
	}
	if err := atomicWriteFile(srv.cfg.ConfigPath, []byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	resp, fail2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           invalidCandidate,
		"generation":            "gen-20261214070302-55555555",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-mem2"},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid candidate, got (%d): %v", resp.StatusCode, fail2)
	}
	if sup.CurrentPID() != 0 {
		t.Fatalf("running process with revoked user ra-u-mem2 was NOT stopped after disk config mutation (pid=%d)!", sup.CurrentPID())
	}
	_, st2 := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/status", token, nil)
	if st2["singbox_running"] != false || st2["ready"] != false || st2["error_code"] != "RA_LIVE_REVOCATION_STOPPED" {
		t.Fatalf("expected stopped/unready status after mutated-file eviction, got: %v", st2)
	}
}

func TestFallbackSpecValidationFailureEnforcesRevocationsAndClearsController(t *testing.T) {
	srv, sup, udsClient, token, dir := startTestEnv(t, true)

	mockClash := newMockClashServer(t, "")
	mockClash.setProxy("us-group", "Selector", "US-1")
	mockClash.setProxy("US-1", "Trojan", "")
	mockClash.setProxy("US-2", "Trojan", "")
	mockClash.setDelay("US-1", 40)
	mockClash.setDelay("US-2", 80)

	certPath := filepath.Join(dir, "chain.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, []byte("CERT\n"), 0o600)
	_ = os.WriteFile(keyPath, []byte("KEY\n"), 0o600)

	makeCfg := func(user string) string {
		return fmt.Sprintf(`{
			"inbounds": [
				{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
				{
					"type": "trojan",
					"tag": "ra-main",
					"listen": "192.0.2.10",
					"listen_port": 24443,
					"users": [{"name": %q, "password": "SYNTH_FB_REV_PASS"}],
					"tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
				}
			],
			"outbounds": [
				{"type": "selector", "tag": "us-group", "outbounds": ["US-1", "US-2"], "default": "US-1"},
				{"type": "direct", "tag": "direct"}
			],
			"route": {"final": "direct"},
			"experimental": {"clash_api": {"external_controller": %q}}
		}`, user, certPath, keyPath, mockClash.srv.URL)
	}

	validSpec := map[string]any{
		"version": 1,
		"groups": []map[string]any{
			{"tag": "us-group", "kind": "region", "members": []string{"US-1", "US-2"}, "interval_sec": 30, "auto_failback": true},
		},
	}

	// 1. Apply v1 with active managed user and valid fallback_spec.
	cfg1 := makeCfg("ra-u-fb1")
	sha1 := fallbackspec.ConfigDigest([]byte(cfg1))
	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfg1,
		"generation":            "gen-20261227010101-11111111",
		"managed_remote_access": true,
		"fallback_spec":         validSpec,
	})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply v1 failed (%d): %v", resp.StatusCode, r1)
	}
	_, fbBefore := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/fallback/status", token, nil)
	if fbBefore["enabled"] != true || fbBefore["config_sha256"] != sha1 {
		t.Fatalf("expected fallback enabled for v1 sha=%s, got %v", sha1, fbBefore)
	}

	// 2. Apply v2 with revoked_users AND invalid fallback_spec (returns 422 VAL_FALLBACK_SPEC_INVALID).
	// Must STILL enforce revocation (degraded restart) AND must NOT keep reporting v1's pre-eviction SHA!
	resp, r2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           `{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`,
		"generation":            "gen-20261227010102-22222222",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-fb1"},
		"fallback_spec": map[string]any{
			"version": 1,
			"groups":  []map[string]any{{"tag": "", "kind": "region", "members": []string{"US-1"}}},
		},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity || r2["error_code"] != "VAL_FALLBACK_SPEC_INVALID" {
		t.Fatalf("expected 422 VAL_FALLBACK_SPEC_INVALID, got (%d): %v", resp.StatusCode, r2)
	}
	afterDisk, _ := os.ReadFile(srv.cfg.ConfigPath)
	if bytes.Contains(afterDisk, []byte("ra-u-fb1")) {
		t.Fatalf("revoked user ra-u-fb1 was not evicted on VAL_FALLBACK_SPEC_INVALID")
	}
	_, fbDegraded := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/fallback/status", token, nil)
	if fbDegraded["enabled"] != false || fbDegraded["config_sha256"] == sha1 {
		t.Fatalf("expected fallback disabled and not reporting pre-eviction sha=%s after degraded restart, got %v", sha1, fbDegraded)
	}

	// 3. Hard fail-closed stop path: apply v3 with active fallback, delete disk config, fail validation with revocation.
	cfg3 := makeCfg("ra-u-fb2")
	sha3 := fallbackspec.ConfigDigest([]byte(cfg3))
	resp, r3 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           cfg3,
		"generation":            "gen-20261227010103-33333333",
		"managed_remote_access": true,
		"fallback_spec":         validSpec,
	})
	if resp.StatusCode != http.StatusOK || r3["ok"] != true {
		t.Fatalf("apply v3 failed (%d): %v", resp.StatusCode, r3)
	}
	if err := os.Remove(srv.cfg.ConfigPath); err != nil {
		t.Fatal(err)
	}
	resp, r4 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json":           `{"__fail_check__": true, "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`,
		"generation":            "gen-20261227010104-44444444",
		"managed_remote_access": true,
		"revoked_users":         []string{"ra-u-fb2"},
	})
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 on invalid candidate, got (%d): %v", resp.StatusCode, r4)
	}
	if sup.CurrentPID() != 0 {
		t.Fatalf("expected hard stop PID=0, got %d", sup.CurrentPID())
	}
	_, fbStopped := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/fallback/status", token, nil)
	if shaGot, _ := fbStopped["config_sha256"].(string); fbStopped["enabled"] != false || shaGot == sha3 || shaGot != "" {
		t.Fatalf("expected fallback stopped with empty config_sha256 after hard stop, got %v", fbStopped)
	}
}

func TestRollbackFailurePreservesActiveFallbackSpec(t *testing.T) {
	srv, _, udsClient, token, _ := startTestEnv(t, true)

	mockClash := newMockClashServer(t, "")
	mockClash.setProxy("us-group", "Selector", "US-1")
	mockClash.setProxy("US-1", "Trojan", "")
	mockClash.setProxy("US-2", "Trojan", "")
	mockClash.setDelay("US-1", 30)
	mockClash.setDelay("US-2", 60)

	cfgV1 := fmt.Sprintf(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":%q}}}`, mockClash.srv.URL)
	cfgV2 := fmt.Sprintf(`{"outbounds":[{"type":"selector","tag":"us-group","outbounds":["US-1","US-2"],"default":"US-1"},{"type":"direct","tag":"direct"}],"route":{"final":"direct"},"experimental":{"clash_api":{"external_controller":%q}}}`, mockClash.srv.URL)
	shaV2 := fallbackspec.ConfigDigest([]byte(cfgV2))

	resp, r1 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{"config_json": cfgV1})
	if resp.StatusCode != http.StatusOK || r1["ok"] != true {
		t.Fatalf("apply v1 failed (%d): %v", resp.StatusCode, r1)
	}
	resp, r2 := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/apply", token, map[string]any{
		"config_json": cfgV2,
		"fallback_spec": map[string]any{
			"version": 1,
			"groups":  []map[string]any{{"tag": "us-group", "kind": "region", "members": []string{"US-1", "US-2"}, "interval_sec": 30, "auto_failback": true}},
		},
	})
	if resp.StatusCode != http.StatusOK || r2["ok"] != true {
		t.Fatalf("apply v2 failed (%d): %v", resp.StatusCode, r2)
	}

	// Corrupt LKG so manual rollback fails during startup and must restore v2 (curActiveSnap).
	crashingLKG := `{"__crash_on_run__": true, "outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`
	if err := atomicWriteFile(srv.cfg.LKGPath(), []byte(crashingLKG), 0o600); err != nil {
		t.Fatal(err)
	}

	resp, rbRes := doAuthedJSON(t, udsClient, http.MethodPost, "/v1/rollback", token, nil)
	if resp.StatusCode == http.StatusOK || rbRes["ok"] == true {
		t.Fatalf("expected rollback to fail on crashing LKG, got (%d): %v", resp.StatusCode, rbRes)
	}

	// Active .fallback_spec.json must NOT be deleted when restoring curActiveSnap!
	reloaded := loadFallbackSpec(srv.cfg.FallbackSpecPath(), shaV2)
	if reloaded == nil || len(reloaded.Groups) != 1 || reloaded.ConfigSHA256 != shaV2 {
		t.Fatalf("expected active .fallback_spec.json preserved after failed rollback, got %+v", reloaded)
	}
	_, fbAfter := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/fallback/status", token, nil)
	if fbAfter["enabled"] != true || fbAfter["config_sha256"] != shaV2 {
		t.Fatalf("expected fallback controller still enabled for v2 after failed rollback, got %v", fbAfter)
	}
}
