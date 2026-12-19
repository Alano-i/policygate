package contract

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var adminHeaders = []string{"X-Admin-Token", "admin-test"}

func TestSnapshotBoundaries(t *testing.T) {
	v := seed(t)
	write(t, filepath.Join(v.data, "dns_rewrites.json"), `[{"domain":"home.example","answer":"192.168.1.1"}]`)
	write(t, filepath.Join(v.secrets, "device_boosts.json"), "[]")
	s := start(t, v, "ADMIN_TOKEN=admin-test")
	for _, endpoint := range []string{"GET remote-access/tailscale", "PUT remote-access/tailscale", "POST backup/export", "POST backup/preview", "POST backup/restore"} {
		method, path, _ := strings.Cut(endpoint, " ")
		s.expect(t, 401, method, "/api/"+path, "{}")
		if method != "GET" {
			s.expect(t, 403, method, "/api/"+path, "{}", "X-Admin-Token", "admin-test", "Origin", "https://other.example")
		}
	}
	post := func(status int, path string, v any) result {
		t.Helper()
		return s.expect(t, status, "POST", "/api/backup/"+path, body(v), adminHeaders...)
	}
	plain := post(200, "export", object{})
	if strings.Contains(plain.body, "secrets/") || !strings.HasPrefix(plain.header.Get("Content-Disposition"), `attachment; filename="policygate-backup-`) {
		t.Fatal("public export")
	}
	exported := post(200, "export", object{"include_secrets": true})
	if strings.Contains(exported.body, "device_boosts") || strings.Contains(exported.body, "admin-test") {
		t.Fatal("nonportable state exported")
	}
	b := exported.json(t)
	files := b["files"].(object)
	files["data/policy.yaml"] = "changed"
	post(400, "preview", b)
	post(400, "restore", object{"bundle": b})
	for name, contents := range map[string]string{"data/../other": "{}", "data/.git/config": "{}", "data/db.sqlite": "{}", "secrets/device_boosts.json": "[]", "data/policy.yaml": "[", "secrets/nodes.json": "{"} {
		candidate := exported.json(t)
		f := candidate["files"].(object)
		f[name] = contents
		candidate["sha256"] = fmt.Sprintf("%x", sha256.Sum256([]byte(body(f))))
		post(400, "preview", candidate)
		post(400, "restore", object{"bundle": candidate, "restore_secrets": true})
	}
	s.expect(t, 413, "POST", "/api/backup/preview", strings.Repeat(" ", 5<<20)+"{}", adminHeaders...)
	b = exported.json(t)
	policyPath := filepath.Join(v.data, "policy.yaml")
	tokenPath := filepath.Join(v.secrets, "tokens.json")
	const local = `{"tokens":[],"legacy_prefix":"keep"}`
	write(t, tokenPath, local)
	write(t, policyPath, "version: 1\n")
	preview := post(200, "preview", b).json(t)
	check(t, preview["summary"].(object), "dns_rewrites", 1)
	read := func(p string) string { raw, e := os.ReadFile(p); must(t, e); return string(raw) }
	if read(policyPath) != "version: 1\n" {
		t.Fatal("preview changed draft")
	}
	for _, preserve := range []any{nil, true} {
		req := object{"bundle": b, "restore_secrets": true}
		if preserve != nil {
			req["preserve_auth"] = preserve
		}
		post(200, "restore", req).check(t, "needs_publish", true)
		if read(policyPath) != b["files"].(object)["data/policy.yaml"] || read(tokenPath) != local {
			t.Fatal("restore or auth preservation")
		}
		s.expect(t, 200, "GET", "/api/status", "", adminHeaders...).check(t, "has_live", false)
	}
	for name, mode := range map[string]os.FileMode{policyPath: 0644, filepath.Join(v.secrets, "nodes.json"): 0600} {
		st, e := os.Stat(name)
		must(t, e)
		if st.Mode().Perm() != mode {
			t.Fatal("restored permissions")
		}
	}
}

func expireGatewayProbe(t *testing.T, v volume) {
	t.Helper()
	cache := filepath.Join(v.data, "cache/gateway_kernel.json")
	b, err := os.ReadFile(cache)
	must(t, err)
	var probe object
	must(t, json.Unmarshal(b, &probe))
	probe["probed_epoch"] = time.Now().Unix() - 61
	write(t, cache, body(probe))
}

func TestLegacyPublishRefreshesExpiredProbe(t *testing.T) {
	v := seed(t)
	s := start(t, v, "ADMIN_TOKEN=admin-test", "GATEWAY_DRIVER=legacy_ssh")
	call := func(method, path, payload string) result {
		t.Helper()
		return s.expect(t, 200, method, "/api/"+path, payload, adminHeaders...)
	}
	key := call("POST", "settings/ssh/generate", "{}").json(t)
	var probes atomic.Int32
	addr := sshServer(t, key["public_key"].(string), func(cmd string, _ []byte) string {
		if !strings.Contains(cmd, "echo SSH_OK") {
			t.Error("unexpected SSH command")
		}
		probes.Add(1)
		return "SSH_OK\nsing-box version 1.14.9\nTags: with_tailscale\n"
	})
	target := body(object{"router_ssh": addr})
	call("POST", "settings/ssh/test", target).check(t, "ok", true)
	call("PUT", "settings/runtime", target)
	call("PUT", "remote-access/tailscale", `{"enabled":true}`).check(t, "supported", true)
	for _, action := range []string{"preview", "apply"} {
		expireGatewayProbe(t, v)
		before := probes.Load()
		out := call("POST", "publish/"+action, `{"check_remote":false,"check_router":false,"reload_gateway":false}`)
		if probes.Load() != before+1 || !strings.Contains(out.body, `"passed":true`) || strings.Contains(out.body, "已跳过 Tailscale") {
			t.Fatalf("%s did not recheck the tagged SSH target", action)
		}
	}
	call("GET", "publish/diff", "").check(t, "dirty", false)
}

func TestGatewayMatrix(t *testing.T) {
	for _, version := range []string{"1.12.25", "1.13.6", "1.14.9", "missing-tag"} {
		t.Run(version, func(t *testing.T) {
			const key = "tskey-auth-contract-fixture"
			const seedFile = "/var/lib/policygate-gateway/rulesets/geosite-cn.srs"
			v := seed(t)
			applied := make(chan string, 2)
			tags := []string{"with_tailscale"}
			ver := version
			if ver == "missing-tag" {
				tags = nil
				ver = "1.14.9"
			}
			var loseTag atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/info" {
					current := tags
					if loseTag.Load() {
						current = nil
					}
					json.NewEncoder(w).Encode(object{"singbox": object{"version": ver, "tags": current, "runtime": object{"ruleset_seeds": object{"geosite-cn": seedFile}}}})
					return
				}
				var req struct {
					Raw string `json:"config_json"`
				}
				json.NewDecoder(r.Body).Decode(&req)
				if r.URL.Path == "/v1/apply" {
					applied <- req.Raw
				} else if strings.Contains(req.Raw, key) {
					t.Error("enrollment key sent before apply")
				}
				fmt.Fprint(w, `{"ok":true,"applied":true}`)
			}))
			defer server.Close()
			s := start(t, v, "ADMIN_TOKEN=admin-test", "GATEWAY_DRIVER=native_agent", "GATEWAY_CTL_URL="+server.URL, "GATEWAY_CTL_TOKEN=control-test")
			invoke := func(method, path, payload string) result {
				t.Helper()
				res := s.expect(t, 200, method, "/api/"+path, payload, adminHeaders...)
				if strings.Contains(res.body, key) {
					t.Fatal("credential leaked")
				}
				return res
			}
			const endpoint = "remote-access/tailscale"
			invoke("PUT", endpoint, body(object{"enabled": true, "auth_key": key, "advertise_routes": []string{"192.168.1.0/24"}, "control_url": "https://headscale.example.com"})).check(t, "supported", tags != nil)
			invoke("PUT", endpoint, `{"hostname":"policygate-gateway"}`).check(t, "has_auth_key", true)
			invoke("GET", endpoint, "").check(t, "has_auth_key", true)
			st, e := os.Stat(filepath.Join(v.secrets, "remote-access/tailscale.json"))
			must(t, e)
			if st.Mode().Perm() != 0600 {
				t.Fatal("secret mode")
			}
			const opts = `{"check_remote":false,"reload_gateway":true}`
			preview := invoke("POST", "publish/preview", opts)
			if tags == nil && !strings.Contains(preview.body, "with_tailscale") {
				t.Fatal("missing kernel warning")
			}
			invoke("GET", "publish/diff", "")
			res := invoke("POST", "publish/apply", opts)
			if !strings.Contains(res.body, `"gateway_synced":true`) {
				t.Fatal("not synchronized", res.body)
			}
			assertClean := func() {
				t.Helper()
				state := invoke("GET", "publish/diff", "").json(t)
				check(t, state, "dirty", false)
				check(t, state["diff"].(object), "has_changes", false)
			}
			assertClean()
			raw := <-applied
			if strings.Contains(raw, key) != (tags != nil) || strings.Contains(raw, "ra-tailscale") != (tags != nil) ||
				strings.Contains(raw, "initial_path") != (ver == "1.14.9") || strings.Contains(raw, seedFile) != (ver == "1.14.9") {
				t.Fatal("wrong version or tag gate")
			}
			if version == "1.14.9" {
				expireGatewayProbe(t, v)
				invoke("GET", "status", "").check(t, "dirty", false)
				assertClean() // Expiry alone must not drop the endpoint or seed.
				loseTag.Store(true)
				invoke("GET", "gateway/capabilities?refresh=1", "")
				invoke("GET", "publish/diff", "").check(t, "dirty", true)
				next := invoke("POST", "publish/apply", opts)
				if !strings.Contains(next.body, `"gateway_synced":true`) {
					t.Fatal("failed to remove unsupported endpoint")
				}
				if removed := <-applied; strings.Contains(removed, "ra-tailscale") || strings.Contains(removed, key) {
					t.Fatal("endpoint survived loss of build tag")
				}
				assertClean()
			}
			must(t, filepath.WalkDir(v.data, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				b, e := os.ReadFile(path)
				if strings.Contains(string(b), key) {
					t.Error("credential persisted outside secrets")
				}
				if (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".conf")) && strings.Contains(string(b), "ra-tailscale") {
					t.Error("endpoint in client config")
				}
				return e
			}))
			invoke("PUT", endpoint, `{"clear_auth_key":true}`).check(t, "has_auth_key", false)
			if dir := os.Getenv("POLICYGATE_KERNEL_DIR"); dir != "" && tags != nil {
				bin := filepath.Join(dir, "sing-box-"+version)
				info, e := exec.Command(bin, "version").CombinedOutput()
				must(t, e)
				if !strings.Contains(string(info), "version "+version) || !strings.Contains(string(info), "with_tailscale") {
					t.Fatal("unexpected kernel")
				}
				name := filepath.Join(t.TempDir(), "gateway.json")
				write(t, name, raw)
				cmd := exec.Command(bin, "check", "-c", name)
				cmd.Dir = t.TempDir()
				out, e := cmd.CombinedOutput()
				if e != nil || strings.Contains(string(out), "WARN") || strings.Contains(string(out), "ERROR") {
					t.Fatalf("sing-box check %v %s", e, strings.ReplaceAll(string(out), key, "***"))
				}
				t.Logf("sing-box %s with_tailscale, %d bytes, check passed", version, len(raw))
			}
		})
	}
}
