package contract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/testgit"
)

// A test-only subprocess exposes the file-backed capabilities that don't
// have public HTTP routes until Waves 2/3. No debug routes in the server.
func TestVolumeProbe(t *testing.T) {
	if os.Getenv("PG_STORAGE_PROBE") != "1" {
		return
	}
	cfg, err := config.Load()
	must(t, err)
	s, err := store.New(cfg.DataDir, cfg.SecretsDir)
	must(t, err)
	var out any
	switch os.Getenv("PG_OPERATION") {
	case "commit":
		sha, err := s.CommitPolicy("Go snapshot", "version: 2\n")
		must(t, err)
		raw, err := s.ShowPolicy(sha)
		must(t, err)
		out = map[string]string{"sha": sha, "raw": raw}
	case "settings":
		settings := config.NewRuntimeSettingsStore(cfg, s)
		v, err := settings.Snapshot()
		must(t, err)
		out = map[string]any{"sub_base_url": v.SubBaseURL, "gateway_api_url": v.GatewayAPIURL, "gateway_api_secret_set": v.GatewayAPISecret != "", "gateway_ctl_token_set": v.GatewayCtlToken != "", "effective_diag_pbr_probe_enabled": v.DiagPBRProbeEnabled, "conn_agents": v.ConnAgents, "diag_dns_server": v.DiagDNSServer, "sub_fetch_proxy": v.SubFetchProxy}
	case "overlay":
		must(t, s.SaveOverlay(map[string]any{"updated": true}))
		out = true
	default:
		t.Fatal("unknown operation")
	}
	must(t, store.WriteJSON(filepath.Join(cfg.DataDir, "probe.json"), out))
}

func (s *instance) probe(t *testing.T, operation string) map[string]any {
	t.Helper()
	self, err := os.Executable()
	must(t, err)
	cmd := exec.Command(self, "-test.run=^TestVolumeProbe$")
	cmd.Env = append(s.env, "PG_STORAGE_PROBE=1", "PG_OPERATION="+operation, "GORACE=atexit_sleep_ms=0")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	var result map[string]any
	if operation != "overlay" {
		must(t, store.ReadJSON(s.data, "probe.json", &result))
	}
	return result
}

func mode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	must(t, err)
	if info.Mode().Perm() != want {
		t.Errorf("%s permission %o want %o", filepath.Base(path), info.Mode().Perm(), want)
	}
}

func TestCT02Volumes(t *testing.T) {
	list := pair(t, func(v volume) {
		write(t, filepath.Join(v.secrets, "singbox-momo-overlay.json"), `{"experimental":{"clash_api":{"secret":"mock-overlay-value"}}}`)
		write(t, filepath.Join(v.secrets, "singbox-overlay.json"), "{}")
		for _, p := range []string{"live", "backups/live-1"} {
			file := filepath.Join(v.data, p, "policy.yaml")
			write(t, file, "version: 1\n")
			must(t, os.Chmod(file, 0644))
			must(t, os.Chmod(filepath.Dir(file), 0755))
		}
		must(t, os.Chmod(v.secrets, 0755))
	}, "SUB_BASE_URL=https://example.org/", "MOMO_API_URL=http://127.0.0.1:9095/", "GATEWAY_CTL_TOKEN=mock-control-value", "CONN_AGENTS=one=http://localhost:7000/", "DIAG_PBR_PROBE_ENABLED=0", "DIAG_DNS_SERVER=127.0.0.1", "SUB_FETCH_PROXY=http://localhost:1234")
	for _, s := range list {
		t.Run(s.target, func(t *testing.T) {
			mode(t, s.secrets, 0700)
			for _, p := range []string{"live", "backups/live-1"} {
				mode(t, filepath.Join(s.data, p), 0700)
				mode(t, filepath.Join(s.data, p, "policy.yaml"), 0600)
			}
			mode(t, filepath.Join(s.secrets, "tokens.json"), 0600)
			var tokens struct {
				Tokens []struct {
					Token   string
					Enabled bool
				}
			}
			must(t, store.ReadJSON(s.secrets, "tokens.json", &tokens))
			if len(tokens.Tokens) != 1 || !tokens.Tokens[0].Enabled {
				t.Fatal("missing default token")
			}
			key, err := base64.RawURLEncoding.DecodeString(tokens.Tokens[0].Token)
			if err != nil || len(key) != 24 {
				t.Fatal("default token length")
			}
			path := filepath.Join(s.secrets, "runtime_settings.json")
			for _, test := range []struct {
				raw  string
				want map[string]any
			}{
				{`{"diag_pbr_probe_enabled":null}`, map[string]any{
					"sub_base_url": "https://example.org", "gateway_api_url": "http://127.0.0.1:9095", "gateway_api_secret_set": true, "gateway_ctl_token_set": true, "effective_diag_pbr_probe_enabled": false, "diag_dns_server": "127.0.0.1", "conn_agents": []any{map[string]any{"name": "one", "url": "http://localhost:7000"}}, "sub_fetch_proxy": "http://localhost:1234",
				}},
				{`{"sub_base_url":"","gateway_api_url":"","gateway_api_secret":"","gateway_ctl_token":"","conn_agents":[],"diag_pbr_probe_enabled":true,"diag_dns_server":"","sub_fetch_proxy":""}`, map[string]any{
					"sub_base_url": "", "gateway_api_url": "", "gateway_api_secret_set": false, "gateway_ctl_token_set": false, "effective_diag_pbr_probe_enabled": true, "diag_dns_server": "", "conn_agents": []any{}, "sub_fetch_proxy": "",
				}},
			} {
				write(t, path, test.raw)
				var got map[string]any
				if s.target == "python" {
					got = s.expect(t, 200, "GET", "/api/settings/runtime", "").json(t)
				} else {
					got = s.probe(t, "settings")
				}
				for k, v := range test.want {
					if !reflect.DeepEqual(got[k], v) {
						t.Errorf("setting mismatch: %s", k)
					}
				}
			}
			if s.target == "go" {
				s.probe(t, "overlay")
				var overlay map[string]any
				must(t, store.ReadJSON(s.secrets, "singbox-momo-overlay.json", &overlay))
				if overlay["updated"] != true {
					t.Fatal("legacy overlay write")
				}
				raw, e := os.ReadFile(filepath.Join(s.secrets, "singbox-overlay.json"))
				if e != nil || string(raw) != "{}" {
					t.Fatal("modern overlay changed")
				}
				for _, p := range []string{"history", "live", "backups"} {
					must(t, filepath.Walk(filepath.Join(s.data, p), func(path string, info os.FileInfo, err error) error {
						if err != nil || info.IsDir() {
							return err
						}
						raw, err := os.ReadFile(path)
						for _, value := range []string{tokens.Tokens[0].Token, "mock-overlay-value", "mock-control-value"} {
							if strings.Contains(string(raw), value) {
								t.Fatal("secret in data volume")
							}
						}
						return err
					}))
				}
			}
		})
	}
}

func TestCT02Migration(t *testing.T) {
	for _, packed := range []bool{false, true} {
		t.Run(fmt.Sprintf("packed=%v", packed), func(t *testing.T) {
			v := seed(t)
			testgit.Seed(t, v.data, 8)
			if packed {
				testgit.Run(t, v.data, "", "gc", "--prune=now")
			}
			log := strings.Split(strings.TrimSpace(testgit.Run(t, v.data, "", "log", "--format=%H %h %aI %s")), "\n")
			var baseline []store.Commit
			var pythonYAML []string
			for _, target := range targets {
				if target == "go" && len(baseline) > 0 {
					// Clone the Python-initialized volume including its exact refs/packs.
					clone := seed(t)
					must(t, os.CopyFS(clone.data, os.DirFS(v.data)))
					must(t, os.CopyFS(clone.secrets, os.DirFS(v.secrets)))
					v = clone
				}
				s := start(t, target, v)
				var rows []store.Commit
				if target == "python" {
					raw := s.expect(t, 200, "GET", "/api/history", "")
					var obj struct{ Commits []store.Commit }
					must(t, json.Unmarshal([]byte(raw.body), &obj))
					rows = obj.Commits
					baseline = rows
				} else {
					must(t, store.ReadJSON(s.data, "history/index.json", &rows))
					mode(t, filepath.Join(s.data, "history/index.json"), 0600)
				}
				if len(rows) != len(log) {
					t.Fatal("missing revisions")
				}
				for i, row := range rows {
					if strings.Join([]string{row.SHA, row.ShortSHA, row.Timestamp, row.Message}, " ") != log[i] {
						t.Fatalf("%s revision %d mismatch", target, i)
					}
					expected := testgit.Run(t, v.data, "", "show", row.SHA+":policy.yaml")
					if target == "python" {
						raw := s.expect(t, 200, "GET", "/api/history/"+row.SHA, "").json(t)["policy_yaml"].(string)
						if raw != expected {
							t.Fatal("python snapshot mismatch")
						}
						pythonYAML = append(pythonYAML, raw)
					} else {
						raw, e := os.ReadFile(filepath.Join(v.data, "history/blobs", row.Blob+".yaml"))
						must(t, e)
						if string(raw) != expected || len(baseline) > 0 && (baseline[i].SHA != row.SHA || pythonYAML[i] != string(raw)) {
							t.Fatal("Go snapshot mismatch")
						}
					}
				}
				if target == "go" {
					result := s.probe(t, "commit")
					if len(result["sha"].(string)) != 40 || result["raw"] != "version: 2\n" {
						t.Fatal("Go commit mismatch")
					}
					if _, err := os.Stat(filepath.Join(v.data, ".git/index.lock")); !os.IsNotExist(err) {
						t.Fatal("git lock left behind")
					}
				}
			}
		})
	}
}

func TestCT02CanonicalYAML(t *testing.T) {
	const draft = "version: 1\nsettings: {gh_proxy: ''}\nroutes: [{geosite: example, to: 直连}]\nfinal: DIRECT\n"
	for _, target := range targets {
		t.Run(target, func(t *testing.T) {
			v := seed(t)
			var canonical []byte
			var err error
			if target == "go" {
				path := filepath.Join(v.data, "policy.yaml")
				write(t, path, draft)
				start(t, target, v)
				canonical, err = os.ReadFile(path)
			} else {
				// Use the baseline serializer directly without invoking first-boot Git staging.
				cmd := exec.Command(python, "-c", "import sys; from app.store import canonicalize_policy_yaml; sys.stdout.write(canonicalize_policy_yaml(sys.stdin.read()))")
				cmd.Dir = v.data
				cmd.Env = []string{"PYTHONPATH=" + backend, "PYTHONDONTWRITEBYTECODE=1"}
				cmd.Stdin = strings.NewReader(draft)
				canonical, err = cmd.Output()
			}
			must(t, err)
			var before, after any
			must(t, yaml.Unmarshal([]byte(draft), &before))
			must(t, yaml.Unmarshal(canonical, &after))
			if !reflect.DeepEqual(before, after) || !strings.HasPrefix(string(canonical), "version: 1\nsettings:\n") || strings.ContainsAny(string(canonical), "[{") || !strings.HasSuffix(string(canonical), "final: DIRECT\n") {
				t.Fatal("YAML changed meaning or key order")
			}
		})
	}
}
