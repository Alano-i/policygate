package contract

import (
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
)

// Redirect the two HTTPS transports only in the isolated test processes.
// There is deliberately no endpoint override in the shipped executable.
func providerPanel(t *testing.T, base string) *instance {
	dir := t.TempDir()
	stub := filepath.Join(dir, "transport.go")
	write(t, stub, `package vps
import ("net/http";"net/url";"os";"errors")
type fixture struct{}
func(fixture)RoundTrip(r *http.Request)(*http.Response,error){
 if r.URL.Host!="api.64clouds.com"&&r.URL.Host!="quota.example"{return nil,errors.New("unexpected host")}
 u,_:=url.Parse(os.Getenv("FIXTURE"))
 req:=r.Clone(r.Context())
 req.URL.Scheme=u.Scheme
 req.URL.Host=u.Host
 return (&http.Transport{DisableKeepAlives:true}).RoundTrip(req)
}
func init(){providerClient.Transport=fixture{}}
`)
	src, e := filepath.Abs("../../internal/panel/vps/fixture.go")
	must(t, e)
	overlay := filepath.Join(dir, "overlay.json")
	write(t, overlay, body(object{"Replace": object{src: stub}}))
	exe := filepath.Join(dir, "panel")
	cmd := exec.Command("go", "build", "-overlay", overlay, "-o", exe, "../../cmd/policygate")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal(string(out))
	}
	return startBinary(t, exe, seed(t), "FIXTURE="+base)
}

func TestCT07VPS(t *testing.T) {
	const key = "fixture-key-value"
	const hash = "fixture-hash-value"
	const freshKey = "fresh-kiwi-value"
	var failing atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if failing.Load() {
			w.WriteHeader(503)
			return
		}
		switch r.URL.Path {
		case "/api/client/command.php":
			if q.Get("key") != key || q.Get("hash") != hash || q.Get("bw") != "true" || q.Get("action") != "info" {
				t.Error("SolusVM parameters")
			}
			fmt.Fprint(w, `<?xml version="1.0"?><ctrl><status>success</status><bw>1000,960,40,96</bw><hostname>second</hostname></ctrl>`)
		case "/v1/getServiceInfo":
			want, ok := map[string]string{"123": key, "456": freshKey}[q.Get("veid")]
			if !ok || q.Get("api_key") != want || q.Has("hash") || q.Has("api_hash") {
				t.Error("KiwiVM parameters")
			}
			fmt.Fprint(w, `{"error":0,"plan_monthly_data":1000,"data_counter":420,"monthly_data_multiplier":2,"hostname":"first"}`)
		default:
			t.Error("wrong path")
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	s := providerPanel(t, srv.URL)
	req := func(method, path string, v object) object {
		t.Helper()
		data := ""
		if v != nil {
			data = body(v)
		}
		r := s.expect(t, 200, method, "/api/vps/"+path, data)
		if strings.Contains(r.body, key) || strings.Contains(r.body, hash) || strings.Contains(r.body, freshKey) {
			t.Fatal("credential disclosure")
		}
		return r.json(t)
	}
	for _, provider := range []string{"kiwivm", "solusvm"} {
		item := object{"provider": provider, "name": provider, "api_key": key, "node_name": "edge"}
		expected, status := 840, "warn"
		if provider == "solusvm" {
			item["api_host"] = "quota.example"
			item["api_hash"] = hash
			expected, status = 960, "critical"
		} else {
			item["veid"] = "123"
		}
		out := req("POST", "monitors", item)["monitor"].(object)
		check(t, out, "status", status)
		check(t, out, "id", provider)
		check(t, out, "api_key_masked", "****alue")
		check(t, out["usage"].(object), "used_bytes", expected)
		path := "monitors/" + provider
		file := filepath.Join(s.secrets, "vps_monitors.json")
		st, err := os.Stat(file)
		must(t, err)
		if st.Mode().Perm() != 0600 {
			t.Error("monitor mode")
		}
		check(t, req("PUT", path, object{"name": "edited", "api_key": "", "api_hash": ""})["monitor"].(object), "has_api_key", true)
		check(t, req("POST", "test", object{"id": provider, "provider": provider}), "ok", true)
		if provider == "kiwivm" {
			check(t, req("POST", "test", object{"id": provider, "provider": provider, "api_host": "ignored.example"}), "ok", true)
			s.expect(t, 400, "POST", "/api/vps/test", body(object{"id": provider, "provider": "solusvm", "api_host": "quota.example", "api_hash": hash}))
		} else {
			for _, change := range []object{
				{"id": provider, "provider": provider, "api_host": "other.example", "api_key": "", "api_hash": "new-hash"},
				{"id": provider, "provider": provider, "api_host": "other.example", "api_key": "new-key", "api_hash": ""},
				{"id": provider, "provider": "kiwivm", "veid": "456", "api_key": ""},
			} {
				s.expect(t, 400, "POST", "/api/vps/test", body(change))
				s.expect(t, 400, "PUT", "/api/vps/"+path, body(change))
			}
		}
		failing.Store(true)
		kept := firstRow(t, req("POST", "refresh", object{"monitor_id": provider}), "monitors")
		check(t, kept["usage"].(object), "used_bytes", expected)
		if !strings.Contains(fmt.Sprint(kept["last_error"]), "503") {
			t.Error("provider error")
		}
		failing.Store(false)
		check(t, firstRow(t, req("POST", "refresh", nil), "monitors"), "last_error", nil)
		check(t, firstRow(t, req("GET", "monitors", nil), "monitors"), "name", "edited")
		raw, err := os.ReadFile(filepath.Join(s.data, "cache/vps_usage_cache.json"))
		must(t, err)
		if strings.Contains(string(raw), key) || strings.Contains(string(raw), hash) {
			t.Fatal("usage cache secret")
		}
		if provider == "solusvm" {
			change := object{"id": provider, "provider": "kiwivm", "veid": "456", "api_key": freshKey, "api_hash": ""}
			check(t, req("POST", "test", change), "ok", true)
			check(t, firstRow(t, req("GET", "monitors", nil), "monitors"), "provider", "solusvm")
			updated := req("PUT", path, change)["monitor"].(object)
			check(t, updated, "provider", "kiwivm")
			// The Go implementation also scrubs the unused SolusVM secret on disk.
			check(t, updated, "has_api_hash", false)
			data, err := os.ReadFile(file)
			must(t, err)
			var saved object
			must(t, json.Unmarshal(data, &saved))
			record := firstRow(t, saved, "monitors")
			if record["api_key"] != freshKey || record["api_hash"] != "" {
				t.Fatal("unexpected credentials after provider switch")
			}
			check(t, req("PUT", path, object{"api_host": "", "api_key": ""})["monitor"].(object), "has_api_key", true)
			check(t, req("POST", "test", object{"id": provider, "provider": "kiwivm"}), "ok", true)
		}
		check(t, req("DELETE", path, nil), "ok", true)
		s.expect(t, 404, "DELETE", "/api/vps/"+path, "")
	}
	s.expect(t, 400, "POST", "/api/vps/monitors", `{"name":"invalid","api_key":"invalid"}`)
	s.expect(t, 404, "POST", "/api/vps/refresh", `{"monitor_id":"unknown"}`)
}
