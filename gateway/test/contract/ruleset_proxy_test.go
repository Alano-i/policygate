package contract

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

// Trust only the local httptest TLS origin inside the disposable panel
// binary. Route direct repository dials to the same isolated TLS fixture.
func rulesetTLSBinary(t *testing.T, origin *httptest.Server) string {
	t.Helper()
	dir := t.TempDir()
	src, err := filepath.Abs("../../internal/panel/rulesets/fetch.go")
	must(t, err)
	raw, err := os.ReadFile(src)
	must(t, err)
	code := strings.Replace(string(raw), "import (", "import (\n\"crypto/tls\"\n\"crypto/x509\"\n", 1)
	const key = "http.ProxyURL(u),"
	if !strings.Contains(code, key) {
		t.Fatal("missing local transport")
	}
	code = strings.Replace(code, key, key+" TLSClientConfig: fixtureTLS(),", 1)
	code += fmt.Sprintf(`
func fixtureTLS() *tls.Config {
	cert,err := x509.ParseCertificate(%#v)
	if err != nil {panic(err)}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{RootCAs:roots,ServerName:"example.com"}
}
func init() {
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: fixtureTLS(),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn,error) {
			if addr == "raw.githubusercontent.com:443" {
				addr = %q
			}
			if !strings.HasPrefix(addr, "127.0.0.1:") {
				return nil,errors.New("unexpected external request")
			}
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
}
`, origin.Certificate().Raw, origin.Listener.Addr().String())
	local, overlay, bin := filepath.Join(dir, "fetch.go"), filepath.Join(dir, "overlay.json"), filepath.Join(dir, "panel")
	write(t, local, code)
	write(t, overlay, body(object{"Replace": object{src: local}}))
	cmd := exec.Command("go", "build", "-overlay", overlay, "-o", bin, "../../cmd/policygate")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(string(out))
	}
	return bin
}

func TestLocalRuleSetRouting(t *testing.T) {
	var calls, mirrors, originStatus, heads atomic.Int32
	var refused, mirrorDown atomic.Bool
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("proxy credentials reached origin")
		}
		switch {
		case r.Method == http.MethodHead && r.Host == "raw.githubusercontent.com":
			heads.Add(1)
			w.WriteHeader(int(originStatus.Load()))
		case r.Method == http.MethodGet && r.Host == "github.com" && strings.HasSuffix(r.URL.Path, "/geosite.dat"):
			fmt.Fprint(w, wire(10, wire(10, "SAMPLE")))
		case r.Method == http.MethodGet && r.Host == "api.github.com" && strings.HasSuffix(r.URL.Path, "/contents/rule/Surge"):
			fmt.Fprint(w, `[{"type":"dir","name":"Sample"}]`)
		default:
			t.Error("unexpected origin request")
			w.WriteHeader(404)
		}
	}))
	defer origin.Close()
	const credentials = "fixture-account:fixture-private"
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "CONNECT" || r.Header.Get("Proxy-Authorization") != auth {
			t.Error("missing authenticated CONNECT")
		}
		if refused.Load() {
			// A CONNECT status is not a TLS-authenticated origin status.
			http.Error(w, credentials, 404)
			return
		}
		dst, err := net.DialTimeout("tcp", origin.Listener.Addr().String(), time.Second)
		if err != nil {
			t.Error(err)
			return
		}
		defer dst.Close()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(dst, conn)
		io.Copy(conn, dst)
	}))
	defer proxy.Close()
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || !strings.HasPrefix(r.URL.Path, "/https://raw.githubusercontent.com/") || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected mirror request")
		}
		mirrors.Add(1)
		if mirrorDown.Load() {
			http.Error(w, credentials, http.StatusBadGateway)
			return
		}
		w.WriteHeader(200)
	}))
	defer mirror.Close()
	v := seed(t)
	write(t, filepath.Join(v.data, "singbox-overlay.json"), body(object{"inbounds": []object{{
		"type": "mixed", "listen": "127.0.0.1", "listen_port": proxy.Listener.Addr().(*net.TCPAddr).Port,
		"users": []object{{"username": "fixture-account", "password": "fixture-private"}},
	}}}))
	s := startBinary(t, rulesetTLSBinary(t, origin), v, "GATEWAY_DRIVER=native_agent", "GATEWAY_CTL_SOCKET="+filepath.Join(v.secrets, "ctl.sock"), "GATEWAY_API_URL=http://127.0.0.1:9095", "MIHOMO_BIN=missing-mihomo", "SINGBOX_BIN=missing-singbox")
	p := call(t, s, "GET", "policy", nil)["policy"].(object)
	p["settings"] = object{"ruleset_download_detour": "🚀 默认代理", "gh_proxy": mirror.URL + "/"}
	p["routes"] = []object{{"geosite": "cn", "to": "DIRECT"}, {"geosite": "github", "to": "DIRECT"}}
	p["dns"] = object{}
	check(t, call(t, s, "PUT", "policy", object{"policy": p})["compile"].(object), "ok", true)
	run := func(op string, passed bool, notice string) string {
		t.Helper()
		raw := s.expect(t, 200, "POST", "/api/publish/"+op, `{"check_remote":true,"check_router":false,"reload_gateway":false}`).body
		for _, secret := range []string{"fixture-account", "fixture-private", auth} {
			if strings.Contains(raw, secret) {
				t.Fatal("credentials in publish stream")
			}
		}
		_, result, ok := strings.Cut(raw, "event: result\ndata: ")
		if !ok {
			t.Fatal("missing result")
		}
		var res object
		must(t, json.Unmarshal([]byte(result), &res))
		check(t, res, "passed", passed)
		if op == "apply" {
			check(t, res, "applied", true)
		}
		logs := 0
		for _, line := range strings.Split(raw, "\n") {
			if strings.Contains(line, "自动复用本机网关代理") || strings.Contains(line, "临时回退至 gh_proxy") || strings.Contains(line, "回退直连校验") {
				logs++
				if !strings.Contains(line, notice) || !strings.Contains(line, `"step":1`) {
					t.Fatal("incorrect route notice")
				}
			}
		}
		if logs != 1 {
			t.Fatalf("got %d route notices", logs)
		}
		return raw
	}
	address := proxy.Listener.Addr().String()
	originStatus.Store(200)
	run("preview", true, address)
	if calls.Load() != 4 || mirrors.Load() != 0 {
		t.Fatal("unexpected probe counts")
	}
	refresh := call(t, s, "POST", "rulesets/refresh", object{})
	check(t, refresh, "last_refresh_via_proxy", true)
	check(t, refresh, "last_error", nil)
	if calls.Load() != 6 || strings.Contains(body(refresh), "fixture-") {
		t.Fatal("refresh missed local proxy or leaked credentials")
	}
	originStatus.Store(404)
	if !strings.Contains(run("preview", false, address), "HTTP 404") || mirrors.Load() != 0 {
		t.Fatal("origin 404 was masked")
	}
	refused.Store(true)
	heads.Store(0)
	mirrorDown.Store(true)
	if !strings.Contains(run("preview", false, "临时回退至 gh_proxy"), "HTTP 502") || heads.Load() != 0 {
		t.Fatal("mirror failure was hidden or retried")
	}
	proxy.Close() // TCP connection refused before CONNECT.
	originStatus.Store(200)
	mirrorDown.Store(false)
	mirrors.Store(0)
	probe := func() {
		t.Helper()
		reply := call(t, s, "POST", "policy/probe-ruleset", object{"category": "sample", "surge_list": []string{"Sample"}})
		if strings.Contains(body(reply), "fixture-") {
			t.Fatal("credentials in probe response")
		}
		for _, target := range []string{"singbox", "clash", "surge"} {
			check(t, reply["results"].(object)[target].(object), "ok", true)
		}
	}
	probe()
	if mirrors.Load() != 3 || heads.Load() != 0 {
		t.Fatal("single probe did not prefer the policy mirror")
	}
	p["settings"].(object)["gh_proxy"] = ""
	check(t, call(t, s, "PUT", "policy", object{"policy": p})["compile"].(object), "ok", true)
	probe()
	if heads.Load() != 3 || mirrors.Load() != 3 {
		t.Fatal("single probe did not retry directly once per URL")
	}
	raw := run("preview", true, "回退直连校验")
	if heads.Load() != 7 || mirrors.Load() != 3 || strings.Contains(raw, "自动复用") || strings.Contains(raw, address) {
		t.Fatal("incorrect direct fallback or misleading proxy notice")
	}
	p["settings"].(object)["gh_proxy"] = mirror.URL + "/"
	check(t, call(t, s, "PUT", "policy", object{"policy": p})["compile"].(object), "ok", true)
	mirrors.Store(0)
	run("apply", true, "临时回退至 gh_proxy")
	if mirrors.Load() != 4 {
		t.Fatal("missing temporary probes")
	}
	for _, name := range []string{"singbox.json", "clash.yaml"} {
		doc, err := os.ReadFile(filepath.Join(v.data, "live", "rendered", name))
		must(t, err)
		if strings.Contains(string(doc), mirror.URL) || !strings.Contains(string(doc), "https://raw.githubusercontent.com/") || !strings.Contains(string(doc), "🚀 默认代理") {
			t.Errorf("mirror changed %s", name)
		}
	}
}
