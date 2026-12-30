package diagnostics

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
)

func testDNS(t *testing.T, v4 string, rcode byte) string {
	t.Helper()
	return serveDNS(t, v4, rcode, rcode, 0)
}

// Truncate successful AAAA replies over UDP to exercise the TCP retry.
const silent = 255

func serveDNS(t *testing.T, v4 string, aCode, aaaaCode byte, delayA time.Duration) string {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenPacket("udp", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	answer := func(packet []byte, truncated bool) []byte {
		kind := packet[len(packet)-3]
		rcode := aCode
		if kind == 28 {
			rcode = aaaaCode
		}
		packet[2], packet[3] = 0x81, 0x80|rcode
		if rcode != 0 {
			return packet
		}
		if v4 == "" {
			return packet
		}
		ip := netip.MustParseAddr(v4)
		if kind == 28 {
			if truncated {
				packet[2] |= 2
				return packet
			}
			ip = netip.MustParseAddr("2001:db8::4")
		}
		packet[7] = 1
		packet = append(packet, 0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 1, 0, byte(len(ip.AsSlice())))
		return append(packet, ip.AsSlice()...)
	}
	go func() {
		for {
			packet := make([]byte, 512)
			n, addr, err := udp.ReadFrom(packet)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			if packet[n-3] == 28 && aaaaCode == silent || packet[n-3] == 1 && aCode == silent {
				continue
			}
			if packet[n-3] == 1 && delayA > 0 {
				time.Sleep(delayA)
			}
			udp.WriteTo(answer(packet[:n], true), addr)
		}
	}()
	go func() {
		for {
			conn, e := tcp.Accept()
			if e != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			var n uint16
			if binary.Read(conn, binary.BigEndian, &n) == nil {
				pkt := make([]byte, n)
				if _, e := io.ReadFull(conn, pkt); e == nil {
					reply := answer(pkt, false)
					conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(reply))))
					conn.Write(reply)
				}
			}
			conn.Close()
		}
	}()
	return tcp.Addr().String()
}

type recent struct{}

func (recent) RecentRoute(host, port string, _ time.Time) (string, []string) {
	if host == "www.example.test" && port == "80" {
		return "sample", []string{"edge", "web"}
	}
	return "", nil
}

func TestDomainDiagnostics(t *testing.T) {
	var dnsAddr atomic.Value
	dnsAddr.Store(testDNS(t, "192.0.2.8", 0))
	var rewritten atomic.Bool
	var requests, heads, tunnels atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.Host != "www.example.test" || r.RequestURI != "/" {
			t.Error("unexpected origin request")
		}
		heads.Add(1)
		w.Header().Set("Location", "http://127.0.0.1/")
		w.WriteHeader(302)
	}))
	defer origin.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tunnels.Add(1)
		if r.Method != "CONNECT" || r.Host != "www.example.test:80" {
			t.Error("expected original host in CONNECT")
			w.WriteHeader(400)
			return
		}
		dst, e := net.Dial("tcp", origin.Listener.Addr().String())
		if e != nil {
			t.Error(e)
			return
		}
		defer dst.Close()
		src, _, e := w.(http.Hijacker).Hijack()
		if e != nil {
			t.Error(e)
			return
		}
		defer src.Close()
		io.WriteString(src, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(dst, src)
		io.Copy(src, dst)
	}))
	defer proxy.Close()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/dns/status":
			json.NewEncoder(w).Encode(api.M{"running": true, "listen": dnsAddr.Load()})
		case "/v1/dns/rewrites":
			if rewritten.Load() {
				io.WriteString(w, `{"items":[{"domain":"*.example.test","answer":"192.0.2.8"}]}`)
			} else {
				io.WriteString(w, `{"items":[]}`)
			}
		case "/proxies":
			io.WriteString(w, `{"proxies":{"web":{"now":"region"},"region":{"now":"edge"},"edge":{"history":[{"delay":42}]}}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer control.Close()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	cfg := config.Settings{Embedded: true, DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{DNSProvider: "builtin", GatewayDriver: "native_agent", GatewayCtlToken: "fixture", GatewayCtlURL: control.URL, GatewayAPIURL: control.URL}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	if e := st.SaveOverlay(api.M{"inbounds": []any{api.M{"type": "mixed", "listen_port": proxy.Listener.Addr().(*net.TCPAddr).Port}}}); e != nil {
		t.Fatal(e)
	}
	if e := st.WritePolicy([]byte("routes: [{tag: sample, domain_suffix: [example.test], to: web}]\nscenes: [{name: web, options: [DIRECT]}]\nfinal: DIRECT")); e != nil {
		t.Fatal(e)
	}
	m := http.NewServeMux()
	drivers := &gwdriver.Manager{State: state}
	idx := rulesets.Register(m, state, drivers)
	RegisterDomain(m, drivers, idx, recent{})
	run := func() api.M {
		t.Helper()
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("POST", "/api/diagnostics/domain", strings.NewReader(`{"domain":"https://WWW.example.test/path","port":80}`)))
		var out api.M
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal(w.Body.String())
		}
		return out
	}
	out := run()
	p, d, x := api.Obj(out["policy"]), api.Obj(out["dns"]), api.Obj(out["probe"])
	if api.Obj(out["verdict"])["status"] != "ok" || p["target"] != "web" || p["live_group_now"] != "region" || p["live_exit_node"] != "edge" || api.Int(p["live_exit_delay_ms"]) != 42 ||
		len(api.Obj(p["per_client"])) != 3 || d["rcode"] != "NOERROR" || len(api.Arr(d["ips_v6"])) != 1 || d["rewrite_matched"] != false ||
		x["ok"] != true || api.Int(x["status_code"]) != 302 || x["observed_rule"] != "sample" || len(api.Arr(x["observed_chains"])) != 2 || heads.Load() != 1 {
		t.Fatal(out)
	}
	rewritten.Store(true)
	out = run()
	if api.Obj(out["dns"])["rewrite_matched"] != true || !strings.Contains(api.S(api.Obj(out["verdict"]), "summary"), "重写") {
		t.Fatal(out)
	}
	for _, tc := range []struct {
		name, addr, code, skip, status string
		rewrite                        bool
	}{
		{"cold A with silent AAAA", serveDNS(t, "192.0.2.8", 0, silent, 900*time.Millisecond), "NOERROR", "", "ok", false},
		{"AAAA failure", serveDNS(t, "192.0.2.8", 0, 2, 0), "NOERROR", "", "ok", false},
		{"AAAA only", serveDNS(t, "192.0.2.8", 2, 0, 0), "NOERROR", "", "ok", false},
		{"NXDOMAIN", testDNS(t, "192.0.2.8", 3), "NXDOMAIN", skipNoAddress, "error", false},
		{"empty", testDNS(t, "", 0), "NOERROR", skipNoAddress, "error", false},
		{"timeout", serveDNS(t, "192.0.2.8", silent, silent, 0), "", skipNoAddress, "warn", false},
		{"fake", testDNS(t, "198.18.0.2", 0), "NOERROR", skipFake, "warn", false},
		{"local rewrite", testDNS(t, netip.AddrFrom4([4]byte{10}).Next().String(), 0), "NOERROR", skipRewrite, "warn", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dnsAddr.Store(tc.addr)
			rewritten.Store(tc.rewrite)
			before := tunnels.Load()
			result := run()
			dns, probe, verdict := api.Obj(result["dns"]), api.Obj(result["probe"]), api.Obj(result["verdict"])
			if verdict["status"] != tc.status || api.S(dns, "rcode") != tc.code || api.S(probe, "skipped_reason") != tc.skip {
				t.Fatal(result)
			}
			if tc.skip == "" {
				if tunnels.Load() != before+1 || probe["ok"] != true || dns["error"] != nil {
					t.Fatal(result)
				}
			} else if tunnels.Load() != before || probe["available"] != false {
				t.Fatal("unexpected external probe", result)
			}
			if tc.status == "warn" && (verdict["summary"] != tc.skip || dns["error"] != nil) {
				t.Fatal(result)
			}
			if tc.code == "" && (dns["resolver"] != "" || dns["skipped_reason"] != "未检测到可用的网关 DNS" || dns["available"] != false) {
				t.Fatal(dns)
			}
		})
	}
	t.Run("split deployment bridge loopback skipped", func(t *testing.T) {
		state.Config.Embedded = false
		defer func() { state.Config.Embedded = true }()
		if err := state.Settings.SavePanelData(api.M{"gateway_api_url": "http://host.docker.internal:9095"}); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = state.Settings.SavePanelData(api.M{}) }()
		before := tunnels.Load()
		result := run()
		d, p := api.Obj(result["dns"]), api.Obj(result["probe"])
		if tunnels.Load() != before || d["resolver"] != "" || d["error"] != nil || d["skipped_reason"] != "未检测到可用的网关 DNS" ||
			p["available"] != false || p["error"] != nil || !strings.Contains(api.S(p, "skipped_reason"), "分离部署") ||
			api.Obj(result["verdict"])["status"] != "warn" {
			t.Fatal(result)
		}
	})
	t.Run("split deployment host-network loopback", func(t *testing.T) {
		state.Config.Embedded = false
		defer func() { state.Config.Embedded = true }()
		dnsAddr.Store(testDNS(t, "192.0.2.8", 0))
		rewritten.Store(false)
		before := tunnels.Load()
		result := run()
		d, p, v := api.Obj(result["dns"]), api.Obj(result["probe"]), api.Obj(result["verdict"])
		if tunnels.Load() != before+1 || d["available"] != true || d["rcode"] != "NOERROR" ||
			p["ok"] != true || v["status"] != "ok" {
			t.Fatal(result)
		}
	})
	before, originRequests := requests.Load(), heads.Load()
	if err := state.Settings.SavePanelData(api.M{"deployment_mode": "client_only"}); err != nil {
		t.Fatal(err)
	}
	out = run()
	if requests.Load() != before || heads.Load() != originRequests || api.Obj(out["policy"])["target"] != "web" || api.Obj(out["probe"])["available"] != false || api.S(api.Obj(out["dns"]), "skipped_reason") == "" {
		t.Fatal(out)
	}
	for _, tc := range []struct{ decision, target, extra string }{
		{"uncertain", "", ""},
		{"conditional", "GLOBAL", ", {domain_suffix: example.test, outbound: GLOBAL}"},
	} {
		raw := "routes: []\nfinal: DIRECT\nroute:\n  rules: [{source_ip_cidr: 192.0.2.0/24, action: reject}" + tc.extra + "]"
		if err := st.WritePolicy([]byte(raw)); err != nil {
			t.Fatal(err)
		}
		p := api.Obj(run()["policy"])
		if p["decision"] != tc.decision || p["target"] != tc.target || p["is_final_fallback"] != false ||
			api.Int(api.Obj(p["preceding_conditions"])["count"]) != 1 || requests.Load() != before || heads.Load() != originRequests {
			t.Fatal(p)
		}
		if tc.target == "" {
			if p["matched_rule"] != nil || p["possible_final"] != "DIRECT" || p["live_exit_node"] != "" || p["live_exit_delay_ms"] != nil || len(api.Arr(p["chain"])) != 0 {
				t.Fatal(p)
			}
		} else if r := api.Obj(p["matched_rule"]); r["source"] != "native" || api.Int(r["index"]) != -1 || api.Int(r["source_index"]) != 1 {
			t.Fatal(p)
		}
	}
}

func TestDomainSafety(t *testing.T) {
	for _, v := range []any{0, 22, 81, 443.2, "443", false, nil} {
		if host, _ := destination(api.M{"domain": "www.example.test", "port": v}); host != "" {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"127.0.0.1", "http://[::1]/", "::ffff:127.0.0.1", "::", "0.0.0.0", "fe80::1", "169.254.0.1", "localhost", "127.1", "0x7f000001", "bad host", ""} {
		if host, _ := destination(api.M{"domain": v}); host != "" {
			t.Fatal(v)
		}
	}
	if host, port := destination(api.M{"domain": "https://www.example.test:9999/path"}); host != "www.example.test" || port != "443" {
		t.Fatal(host, port)
	}
	if reason := (dnsResult{V4: []string{"192.0.2.1"}, V6: []string{"::1"}}).probeSkipReason(); reason == "" {
		t.Fatal("accepted local answer")
	}
}

func TestDomainSpecialAddresses(t *testing.T) {
	for _, text := range []string{"0.1.2.3", "127.0.0.1", "::1", "169.254.1.2", "fe80::7", "100.64.0.1", "100.127.255.255", "198.18.0.1", "198.19.255.255", "::ffff:198.19.0.1", "fd00::1",
		netip.AddrFrom4([4]byte{10}).Next().String(), netip.AddrFrom4([4]byte{172, 16}).Next().String(), netip.AddrFrom4([4]byte{192, 168}).Next().String()} {
		if !unsafeIP(netip.MustParseAddr(text)) {
			t.Error("unsafe address accepted", text)
		}
		if host, _ := destination(api.M{"domain": text}); host != "" {
			t.Error("unsafe literal accepted", text)
		}
	}
}

func TestStackDNS(t *testing.T) {
	rt := config.Runtime{GatewayAPIURL: "http://host.docker.internal:9095"}
	for _, listen := range []string{":53", "0.0.0.0:53", "[::]:53"} {
		if got := resolverAddress(listen, true, false, rt); got != "host.docker.internal:53" {
			t.Fatal(got)
		}
	}
	if got := resolverAddress("127.0.0.1:53", true, false, rt); got != "" {
		t.Fatal(got)
	}
	if got := resolverAddress("host.docker.internal", false, false, rt); got != "host.docker.internal:53" {
		t.Fatal(got)
	}
	rt.DiagDNSServer = testDNS(t, "192.0.2.21", 0)
	if d := gatewayDNS(context.Background(), nil, "example.test", "", false, rt); !d.Available || d.RCode != "NOERROR" || !strings.Contains(d.Resolver, "指定 DNS") {
		t.Fatal(d)
	}
	rt.DiagDNSServer = serveDNS(t, "", silent, silent, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if d := gatewayDNS(ctx, nil, "example.test", "", false, rt); d.Available || d.Error != "" || d.Resolver != "" || d.Skipped == "" || verdict(d, probeResult{})["status"] != "warn" {
		t.Fatal(d)
	}
}

func TestDNSErrorAndFake(t *testing.T) {
	d := queryPair(context.Background(), testDNS(t, "198.19.0.1", 0), "example.test")
	if !d.Fake || !d.Available || len(d.V6) != 1 {
		t.Fatal(d)
	}
	d = queryPair(context.Background(), testDNS(t, "192.0.2.1", 3), "example.test")
	if d.RCode != "NXDOMAIN" || verdict(d, probeResult{})["status"] != "error" {
		t.Fatal(d)
	}
}

func TestTimeoutVerdict(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(120 * time.Millisecond)
		w.WriteHeader(504)
	}))
	defer server.Close()
	mixed, _ := url.Parse(server.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	p := probeExit(ctx, "example.test", "443", dnsResult{V4: []string{"192.0.2.1"}}, mixed, nil)
	v := verdict(dnsResult{Available: true}, p)
	if p.OK || v["status"] != "error" || !strings.Contains(api.S(v, "summary"), "超时") {
		t.Fatal(p, v)
	}
}
