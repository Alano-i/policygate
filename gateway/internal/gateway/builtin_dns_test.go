package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func dnsTestQuery(name string, typ uint16, edns bool) []byte {
	b := appendDNSName([]byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, name)
	b = dnsBE.AppendUint16(b, typ)
	b = dnsBE.AppendUint16(b, 1)
	if edns {
		b[11] = 1
		b = append(b, 0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0)
	}
	return b
}

type fakeDNS struct {
	addr               string
	udpCount, tcpCount atomic.Int32
}

func (f *fakeDNS) answer(pkt []byte, tcp bool) []byte {
	q, err := parseDNS(pkt, false)
	if err != nil {
		return nil
	}
	if tcp {
		f.tcpCount.Add(1)
	} else {
		f.udpCount.Add(1)
	}
	switch q.name {
	case "timeout.test":
		return nil
	case "nx.test":
		return q.reply(pkt, 3, nil)
	case "truncated.test":
		if !tcp {
			return q.reply(pkt, dnsTC, nil)
		}
	case "id.test":
		pkt[0]++
	case "alias.test":
		return q.reply(pkt, 0, []dnsAnswer{{"CNAME", "target.test", 5}, {"AAAA", "2001:db8::7", 6}})
	}
	return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.7", 120}})
}

func startFakeDNS(t *testing.T) *fakeDNS {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	f := &fakeDNS{addr: tcp.Addr().String()}
	udp, err := net.ListenPacket("udp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := f.answer(buf[:n], false); out != nil {
				udp.WriteTo(out, addr)
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			if pkt, err := readDNSFrame(conn); err == nil {
				writeDNSFrame(conn, f.answer(pkt, true))
			}
			conn.Close()
		}
	}()
	return f
}

func startTestDNS(t *testing.T) (*Server, *fakeDNS) {
	t.Helper()
	f := startFakeDNS(t)
	cfg := Config{Token: "test-only", MaxRequestBytes: 512, DNS: builtinDNSConfig{
		Enabled: true, Listen: "127.0.0.1:0", Upstream: f.addr, LogCapacity: 200, Timeout: 300 * time.Millisecond,
		RewritesPath: filepath.Join(t.TempDir(), "rules.json"),
	}}
	s := NewServer(cfg, nil, nil, nil, "test")
	if err := s.dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.dns.Shutdown(context.Background()) })
	return s, f
}

func dnsExchangeErr(d *builtinDNS, network string, pkt []byte) (dnsMessage, error) {
	conn, err := net.DialTimeout(network, d.tcp.Addr().String(), time.Second)
	if err != nil {
		return dnsMessage{}, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	var reply []byte
	if network == "udp" {
		if _, err := conn.Write(pkt); err != nil {
			return dnsMessage{}, err
		}
		b := make([]byte, 65535)
		n, err := conn.Read(b)
		if err != nil {
			return dnsMessage{}, err
		}
		reply = b[:n]
	} else {
		if err := writeDNSFrame(conn, pkt); err != nil {
			return dnsMessage{}, err
		}
		reply, err = readDNSFrame(conn)
		if err != nil {
			return dnsMessage{}, err
		}
	}
	m, err := parseDNS(reply, true)
	if err != nil || m.id != dnsBE.Uint16(pkt) {
		return dnsMessage{}, fmt.Errorf("bad reply %x: %v", reply, err)
	}
	return m, nil
}

func dnsExchange(t *testing.T, d *builtinDNS, network string, pkt []byte) dnsMessage {
	t.Helper()
	m, err := dnsExchangeErr(d, network, pkt)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestBuiltinDNSRewrites(t *testing.T) {
	s, f := startTestDNS(t)
	d := s.dns
	for _, r := range []dnsRewrite{
		{"*.lan", "192.0.2.1"}, {"*.HOME.LAN.", "192.0.2.2"}, {"Exact.Home.LAN", "2001:db8::8"},
		{"both.home.lan", "192.0.2.3"}, {"both.home.lan", "2001:db8::3"}, {"alias.lan", "Target.Example."},
	} {
		if err := d.rules.change(nil, &r); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name  string
		typ   uint16
		value string
	}{
		{"a.lan", 1, "192.0.2.1"}, {"a.b.home.lan", 1, "192.0.2.2"}, {"x.home.lan", 28, ""},
		{"eXact.home.lan", 1, ""}, {"exact.home.lan", 28, "2001:db8::8"},
		{"both.home.lan", 1, "192.0.2.3"}, {"both.home.lan", 28, "2001:db8::3"},
		{"alias.lan", 1, "target.example"}, {"alias.lan", 28, "target.example"},
	} {
		for _, network := range []string{"tcp", "udp"} {
			m := dnsExchange(t, d, network, dnsTestQuery(c.name, c.typ, true))
			if m.flags != 0x8180 || m.udpSize != 1232 || m.do != 0x8000 {
				t.Fatalf("flags/OPT %+v", m)
			}
			if c.value == "" {
				if len(m.answers) != 0 {
					t.Fatalf("expected NODATA %+v", m)
				}
			} else if len(m.answers) != 1 || m.answers[0].Value != c.value || m.answers[0].TTL != 60 {
				t.Fatalf("%+v got %+v", c, m)
			}
		}
	}
	if f.udpCount.Load()+f.tcpCount.Load() != 0 {
		t.Fatal("local query leaked")
	}
	if _, hit := d.rules.current.Load().match(dnsMessage{name: "lan", class: 1}); hit {
		t.Fatal("wildcard matched apex")
	}
	for _, r := range []dnsRewrite{
		{"*.lan", "192.0.2.1"}, {"*.lan", "192.0.2.5"}, {"*.lan", "other.test"},
		{"a.*.lan", "foo.test"}, {"bad..test", "foo.test"}, {"-bad.test", "foo.test"},
		{"test.lan", "999.0.0.1"}, {"test.lan", "*.foo.test"}, {"test.lan", "foo bar"}, {"test.lan", "::1%eth0"},
	} {
		if d.rules.change(nil, &r) == nil {
			t.Fatalf("accepted %+v", r)
		}
	}
}

func TestBuiltinDNSForward(t *testing.T) {
	s, f := startTestDNS(t)
	d := s.dns
	for _, c := range []struct {
		network, name string
		code          uint16
		udp, tcp      int32
	}{
		{"udp", "box.test", 0, 1, 0}, {"tcp", "box.test", 0, 1, 1}, {"udp", "truncated.test", 0, 2, 2},
		{"udp", "timeout.test", 2, 3, 2}, {"tcp", "id.test", 2, 3, 3}, {"udp", "nx.test", 3, 4, 3},
	} {
		m := dnsExchange(t, d, c.network, dnsTestQuery(c.name, 1, false))
		if m.flags&15 != c.code || f.udpCount.Load() != c.udp || f.tcpCount.Load() != c.tcp {
			t.Fatalf("%+v got %+v", c, m)
		}
		if c.code == 0 && (len(m.answers) != 1 || m.answers[0].Value != "192.0.2.7") {
			t.Fatalf("missing answer: %+v", m)
		}
	}
	dnsExchange(t, d, "udp", dnsTestQuery("alias.test", 28, true))
	rows, total := d.log.query("", "error", 1, time.Time{})
	if total != 3 || len(rows) != 1 || rows[0].RCode != "NXDOMAIN" {
		t.Fatal(rows, total)
	}
	rows, total = d.log.query("ALIAS", "forwarded", 10, time.Time{})
	if total != 1 || len(rows[0].Answer) != 2 || rows[0].Answer[0].Type != "CNAME" || rows[0].Answer[1].Value != "2001:db8::7" {
		t.Fatal(rows)
	}
}

func TestBuiltinDNSWireValidation(t *testing.T) {
	pkt := dnsTestQuery("x.test", 1, true)
	for i := 0; i < len(pkt); i++ {
		if _, err := parseDNS(pkt[:i], false); err == nil {
			t.Fatalf("accepted prefix of %d bytes", i)
		}
	}
	for _, bad := range [][]byte{{0xc0, 12}, {0xff, 0xff}, {0xc0, 0}, {64}, {1, 'x', 0xc0, 12}} {
		b := append(bytes.Clone(pkt[:12]), bad...)
		b[11] = 0
		if _, err := parseDNS(append(b, 0, 1, 0, 1), false); err == nil {
			t.Fatal("invalid name")
		}
	}
	q, _ := parseDNS(pkt, false)
	alias := q.reply(pkt, 0, []dnsAnswer{{"CNAME", "target.test", 30}})
	compressed := append(bytes.Clone(alias[:q.end+10]), 0, 2, 0xc0, 14)
	compressed[11] = 0
	if m, err := parseDNS(compressed, true); err != nil || m.answers[0].Value != "test" {
		t.Fatalf("compressed CNAME: %+v %v", m, err)
	}
	compressed[len(compressed)-1] = byte(len(compressed) - 2)
	if _, err := parseDNS(compressed, true); err == nil {
		t.Fatal("CNAME pointer loop accepted")
	}
	for i := 0; i < len(alias); i++ {
		if _, err := parseDNS(alias[:i], true); err == nil {
			t.Fatal("truncated answer accepted")
		}
	}
}

func TestBuiltinDNSConcurrentLog(t *testing.T) {
	l := dnsQueryLog{entries: make([]dnsLogEntry, 200)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				l.add(dnsLogEntry{Client: "192.0.2.1", Question: dnsQuestion{Name: "box.test"}, Reason: "Rewrite", Status: "rewritten", RCode: "NOERROR", Elapsed: 1.5})
				l.query("BOX", "rewritten", 3, time.Time{})
				l.stats()
			}
		}()
	}
	wg.Wait()
	items, total := l.query("192.0.2", "all", 5, time.Time{})
	stats := l.stats()
	if len(items) != 5 || total != 200 || stats["num_rewritten"] != uint64(1600) || stats["avg_processing_time_ms"] != 1.5 {
		t.Fatal(stats)
	}
}

func dnsControl(t *testing.T, s *Server) func(string, string, string, int) map[string]any {
	t.Helper()
	// Keep the socket name under the Unix path limit on macOS.
	dir, err := os.MkdirTemp("/tmp", "dns-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "ctl")
	ln, err := listenUnixSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: s.Handler(transportUDS)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}, Timeout: 2 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	return func(method, path, body string, want int) map[string]any {
		t.Helper()
		req, err := http.NewRequest(method, "http://gateway/v1/dns/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if want != 401 {
			req.Header.Set("Authorization", "Bearer "+s.cfg.Token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var data map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&data); err != nil || resp.StatusCode != want {
			t.Fatalf("%s %s: %d %+v %v", method, path, resp.StatusCode, data, err)
		}
		return data
	}
}

func TestBuiltinDNSControl(t *testing.T) {
	s, f := startTestDNS(t)
	call := dnsControl(t, s)
	for _, path := range []string{"status", "rewrites", "querylog", "cache/clear"} {
		call("GET", path, "", 401)
	}
	call("POST", "rewrites", strings.Repeat(" ", 520)+"{}", 413)
	call("POST", "cache/clear", strings.Repeat(" ", 520)+"{}", 413)
	call("POST", "rewrites", `{"extra":1}`, 400)
	pkt := dnsTestQuery("box.test", 1, false)
	dnsExchange(t, s.dns, "udp", pkt)
	pkt[1]++
	dnsExchange(t, s.dns, "udp", pkt)
	status := call("GET", "status", "", 200)
	if status["enabled"] != true || status["running"] != true || status["cache_entries"] != float64(1) || f.udpCount.Load() != 1 {
		t.Fatal(status)
	}
	call("POST", "cache/clear", "", 200)
	dnsExchange(t, s.dns, "udp", pkt)
	if f.udpCount.Load() != 2 {
		t.Fatal("cache not cleared")
	}
	old := `{"domain":"box.test","answer":"192.0.2.1"}`
	next := `{"domain":"box.test","answer":"192.0.2.2"}`
	call("POST", "rewrites", old, 200)
	call("POST", "rewrites", old, 400)
	if call("GET", "status", "", 200)["cache_entries"] != float64(0) {
		t.Fatal("stale cache")
	}
	if m := dnsExchange(t, s.dns, "udp", pkt); m.answers[0].Value != "192.0.2.1" {
		t.Fatal(m)
	}
	call("PUT", "rewrites", fmt.Sprintf(`{"target":%s,"update":%s}`, old, next), 200)
	if m := dnsExchange(t, s.dns, "tcp", pkt); m.answers[0].Value != "192.0.2.2" {
		t.Fatal(m)
	}
	stats := call("GET", "status", "", 200)
	if stats["num_dns_queries"] != float64(5) || stats["num_rewritten"] != float64(2) || stats["rewrites_count"] != float64(1) {
		t.Fatal(stats)
	}
	rows := call("GET", "querylog?response_status=rewritten&search=BOX&limit=1", "", 200)
	if rows["total"] != float64(2) || len(rows["items"].([]any)) != 1 {
		t.Fatal(rows)
	}
	file := s.cfg.DNS.RewritesPath
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	loaded := dnsRuleStore{path: file}
	if err := loaded.load(); err != nil || loaded.current.Load().list[0].Answer != "192.0.2.2" {
		t.Fatal("reload", err)
	}
	loaded.path = filepath.Join(file, "unwritable")
	if err := loaded.change(&dnsRewrite{"box.test", "192.0.2.2"}, nil); err != errDNSPersist || len(loaded.current.Load().list) != 1 {
		t.Fatal("failed write changed live snapshot")
	}
	call("DELETE", "rewrites", next, 200)
	if len(call("GET", "rewrites", "", 200)["items"].([]any)) != 0 {
		t.Fatal("delete")
	}
	if m := dnsExchange(t, s.dns, "udp", pkt); m.answers[0].Value != "192.0.2.7" {
		t.Fatal(m)
	}
}

func TestBuiltinDNSDisabled(t *testing.T) {
	for _, key := range []string{"ENABLED", "LISTEN", "UPSTREAM", "FALLBACK_UPSTREAMS", "LOG_CAPACITY", "UPSTREAM_TIMEOUT_MS", "REWRITES_PATH"} {
		t.Setenv("GATEWAY_BUILTIN_DNS_"+key, "")
	}
	cfg := LoadConfig()
	if cfg.DNS.Enabled || cfg.DNS.Listen != ":53" || cfg.DNS.Upstream != "127.0.0.1:1053" || len(cfg.DNS.FallbackUpstreams) != 0 || cfg.DNS.LogCapacity != 10000 || cfg.DNS.Timeout != 4*time.Second {
		t.Fatal(cfg.DNS)
	}
	cfg.Token = "test-only"
	s := NewServer(cfg, nil, nil, nil, "test")
	if err := s.dns.Start(); err != nil || s.dns.tcp != nil || s.dns.udp != nil {
		t.Fatal("disabled DNS listened")
	}
	call := dnsControl(t, s)
	status := call("GET", "status", "", 200)
	if status["enabled"] != false || status["running"] != false || status["primary_degraded"] != false {
		t.Fatal(status)
	}
	if fallbacks, ok := status["fallback_upstreams"].([]any); !ok || len(fallbacks) != 0 {
		t.Fatalf("expected empty fallback_upstreams array, got %#v", status["fallback_upstreams"])
	}
	call("GET", "querylog", "", 503)
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "true")
	t.Setenv("GATEWAY_BUILTIN_DNS_LOG_CAPACITY", "50001")
	if cfg := LoadConfig(); !cfg.DNS.Enabled || cfg.DNS.LogCapacity != 10000 {
		t.Fatal(cfg.DNS)
	}
}

func TestBuiltinDNSShutdown(t *testing.T) {
	s, _ := startTestDNS(t)
	conn, err := net.Dial("tcp", s.dns.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 2; i++ {
		if err := writeDNSFrame(conn, dnsTestQuery("box.test", 1, false)); err != nil {
			t.Fatal(err)
		}
		if _, err := readDNSFrame(conn); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.dns.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle TCP socket still open")
	}
}

func TestBuiltinDNSCacheLifetime(t *testing.T) {
	pkt := dnsTestQuery("cached.test", 1, false)
	q, err := parseDNS(pkt, false)
	if err != nil {
		t.Fatal(err)
	}
	out := q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.4", 60}})
	m, err := parseDNS(out, true)
	if err != nil {
		t.Fatal(err)
	}
	key := string(pkt[2:])
	cache := dnsCache{entries: make(map[string]dnsCacheEntry)}
	_, _, _, generation := cache.lookup(key, q)
	cache.put(key, generation, q, m, out, "223.5.5.5:53", "Fallback")
	entry := cache.entries[key]
	entry.stored = time.Now().Add(-10 * time.Second)
	cache.entries[key] = entry
	q.id++
	hit, hitUpstream, hitReason, _ := cache.lookup(key, q)
	got, err := parseDNS(hit, true)
	if err != nil || got.id != q.id || len(got.answers) != 1 || got.answers[0].TTL != 50 || hitUpstream != "223.5.5.5:53" || hitReason != "Fallback" {
		t.Fatalf("cached reply %+v upstream=%q reason=%q, %v", got, hitUpstream, hitReason, err)
	}
	entry.stored = time.Now().Add(-61 * time.Second)
	cache.entries[key] = entry
	if expired, _, _, _ := cache.lookup(key, q); expired != nil {
		t.Fatal("served expired entry")
	}
	cache.clear()
	cache.put(key, generation, q, m, out, "223.5.5.5:53", "Fallback")
	if cache.size() != 0 {
		t.Fatal("stale in-flight response repopulated cache")
	}
}

type customFakeDNS struct {
	addr               string
	udpCount, tcpCount atomic.Int32
}

func startCustomFakeDNS(t *testing.T, handler func(q dnsMessage, pkt []byte, tcp bool) []byte) *customFakeDNS {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	f := &customFakeDNS{addr: tcp.Addr().String()}
	udp, err := net.ListenPacket("udp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			go func() {
				q, err := parseDNS(pkt, false)
				if err != nil {
					return
				}
				f.udpCount.Add(1)
				if out := handler(q, pkt, false); out != nil {
					udp.WriteTo(out, addr)
				}
			}()
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(2 * time.Second))
				pkt, err := readDNSFrame(c)
				if err != nil {
					return
				}
				q, err := parseDNS(pkt, false)
				if err != nil {
					return
				}
				f.tcpCount.Add(1)
				if out := handler(q, pkt, true); out != nil {
					writeDNSFrame(c, out)
				}
			}(conn)
		}
	}()
	return f
}

func startTestDNSWithFallbacks(t *testing.T, upstream string, fallbacks []string, threshold int, cooldown, timeout time.Duration) *Server {
	t.Helper()
	cfg := Config{Token: "test-only", MaxRequestBytes: 512, DNS: builtinDNSConfig{
		Enabled:           true,
		Listen:            "127.0.0.1:0",
		Upstream:          upstream,
		FallbackUpstreams: fallbacks,
		LogCapacity:       200,
		Timeout:           timeout,
		FailoverThreshold: threshold,
		FailoverCooldown:  cooldown,
		RewritesPath:      filepath.Join(t.TempDir(), "rules.json"),
	}}
	s := NewServer(cfg, nil, nil, nil, "test")
	if err := s.dns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.dns.Shutdown(context.Background()) })
	return s
}

func TestBuiltinDNSFallbackConfigAndFailClosed(t *testing.T) {
	t.Setenv("GATEWAY_BUILTIN_DNS_ENABLED", "1")
	t.Setenv("GATEWAY_BUILTIN_DNS_UPSTREAM", " 127.0.0.1:1053 ")
	t.Setenv("GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS", " 223.5.5.5 , , 223.5.5.5:53 , 127.0.0.1:1053 , 2001:4860:4860::8888 , [2001:4860:4860::8888]:53 , 1.1.1.1:5353 ")
	cfg := LoadConfig()
	want := []string{"223.5.5.5:53", "[2001:4860:4860::8888]:53", "1.1.1.1:5353"}
	if cfg.DNS.Upstream != "127.0.0.1:1053" || len(cfg.DNS.FallbackUpstreams) != len(want) {
		t.Fatalf("unexpected DNS config: %+v", cfg.DNS)
	}
	for i := range want {
		if cfg.DNS.FallbackUpstreams[i] != want[i] {
			t.Fatalf("fallback[%d] = %q, want %q", i, cfg.DNS.FallbackUpstreams[i], want[i])
		}
	}

	// Primary bare IP also gets :53 and deduplicates against fallback.
	t.Setenv("GATEWAY_BUILTIN_DNS_UPSTREAM", "223.5.5.5")
	t.Setenv("GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS", "223.5.5.5:53, 119.29.29.29")
	cfg = LoadConfig()
	if cfg.DNS.Upstream != "223.5.5.5:53" || len(cfg.DNS.FallbackUpstreams) != 1 || cfg.DNS.FallbackUpstreams[0] != "119.29.29.29:53" {
		t.Fatalf("unexpected bare IP config: %+v", cfg.DNS)
	}

	// Env fallback list caps at maxBuiltinDNSFallbackUpstreams (5) after dedup & excluding primary.
	t.Setenv("GATEWAY_BUILTIN_DNS_UPSTREAM", "127.0.0.1:1053")
	t.Setenv("GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS", "127.0.0.1:1053,1.1.1.1,1.1.1.1:53,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,6.6.6.6,7.7.7.7")
	cfg = LoadConfig()
	wantCapped := []string{"1.1.1.1:53", "2.2.2.2:53", "3.3.3.3:53", "4.4.4.4:53", "5.5.5.5:53"}
	if len(cfg.DNS.FallbackUpstreams) != maxBuiltinDNSFallbackUpstreams {
		t.Fatalf("expected %d capped fallbacks, got %+v", maxBuiltinDNSFallbackUpstreams, cfg.DNS.FallbackUpstreams)
	}
	for i := range wantCapped {
		if cfg.DNS.FallbackUpstreams[i] != wantCapped[i] {
			t.Fatalf("capped fallback[%d] = %q, want %q", i, cfg.DNS.FallbackUpstreams[i], wantCapped[i])
		}
	}

	// Fail-Closed: invalid fallback upstream must reject Start().
	for _, bad := range []string{"1.2.3.4:99999", "bad::addr::1", "http://1.1.1.1", "127.0.0.1:0", "127.0.0.1:abc"} {
		d := newBuiltinDNS(builtinDNSConfig{
			Enabled:           true,
			Listen:            "127.0.0.1:0",
			Upstream:          "127.0.0.1:1053",
			FallbackUpstreams: []string{"223.5.5.5", bad},
			LogCapacity:       200,
			Timeout:           200 * time.Millisecond,
			RewritesPath:      filepath.Join(t.TempDir(), "rules.json"),
		})
		if err := d.Start(); err == nil {
			d.Shutdown(context.Background())
			t.Fatalf("Start() accepted invalid fallback upstream %q", bad)
		}
		if d.running.Load() || d.tcp != nil || d.udp != nil {
			t.Fatalf("failed Start() left listeners active for %q", bad)
		}
	}
}

func TestBuiltinDNSFallbackBehavior(t *testing.T) {
	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		switch q.name {
		case "ok.test":
			return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.10", 60}})
		case "timeout.test":
			return nil
		case "servfail.test":
			return q.reply(pkt, 2, nil)
		case "refused.test":
			return q.reply(pkt, 5, nil)
		case "nx.test":
			return q.reply(pkt, 3, nil)
		case "nodata.test":
			return q.reply(pkt, 0, nil)
		case "formerr.test":
			return q.reply(pkt, 1, nil)
		case "notimp.test":
			return q.reply(pkt, 4, nil)
		case "allfail-timeout.test":
			return nil
		case "allfail-servfail.test":
			return q.reply(pkt, 2, nil)
		case "tc-fallback.test":
			return q.reply(pkt, 2, nil)
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.10", 60}})
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		switch q.name {
		case "allfail-timeout.test":
			return nil
		case "allfail-servfail.test":
			return q.reply(pkt, 2, nil)
		case "tc-fallback.test":
			if !tcp {
				return q.reply(pkt, dnsTC, nil)
			}
			return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.99", 60}})
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.20", 60}})
	})

	// Large threshold so circuit breaker stays closed during these per-response checks.
	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 100, time.Minute, 120*time.Millisecond)
	d := s.dns

	// 1. Healthy primary must not touch fallback.
	m := dnsExchange(t, d, "udp", dnsTestQuery("ok.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.10" {
		t.Fatalf("healthy primary reply: %+v", m)
	}
	if fallback.udpCount.Load()+fallback.tcpCount.Load() != 0 {
		t.Fatalf("fallback touched on healthy primary")
	}

	// 2. Primary timeout falls back, logs Fallback + fallback addr, matches status=processed, and does NOT cache.
	cacheBeforeFallback := d.cache.size()
	timeoutPkt := dnsTestQuery("timeout.test", 1, false)
	m = dnsExchange(t, d, "udp", timeoutPkt)
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.20" {
		t.Fatalf("timeout fallback reply: %+v", m)
	}
	rows, total := d.log.query("timeout.test", "processed", 10, time.Time{})
	if total != 1 || len(rows) != 1 || rows[0].Reason != "Fallback" || rows[0].Upstream != fallback.addr || rows[0].Status != "forwarded" || rows[0].Cached {
		t.Fatalf("unexpected fallback querylog: total=%d rows=%+v", total, rows)
	}
	if d.cache.size() != cacheBeforeFallback {
		t.Fatalf("fallback response must not be written to cache: before=%d after=%d", cacheBeforeFallback, d.cache.size())
	}
	// Second identical query must NOT hit cache; it tries primary again and falls back with cached=false.
	pBefore, fbBefore := primary.udpCount.Load(), fallback.udpCount.Load()
	timeoutPkt[1]++
	m = dnsExchange(t, d, "udp", timeoutPkt)
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.20" {
		t.Fatalf("second fallback reply: %+v", m)
	}
	if primary.udpCount.Load() != pBefore+1 || fallback.udpCount.Load() != fbBefore+1 {
		t.Fatalf("expected fallback reply not cached: primary=%d->%d fallback=%d->%d", pBefore, primary.udpCount.Load(), fbBefore, fallback.udpCount.Load())
	}
	cachedRows, cachedTotal := d.log.query("timeout.test", "cached", 10, time.Time{})
	if cachedTotal != 0 || len(cachedRows) != 0 {
		t.Fatalf("fallback reply unexpectedly served from cache: total=%d rows=%+v", cachedTotal, cachedRows)
	}

	// 3. SERVFAIL and REFUSED trigger fallback.
	for _, name := range []string{"servfail.test", "refused.test"} {
		m = dnsExchange(t, d, "udp", dnsTestQuery(name, 1, false))
		if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.20" {
			t.Fatalf("%s did not fall back: %+v", name, m)
		}
	}

	// 4. NXDOMAIN, NODATA, FORMERR, NOTIMP must NOT trigger fallback.
	fbBefore = fallback.udpCount.Load() + fallback.tcpCount.Load()
	for _, c := range []struct {
		name string
		code uint16
	}{
		{"nx.test", 3},
		{"nodata.test", 0},
		{"formerr.test", 1},
		{"notimp.test", 4},
	} {
		m = dnsExchange(t, d, "udp", dnsTestQuery(c.name, 1, false))
		if m.flags&15 != c.code || len(m.answers) != 0 {
			t.Fatalf("%s got %+v", c.name, m)
		}
	}
	if fallback.udpCount.Load()+fallback.tcpCount.Load() != fbBefore {
		t.Fatalf("fallback was called for non-failover response")
	}

	// 5. All upstreams failing returns SERVFAIL and does not cache.
	cacheBefore := d.cache.size()
	for _, name := range []string{"allfail-timeout.test", "allfail-servfail.test"} {
		m = dnsExchange(t, d, "udp", dnsTestQuery(name, 1, false))
		if m.flags&15 != 2 {
			t.Fatalf("%s expected SERVFAIL, got %+v", name, m)
		}
		rows, _ := d.log.query(name, "all", 1, time.Time{})
		if len(rows) != 1 || rows[0].Reason != "UpstreamError" || rows[0].Status != "servfail" {
			t.Fatalf("%s bad log entry: %+v", name, rows)
		}
	}
	if d.cache.size() != cacheBefore {
		t.Fatalf("failed upstream response was cached")
	}

	// 8. Fallback returning UDP TC=1 retries TCP on the same fallback upstream.
	tcpBefore := fallback.tcpCount.Load()
	m = dnsExchange(t, d, "udp", dnsTestQuery("tc-fallback.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.99" || fallback.tcpCount.Load() != tcpBefore+1 {
		t.Fatalf("TC retry on fallback failed: %+v tcp=%d", m, fallback.tcpCount.Load())
	}
}

func TestBuiltinDNSCircuitBreakerAndHalfOpen(t *testing.T) {
	var primaryDown atomic.Bool
	var fallbackDown atomic.Bool
	var probeDelay atomic.Int64 // milliseconds
	primaryDown.Store(true)

	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		if delay := probeDelay.Load(); delay > 0 {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
		if primaryDown.Load() {
			return nil // simulate transport timeout
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.1", 60}})
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		if fallbackDown.Load() {
			return q.reply(pkt, 2, nil)
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.2", 60}})
	})

	cooldown := 120 * time.Millisecond
	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 3, cooldown, 120*time.Millisecond)
	d := s.dns
	call := dnsControl(t, s)

	// 3 consecutive primary failures open the circuit breaker.
	for i := 0; i < 3; i++ {
		m := dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("fail-%d.test", i), 1, false))
		if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.2" {
			t.Fatalf("expected fallback answer on fail %d: %+v", i, m)
		}
	}
	if primary.udpCount.Load() != 3 {
		t.Fatalf("expected 3 primary attempts, got %d", primary.udpCount.Load())
	}

	// Status API reports primary_degraded=true and fallback_upstreams.
	status := call("GET", "status", "", 200)
	if status["primary_degraded"] != true {
		t.Fatalf("expected primary_degraded=true, got %+v", status)
	}
	fbs, ok := status["fallback_upstreams"].([]any)
	if !ok || len(fbs) != 1 || fbs[0] != fallback.addr {
		t.Fatalf("unexpected fallback_upstreams: %#v", status["fallback_upstreams"])
	}

	// While open, queries skip primary and hit fallback directly.
	for i := 0; i < 3; i++ {
		m := dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("open-%d.test", i), 1, false))
		if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.2" {
			t.Fatalf("expected fallback answer while open: %+v", m)
		}
	}
	if primary.udpCount.Load() != 3 {
		t.Fatalf("primary was called while circuit was open: %d", primary.udpCount.Load())
	}

	// If all fallbacks fail during open state, last-resort retries primary (and recovers when primary is up).
	primaryDown.Store(false)
	fallbackDown.Store(true)
	m := dnsExchange(t, d, "udp", dnsTestQuery("last-resort.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.1" {
		t.Fatalf("last-resort primary retry failed: %+v", m)
	}
	if call("GET", "status", "", 200)["primary_degraded"] != false {
		t.Fatal("circuit should close after last-resort primary success")
	}

	// Re-open circuit to test failed half-open probe re-extending cooldown, then half-open single-probe recovery.
	fallbackDown.Store(false)
	primaryDown.Store(true)
	for i := 0; i < 3; i++ {
		dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("reopen-%d.test", i), 1, false))
	}
	if call("GET", "status", "", 200)["primary_degraded"] != true {
		t.Fatal("expected circuit re-opened")
	}
	// Let cooldown expire while primary is still down -> single probe fails, re-opens circuit, client served by fallback.
	time.Sleep(cooldown + 25*time.Millisecond)
	m = dnsExchange(t, d, "udp", dnsTestQuery("failed-probe.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.2" {
		t.Fatalf("expected fallback answer on failed probe: %+v", m)
	}
	if call("GET", "status", "", 200)["primary_degraded"] != true {
		t.Fatal("expected primary_degraded=true after failed half-open probe")
	}
	primaryBeforeProbe := primary.udpCount.Load()

	// Primary recovers with slight latency; wait for cooldown expiry and fire concurrent requests.
	primaryDown.Store(false)
	probeDelay.Store(60)
	time.Sleep(cooldown + 25*time.Millisecond)

	const concurrency = 8
	var wg sync.WaitGroup
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			reply, err := dnsExchangeErr(d, "udp", dnsTestQuery(fmt.Sprintf("probe-%d.test", idx), 1, false))
			if err != nil {
				errs <- fmt.Errorf("probe-%d exchange error: %w", idx, err)
				return
			}
			if reply.flags&15 != 0 || len(reply.answers) != 1 {
				errs <- fmt.Errorf("probe-%d failed: %+v", idx, reply)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	probeDelay.Store(0)

	// Only 1 request should have probed primary while concurrent requests went to fallback.
	probed := primary.udpCount.Load() - primaryBeforeProbe
	if probed != 1 {
		t.Fatalf("expected exactly 1 half-open probe to primary, got %d", probed)
	}
	if call("GET", "status", "", 200)["primary_degraded"] != false {
		t.Fatal("expected primary_degraded=false after successful half-open probe")
	}

	// Subsequent query uses recovered primary.
	m = dnsExchange(t, d, "udp", dnsTestQuery("recovered.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.1" {
		t.Fatalf("expected primary answer after recovery: %+v", m)
	}
}

func TestBuiltinDNSPrimaryDegradedDuringInFlightProbe(t *testing.T) {
	var primaryDown atomic.Bool
	primaryDown.Store(true)
	probeEntered := make(chan struct{}, 1)
	releaseProbe := make(chan struct{})
	var gateProbe atomic.Bool

	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		if gateProbe.Load() {
			select {
			case probeEntered <- struct{}{}:
			default:
			}
			<-releaseProbe
		}
		if primaryDown.Load() {
			return nil // simulate transport timeout
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.1", 60}})
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.2", 60}})
	})

	cooldown := 80 * time.Millisecond
	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 2, cooldown, 250*time.Millisecond)
	d := s.dns
	call := dnsControl(t, s)

	for i := 0; i < 2; i++ {
		dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("open-%d.test", i), 1, false))
	}
	if call("GET", "status", "", 200)["primary_degraded"] != true {
		t.Fatal("expected primary_degraded=true after opening breaker")
	}

	// Expire cooldown, allow primary to recover, but pause the half-open probe in flight.
	primaryDown.Store(false)
	gateProbe.Store(true)
	time.Sleep(cooldown + 25*time.Millisecond)

	probeDone := make(chan error, 1)
	go func() {
		reply, err := dnsExchangeErr(d, "udp", dnsTestQuery("inflight-probe.test", 1, false))
		if err != nil {
			probeDone <- err
			return
		}
		if reply.flags&15 != 0 || len(reply.answers) != 1 || reply.answers[0].Value != "192.0.2.1" {
			probeDone <- fmt.Errorf("unexpected probe reply: %+v", reply)
			return
		}
		probeDone <- nil
	}()

	select {
	case <-probeEntered:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for half-open probe to enter primary")
	}

	// While half-open probe is in flight, primaryDegraded() must remain true.
	if !d.primaryDegraded() || call("GET", "status", "", 200)["primary_degraded"] != true {
		close(releaseProbe)
		t.Fatal("expected primary_degraded=true while half-open probe is in flight")
	}

	// Concurrent query during in-flight probe must bypass primary and hit fallback.
	fbReply := dnsExchange(t, d, "udp", dnsTestQuery("during-probe.test", 1, false))
	if fbReply.flags&15 != 0 || len(fbReply.answers) != 1 || fbReply.answers[0].Value != "198.51.100.2" {
		close(releaseProbe)
		t.Fatalf("expected fallback reply during in-flight probe, got %+v", fbReply)
	}

	close(releaseProbe)
	if err := <-probeDone; err != nil {
		t.Fatal(err)
	}
	if d.primaryDegraded() || call("GET", "status", "", 200)["primary_degraded"] != false {
		t.Fatal("expected primary_degraded=false after half-open probe succeeded")
	}
}

func TestBuiltinDNSFailedReplyUpstreamAndRefusedStatus(t *testing.T) {
	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		switch q.name {
		case "refused-then-timeout.test":
			return q.reply(pkt, 5, nil) // REFUSED
		case "servfail-then-timeout.test":
			return q.reply(pkt, 2, nil) // SERVFAIL
		case "all-timeout.test":
			return nil
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.1", 60}})
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return nil // always times out
	})

	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 100, time.Minute, 100*time.Millisecond)
	d := s.dns

	// Primary returns REFUSED, fallback times out -> client receives REFUSED wire packet from primary,
	// and querylog records primary.addr with status="refused" and rcode="REFUSED".
	m := dnsExchange(t, d, "udp", dnsTestQuery("refused-then-timeout.test", 1, false))
	if m.flags&15 != 5 {
		t.Fatalf("expected REFUSED rcode 5, got %+v", m)
	}
	rows, total := d.log.query("refused-then-timeout.test", "refused", 10, time.Time{})
	if total != 1 || len(rows) != 1 || rows[0].Status != "refused" || rows[0].RCode != "REFUSED" || rows[0].Upstream != primary.addr || rows[0].Reason != "UpstreamError" {
		t.Fatalf("unexpected refused log entry: total=%d rows=%+v", total, rows)
	}
	errRows, errTotal := d.log.query("refused-then-timeout.test", "error", 10, time.Time{})
	if errTotal != 1 || len(errRows) != 1 {
		t.Fatalf("expected status=error to include refused entry: total=%d rows=%+v", errTotal, errRows)
	}

	// Primary returns SERVFAIL, fallback times out -> querylog records primary.addr (source of forwarded wire).
	m = dnsExchange(t, d, "udp", dnsTestQuery("servfail-then-timeout.test", 1, false))
	if m.flags&15 != 2 {
		t.Fatalf("expected SERVFAIL rcode 2, got %+v", m)
	}
	rows, _ = d.log.query("servfail-then-timeout.test", "servfail", 10, time.Time{})
	if len(rows) != 1 || rows[0].Upstream != primary.addr || rows[0].RCode != "SERVFAIL" || rows[0].Status != "servfail" {
		t.Fatalf("unexpected servfail log entry: %+v", rows)
	}

	// Both time out (no wire response) -> synthetic SERVFAIL logged with last attempted upstream (fallback).
	m = dnsExchange(t, d, "udp", dnsTestQuery("all-timeout.test", 1, false))
	if m.flags&15 != 2 {
		t.Fatalf("expected synthetic SERVFAIL rcode 2, got %+v", m)
	}
	rows, _ = d.log.query("all-timeout.test", "all", 10, time.Time{})
	if len(rows) != 1 || rows[0].Upstream != fallback.addr || rows[0].Status != "servfail" {
		t.Fatalf("unexpected all-timeout log entry: %+v", rows)
	}
}

func TestValidateDNSUpstream(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:1053", "127.0.0.1:1053"},
		{" 223.5.5.5 ", "223.5.5.5:53"},
		{"2001:4860:4860::8888", "[2001:4860:4860::8888]:53"},
		{"[2001:4860:4860::8888]", "[2001:4860:4860::8888]:53"},
		{"[2001:4860:4860:0:0:0:0:8888]:5353", "[2001:4860:4860::8888]:5353"},
		{"[::1]:53", "[::1]:53"},
		{"dns.google", "dns.google:53"},
		{"DNS.Google.:5353", "dns.google:5353"},
		{"localhost:1053", "localhost:1053"},
		{"localhost", "localhost:53"},
	}
	for _, tc := range valid {
		got, err := validateDNSUpstream(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("validateDNSUpstream(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"http://1.1.1.1",
		"1.1.1.1/dns-query",
		"1.1.1.1 2.2.2.2",
		"1.1.1.1\n2.2.2.2",
		"127.0.0.1:0",
		"127.0.0.1:65536",
		"1.2.3.4:99999",
		"127.0.0.1:abc",
		"127.0.0.1:+53",
		"127.0.0.1:",
		":53",
		"fe80::1%eth0",
		"[fe80::1%eth0]:53",
		"[127.0.0.1]:53",
		"[dns.google]:53",
		"bad::addr::1",
		"999.999.999.999:53",
		"1.2.3.4.5",
		"-bad.example:53",
		"0.0.0.0",
		"0.0.0.0:53",
		"::",
		"[::]",
		"[::]:53",
		"::ffff:0.0.0.0",
		"[::ffff:0.0.0.0]:53",
		"224.0.0.1",
		"224.0.0.251:5353",
		"ff02::fb",
		"[ff02::fb]:53",
		"::ffff:224.0.0.1",
		"[::ffff:224.0.0.1]:53",
		"255.255.255.255",
		"255.255.255.255:53",
		"::ffff:255.255.255.255",
		"[::ffff:255.255.255.255]:53",
	}
	for _, bad := range invalid {
		if got, err := validateDNSUpstream(bad); err == nil {
			t.Fatalf("validateDNSUpstream(%q) unexpectedly succeeded with %q", bad, got)
		}
	}
}

func TestBuiltinDNSFallbackNotCachedOnPrimaryRecovery(t *testing.T) {
	var primaryTimeout atomic.Bool
	primaryTimeout.Store(true)
	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		if primaryTimeout.Load() {
			return nil
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.50", 300}})
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.50", 3600}})
	})

	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 10, time.Minute, 80*time.Millisecond)
	d := s.dns

	// Primary times out once -> served by fallback, not written to cache.
	pkt := dnsTestQuery("recover.test", 1, false)
	m := dnsExchange(t, d, "udp", pkt)
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.50" {
		t.Fatalf("expected fallback reply, got %+v", m)
	}
	if d.cache.size() != 0 {
		t.Fatalf("expected empty cache after fallback, got %d entries", d.cache.size())
	}

	// Primary recovers immediately -> same domain query hits primary directly (not polluted by fallback TTL) with cached=false.
	primaryTimeout.Store(false)
	pkt[1]++
	m = dnsExchange(t, d, "udp", pkt)
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.50" {
		t.Fatalf("expected recovered primary reply, got %+v", m)
	}
	rows, total := d.log.query("recover.test", "all", 2, time.Time{})
	if total != 2 || len(rows) != 2 || rows[0].Reason != "Upstream" || rows[0].Upstream != primary.addr || rows[0].Cached {
		t.Fatalf("unexpected querylog after recovery: total=%d rows=%+v", total, rows)
	}
}

func TestBuiltinDNSServfailRefusedDoNotTripBreakerAndHalfOpenProbe(t *testing.T) {
	var mode atomic.Int32 // 0=ok, 1=servfail, 2=refused, 3=timeout
	primary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		switch mode.Load() {
		case 1:
			return q.reply(pkt, 2, nil)
		case 2:
			return q.reply(pkt, 5, nil)
		case 3:
			return nil
		default:
			return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.77", 60}})
		}
	})
	fallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.77", 60}})
	})

	cooldown := 100 * time.Millisecond
	s := startTestDNSWithFallbacks(t, primary.addr, []string{fallback.addr}, 3, cooldown, 80*time.Millisecond)
	d := s.dns

	// 1. 5 consecutive SERVFAIL/REFUSED responses (>= threshold 3) must fall back per query
	// without tripping the global circuit breaker.
	for i := 0; i < 5; i++ {
		if i%2 == 0 {
			mode.Store(1) // SERVFAIL
		} else {
			mode.Store(2) // REFUSED
		}
		m := dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("rcode-fail-%d.test", i), 1, false))
		if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.77" {
			t.Fatalf("query %d expected fallback answer, got %+v", i, m)
		}
		if d.primaryDegraded() {
			t.Fatalf("query %d: SERVFAIL/REFUSED must not trip global circuit breaker", i)
		}
	}
	// Immediately following normal query must still go straight to primary.
	mode.Store(0)
	pBefore := primary.udpCount.Load()
	fbBefore := fallback.udpCount.Load()
	m := dnsExchange(t, d, "udp", dnsTestQuery("normal-after-rcode.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.77" {
		t.Fatalf("expected primary answer for normal query, got %+v", m)
	}
	if primary.udpCount.Load() != pBefore+1 || fallback.udpCount.Load() != fbBefore {
		t.Fatalf("expected direct primary query without touching fallback")
	}

	// 2. 3 consecutive transport failures (timeouts) trip the circuit breaker.
	mode.Store(3)
	for i := 0; i < 3; i++ {
		m = dnsExchange(t, d, "udp", dnsTestQuery(fmt.Sprintf("transport-fail-%d.test", i), 1, false))
		if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.77" {
			t.Fatalf("transport fail %d expected fallback answer, got %+v", i, m)
		}
	}
	if !d.primaryDegraded() {
		t.Fatal("expected primaryDegraded()=true after 3 transport failures")
	}

	// After cooldown, half-open probe receives a valid SERVFAIL (transport is reachable again):
	// this query falls back, AND the probing lock is released + primary recovers (not stuck probing).
	mode.Store(1)
	time.Sleep(cooldown + 25*time.Millisecond)
	m = dnsExchange(t, d, "udp", dnsTestQuery("halfopen-servfail.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "198.51.100.77" {
		t.Fatalf("expected fallback answer on half-open SERVFAIL probe, got %+v", m)
	}
	if d.primaryDegraded() {
		t.Fatal("expected half-open SERVFAIL reply to release probing lock and recover primary")
	}

	// Subsequent normal query routes directly to primary.
	mode.Store(0)
	pBefore = primary.udpCount.Load()
	fbBefore = fallback.udpCount.Load()
	m = dnsExchange(t, d, "udp", dnsTestQuery("after-halfopen-servfail.test", 1, false))
	if m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.77" {
		t.Fatalf("expected primary answer after half-open recovery, got %+v", m)
	}
	if primary.udpCount.Load() != pBefore+1 || fallback.udpCount.Load() != fbBefore {
		t.Fatalf("expected recovered primary to serve directly without fallback")
	}
}

func TestValidateDNSUpstreamsSelfLoop(t *testing.T) {
	// Wildcard listen addresses (:53, 0.0.0.0:53, [::]:53) block loopback on port 53, allow other ports.
	for _, listen := range []string{":53", "0.0.0.0:53", "[::]:53"} {
		for _, blocked := range []string{"127.0.0.1", "127.0.0.1:53", "127.0.0.2:53", "::1", "[::1]:53", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]:53", "localhost", "localhost:53"} {
			if _, _, err := validateDNSUpstreams(blocked, nil, listen); err == nil || !strings.Contains(err.Error(), "self-loop") {
				t.Fatalf("listen=%q primary=%q: expected self-loop error, got %v", listen, blocked, err)
			}
			if _, _, err := validateDNSUpstreams("127.0.0.1:1053", []string{blocked}, listen); err == nil || !strings.Contains(err.Error(), "self-loop") {
				t.Fatalf("listen=%q fallback=%q: expected self-loop error, got %v", listen, blocked, err)
			}
		}
		for _, allowed := range []string{"127.0.0.1:1053", "[::1]:1053", "localhost:1053", "223.5.5.5", "223.5.5.5:53"} {
			if _, _, err := validateDNSUpstreams(allowed, []string{"1.1.1.1:53"}, listen); err != nil {
				t.Fatalf("listen=%q upstream=%q: unexpectedly rejected: %v", listen, allowed, err)
			}
		}
	}

	// Specific listen IP blocks that IP and localhost (when loopback) on the same port, allows other ports.
	for _, blocked := range []string{"127.0.0.1:5353", "[::ffff:127.0.0.1]:5353", "localhost:5353"} {
		if _, _, err := validateDNSUpstreams(blocked, nil, "127.0.0.1:5353"); err == nil || !strings.Contains(err.Error(), "self-loop") {
			t.Fatalf("specific listen blocked %q: expected self-loop error, got %v", blocked, err)
		}
	}
	for _, allowed := range []string{"127.0.0.1:1053", "localhost:1053", "127.0.0.2:5353", "[::1]:5353"} {
		if _, _, err := validateDNSUpstreams(allowed, nil, "127.0.0.1:5353"); err != nil {
			t.Fatalf("specific listen allowed %q: unexpectedly rejected: %v", allowed, err)
		}
	}

	// Local interface IP on same port as wildcard listener must be blocked.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsUnspecified() && !ipNet.IP.IsMulticast() && !ipNet.IP.IsLinkLocalUnicast() {
				ipStr := ipNet.IP.String()
				if _, _, err := validateDNSUpstreams(ipStr, nil, ":53"); err == nil || !strings.Contains(err.Error(), "self-loop") {
					t.Fatalf("local interface IP %q on :53 expected self-loop error, got %v", ipStr, err)
				}
				break
			}
		}
	}

	// loadUpstreams (Start) fails closed on self-loop in env or persisted file.
	dEnvLoop := newBuiltinDNS(builtinDNSConfig{
		Enabled:      true,
		Listen:       ":53",
		Upstream:     "127.0.0.1",
		RewritesPath: filepath.Join(t.TempDir(), "rules.json"),
		LogCapacity:  200,
		Timeout:      200 * time.Millisecond,
	})
	if err := dEnvLoop.Start(); err == nil || !strings.Contains(err.Error(), "self-loop") {
		dEnvLoop.Shutdown(context.Background())
		t.Fatalf("Start() with self-loop env upstream expected self-loop error, got %v", err)
	}
	fileLoopDir := t.TempDir()
	fileLoopUpstreams := filepath.Join(fileLoopDir, "dns-upstreams.json")
	if err := os.WriteFile(fileLoopUpstreams, []byte(`{"upstream":"127.0.0.1:1053","fallback_upstreams":["localhost:53"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	dFileLoop := newBuiltinDNS(builtinDNSConfig{
		Enabled:       true,
		Listen:        ":53",
		Upstream:      "127.0.0.1:1053",
		RewritesPath:  filepath.Join(fileLoopDir, "rules.json"),
		UpstreamsPath: fileLoopUpstreams,
		LogCapacity:   200,
		Timeout:       200 * time.Millisecond,
	})
	if err := dFileLoop.Start(); err == nil || !strings.Contains(err.Error(), "self-loop") {
		dFileLoop.Shutdown(context.Background())
		t.Fatalf("Start() with self-loop persisted file expected self-loop error, got %v", err)
	}

	// Runtime setUpstreams on an ephemeral :0 bound listener rejects its actual bound address & localhost:<port>.
	s, _ := startTestDNS(t)
	boundAddr := s.dns.tcp.Addr().String()
	_, boundPort, err := net.SplitHostPort(boundAddr)
	if err != nil {
		t.Fatal(err)
	}
	for _, loopTarget := range []string{boundAddr, "localhost:" + boundPort} {
		if _, err := s.dns.setUpstreams(loopTarget, nil); err == nil || !strings.Contains(err.Error(), "self-loop") {
			t.Fatalf("setUpstreams(%q) on live bound %q expected self-loop error, got %v", loopTarget, boundAddr, err)
		}
		if _, err := s.dns.setUpstreams("1.1.1.1:53", []string{loopTarget}); err == nil || !strings.Contains(err.Error(), "self-loop") {
			t.Fatalf("setUpstreams fallback %q on live bound %q expected self-loop error, got %v", loopTarget, boundAddr, err)
		}
	}
}

func TestBuiltinDNSUpstreamsHotUpdatePersistAndReset(t *testing.T) {
	var envPrimaryDown atomic.Bool
	envPrimary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		if envPrimaryDown.Load() {
			return nil // simulate transport timeout so circuit breaker opens
		}
		return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.10", 120}})
	})
	envFallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.10", 120}})
	})
	newPrimary := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "203.0.113.55", 120}})
	})
	newFallback := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
		return q.reply(pkt, 0, []dnsAnswer{{"A", "203.0.113.66", 120}})
	})

	dir := t.TempDir()
	rewritesPath := filepath.Join(dir, "dns-rewrites.json")
	upstreamsPath := filepath.Join(dir, "dns-upstreams.json")

	newServer := func() *Server {
		cfg := Config{Token: "test-only", MaxRequestBytes: 4096, DNS: builtinDNSConfig{
			Enabled:           true,
			Listen:            "127.0.0.1:0",
			Upstream:          envPrimary.addr,
			FallbackUpstreams: []string{envFallback.addr},
			RewritesPath:      rewritesPath,
			LogCapacity:       200,
			Timeout:           200 * time.Millisecond,
			FailoverThreshold: 2,
			FailoverCooldown:  time.Minute,
		}}
		s := NewServer(cfg, nil, nil, nil, "test")
		if err := s.dns.Start(); err != nil {
			t.Fatal(err)
		}
		return s
	}

	s := newServer()
	t.Cleanup(func() { s.dns.Shutdown(context.Background()) })
	call := dnsControl(t, s)

	// Initial status comes from env.
	status := call("GET", "status", "", 200)
	if status["upstreams_source"] != "env" || status["upstream"] != envPrimary.addr || int(status["max_fallback_upstreams"].(float64)) != maxBuiltinDNSFallbackUpstreams {
		t.Fatalf("unexpected initial status: %+v", status)
	}

	// Populate cache and open circuit breaker on env primary.
	qPkt := dnsTestQuery("switch.test", 1, false)
	m := dnsExchange(t, s.dns, "udp", qPkt)
	if m.answers[0].Value != "192.0.2.10" {
		t.Fatalf("expected env primary answer, got %+v", m)
	}
	if s.dns.cache.size() != 1 {
		t.Fatalf("expected 1 cached entry before switch")
	}
	envPrimaryDown.Store(true)
	for i := 0; i < 2; i++ {
		dnsExchange(t, s.dns, "udp", dnsTestQuery(fmt.Sprintf("trip-%d.test", i), 1, false))
	}
	if call("GET", "status", "", 200)["primary_degraded"] != true {
		t.Fatal("expected primary_degraded=true before upstream update")
	}

	// Invalid updates return 400.
	call("PUT", "upstreams", `{"upstream":"","fallback_upstreams":[]}`, 400)
	call("PUT", "upstreams", `{"upstream":"http://1.1.1.1","fallback_upstreams":[]}`, 400)
	call("PUT", "upstreams", `{"upstream":"127.0.0.1:1053","fallback_upstreams":["1.1.1.1","2.2.2.2","3.3.3.3","4.4.4.4","5.5.5.5","6.6.6.6"]}`, 400)
	call("PUT", "upstreams", `{"upstream":"127.0.0.1:1053","fallback_upstreams":["bad::addr::1"]}`, 400)

	// Valid PUT hot-switches upstreams, deduplicates + removes primary duplicate, persists 0600, clears cache & resets breaker.
	putBody := fmt.Sprintf(`{"upstream":%q,"fallback_upstreams":[%q,%q,%q]}`, newPrimary.addr, newPrimary.addr, newFallback.addr, newFallback.addr)
	res := call("PUT", "upstreams", putBody, 200)
	if res["upstream"] != newPrimary.addr || res["upstreams_source"] != "file" {
		t.Fatalf("unexpected PUT response: %+v", res)
	}
	fbs := res["fallback_upstreams"].([]any)
	if len(fbs) != 1 || fbs[0] != newFallback.addr {
		t.Fatalf("unexpected deduplicated fallbacks: %+v", fbs)
	}
	if s.dns.cache.size() != 0 {
		t.Fatal("cache should be cleared after PUT /v1/dns/upstreams")
	}
	status = call("GET", "status", "", 200)
	if status["primary_degraded"] != false || status["upstreams_source"] != "file" || status["upstream"] != newPrimary.addr {
		t.Fatalf("status did not reflect updated upstreams: %+v", status)
	}
	info, err := os.Stat(upstreamsPath)
	if err != nil {
		t.Fatalf("expected persisted upstreams file at %s: %v", upstreamsPath, err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 permissions on %s, got %v", upstreamsPath, info.Mode().Perm())
	}

	// Immediately routes same domain to new primary (cache was cleared).
	qPkt[1]++
	m = dnsExchange(t, s.dns, "udp", qPkt)
	if m.answers[0].Value != "203.0.113.55" {
		t.Fatalf("expected new primary answer immediately, got %+v", m)
	}

	// Concurrent reads during updates must be race-free.
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 5; j++ {
				if _, err := dnsExchangeErr(s.dns, "udp", dnsTestQuery(fmt.Sprintf("race-%d-%d.test", idx, j), 1, false)); err != nil {
					errs <- err
					return
				}
			}
		}(i)
	}
	for i := 0; i < 3; i++ {
		call("PUT", "upstreams", putBody, 200)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// Restarting builtinDNS reloads persisted dns-upstreams.json.
	s.dns.Shutdown(context.Background())
	s2 := newServer()
	t.Cleanup(func() { s2.dns.Shutdown(context.Background()) })
	call2 := dnsControl(t, s2)
	status2 := call2("GET", "status", "", 200)
	if status2["upstreams_source"] != "file" || status2["upstream"] != newPrimary.addr {
		t.Fatalf("restarted server did not reload persisted upstreams: %+v", status2)
	}
	m = dnsExchange(t, s2.dns, "udp", dnsTestQuery("after-restart.test", 1, false))
	if m.answers[0].Value != "203.0.113.55" {
		t.Fatalf("restarted server did not route to persisted primary: %+v", m)
	}

	// DELETE /v1/dns/upstreams removes file, reverts to env, clears cache, and is idempotent.
	envPrimaryDown.Store(false)
	delRes := call2("DELETE", "upstreams", "", 200)
	if delRes["upstreams_source"] != "env" || delRes["upstream"] != envPrimary.addr {
		t.Fatalf("unexpected DELETE response: %+v", delRes)
	}
	if _, err := os.Stat(upstreamsPath); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be removed on DELETE, err=%v", upstreamsPath, err)
	}
	call2("DELETE", "upstreams", "", 200) // idempotent
	m = dnsExchange(t, s2.dns, "udp", dnsTestQuery("after-reset.test", 1, false))
	if m.answers[0].Value != "192.0.2.10" {
		t.Fatalf("expected env primary answer after reset, got %+v", m)
	}

	// Corrupted upstreams file must fail closed on Start().
	if err := os.WriteFile(upstreamsPath, []byte("{bad json"), 0600); err != nil {
		t.Fatal(err)
	}
	dBad := newBuiltinDNS(builtinDNSConfig{
		Enabled:      true,
		Listen:       "127.0.0.1:0",
		Upstream:     envPrimary.addr,
		RewritesPath: rewritesPath,
		LogCapacity:  200,
		Timeout:      200 * time.Millisecond,
	})
	if err := dBad.Start(); err == nil {
		dBad.Shutdown(context.Background())
		t.Fatal("expected Start() to fail closed on corrupted dns-upstreams.json")
	}
}

func TestBuiltinDNSQueryLogStatusFilters(t *testing.T) {
	now := time.Now().UTC()
	l := dnsQueryLog{entries: make([]dnsLogEntry, 16)}
	fixtures := []dnsLogEntry{
		{Time: now, Client: "192.168.1.10", Question: dnsQuestion{Name: "upstream.test", Type: "A"}, Status: "forwarded", RCode: "NOERROR", Reason: "Upstream", Upstream: "127.0.0.1:1053", Cached: false},
		{Time: now.Add(time.Second), Client: "192.168.1.10", Question: dnsQuestion{Name: "cached.test", Type: "A"}, Status: "forwarded", RCode: "NOERROR", Reason: "Upstream", Upstream: "127.0.0.1:1053", Cached: true},
		{Time: now.Add(2 * time.Second), Client: "192.168.1.11", Question: dnsQuestion{Name: "nas.home.test", Type: "A"}, Status: "rewritten", RCode: "NOERROR", Reason: "Rewrite", Upstream: "rewrite", Cached: false},
		{Time: now.Add(3 * time.Second), Client: "192.168.1.12", Question: dnsQuestion{Name: "fallback.test", Type: "A"}, Status: "forwarded", RCode: "NOERROR", Reason: "Fallback", Upstream: "223.5.5.5:53", Cached: false},
		{Time: now.Add(4 * time.Second), Client: "192.168.1.13", Question: dnsQuestion{Name: "nx.test", Type: "A"}, Status: "nxdomain", RCode: "NXDOMAIN", Reason: "Upstream", Upstream: "127.0.0.1:1053", Cached: false},
		{Time: now.Add(5 * time.Second), Client: "192.168.1.14", Question: dnsQuestion{Name: "servfail.test", Type: "A"}, Status: "servfail", RCode: "SERVFAIL", Reason: "UpstreamError", Upstream: "127.0.0.1:1053", Cached: false},
		{Time: now.Add(6 * time.Second), Client: "192.168.1.15", Question: dnsQuestion{Name: "refused.test", Type: "A"}, Status: "refused", RCode: "REFUSED", Reason: "UpstreamError", Upstream: "127.0.0.1:1053", Cached: false},
	}
	for _, entry := range fixtures {
		l.add(entry)
	}

	names := func(items []dnsLogEntry) []string {
		out := make([]string, 0, len(items))
		for _, it := range items {
			out = append(out, it.Question.Name)
		}
		return out
	}

	cases := []struct {
		status string
		want   []string
	}{
		{"all", []string{"refused.test", "servfail.test", "nx.test", "fallback.test", "nas.home.test", "cached.test", "upstream.test"}},
		{"", []string{"refused.test", "servfail.test", "nx.test", "fallback.test", "nas.home.test", "cached.test", "upstream.test"}},
		{"rewrite", []string{"nas.home.test"}},
		{"rewritten", []string{"nas.home.test"}},
		{"fallback", []string{"fallback.test"}},
		{"error", []string{"refused.test", "servfail.test", "nx.test"}},
		{"cached", []string{"cached.test"}},
		{"processed", []string{"nx.test", "fallback.test", "upstream.test"}},
	}
	for _, tc := range cases {
		t.Run("status_"+tc.status, func(t *testing.T) {
			items, total := l.query("", tc.status, 20, time.Time{})
			got := names(items)
			if total != len(tc.want) || len(got) != len(tc.want) {
				t.Fatalf("query(status=%q) = %v (total=%d), want %v", tc.status, got, total, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("query(status=%q)[%d] = %q, want %q (all=%v)", tc.status, i, got[i], tc.want[i], got)
				}
			}
		})
	}
}

func TestDNSLoopbackAliasSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux packet info")
	}
	for _, listen := range []string{"0.0.0.0:0", ":0"} {
		t.Run(listen, func(t *testing.T) { testDNSLoopbackAliasSource(t, listen) })
	}
}

func testDNSLoopbackAliasSource(t *testing.T, listen string) {
	f := startFakeDNS(t)
	d := newBuiltinDNS(builtinDNSConfig{Enabled: true, Listen: listen, Upstream: f.addr, Timeout: time.Second, LogCapacity: 10})
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Shutdown(context.Background())
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.42"), Port: d.udp.LocalAddr().(*net.UDPAddr).Port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.Write(dnsTestQuery("alias-source.test", 1, false)); err != nil {
		t.Fatal(err)
	}
	// A connected UDP client rejects replies from the primary loopback IP.
	if n, err := c.Read(make([]byte, 512)); err != nil || n < 12 {
		t.Fatalf("reply %d %v", n, err)
	}
}
