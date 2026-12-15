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

func dnsExchange(t *testing.T, d *builtinDNS, network string, pkt []byte) dnsMessage {
	t.Helper()
	conn, err := net.DialTimeout(network, d.tcp.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	var reply []byte
	if network == "udp" {
		if _, err := conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 65535)
		n, err := conn.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		reply = b[:n]
	} else {
		if err := writeDNSFrame(conn, pkt); err != nil {
			t.Fatal(err)
		}
		reply, err = readDNSFrame(conn)
		if err != nil {
			t.Fatal(err)
		}
	}
	m, err := parseDNS(reply, true)
	if err != nil || m.id != dnsBE.Uint16(pkt) {
		t.Fatalf("bad reply %x: %v", reply, err)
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
	for _, key := range []string{"ENABLED", "LISTEN", "UPSTREAM", "LOG_CAPACITY", "UPSTREAM_TIMEOUT_MS", "REWRITES_PATH"} {
		t.Setenv("GATEWAY_BUILTIN_DNS_"+key, "")
	}
	cfg := LoadConfig()
	if cfg.DNS.Enabled || cfg.DNS.Listen != ":53" || cfg.DNS.Upstream != "127.0.0.1:1053" || cfg.DNS.LogCapacity != 10000 || cfg.DNS.Timeout != 4*time.Second {
		t.Fatal(cfg.DNS)
	}
	cfg.Token = "test-only"
	s := NewServer(cfg, nil, nil, nil, "test")
	if err := s.dns.Start(); err != nil || s.dns.tcp != nil || s.dns.udp != nil {
		t.Fatal("disabled DNS listened")
	}
	call := dnsControl(t, s)
	status := call("GET", "status", "", 200)
	if status["enabled"] != false || status["running"] != false {
		t.Fatal(status)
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
	_, generation := cache.lookup(key, q)
	cache.put(key, generation, q, m, out)
	entry := cache.entries[key]
	entry.stored = time.Now().Add(-10 * time.Second)
	cache.entries[key] = entry
	q.id++
	hit, _ := cache.lookup(key, q)
	got, err := parseDNS(hit, true)
	if err != nil || got.id != q.id || len(got.answers) != 1 || got.answers[0].TTL != 50 {
		t.Fatalf("cached reply %+v, %v", got, err)
	}
	entry.stored = time.Now().Add(-61 * time.Second)
	cache.entries[key] = entry
	if expired, _ := cache.lookup(key, q); expired != nil {
		t.Fatal("served expired entry")
	}
	cache.clear()
	cache.put(key, generation, q, m, out)
	if cache.size() != 0 {
		t.Fatal("stale in-flight response repopulated cache")
	}
}
