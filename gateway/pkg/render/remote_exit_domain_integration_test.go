package render

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestRemoteAccessExitDomainIntegration exercises a real sing-box binary (>= 1.12.0)
// against an unmodified render.Render ACL (only swapping DNS server listen address,
// inbound listen port, and ra-lan/ra-exit sinks to local SOCKS5 stubs so no root or
// external internet is needed) plus an in-process UDP Mock DNS server.
//
// Run locally with:
//   POLICYGATE_SINGBOX_BIN=/path/to/sing-box go test -v -run TestRemoteAccessExitDomainIntegration ./pkg/render
func TestRemoteAccessExitDomainIntegration(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("POLICYGATE_SINGBOX_BIN"))
	if bin == "" {
		t.Skip("set POLICYGATE_SINGBOX_BIN to run real sing-box allow_domain_targets integration test")
	}

	dir := t.TempDir()
	certPath, keyPath := writeSelfSignedTestCert(t, dir)

	// 1. Render production config via render.Render with allow_domain_targets=true & allowed_gateway_ports=[8080].
	reqBody, err := json.Marshal(map[string]any{
		"compat": map[string]any{
			"semver":           "1.12.25",
			"source":           "detected",
			"detected_version": "1.12.25",
			"tags_known":       true,
			"tags":             []string{"with_quic"},
		},
		"config": map[string]any{
			"dns": map[string]any{
				"servers": map[string]any{
					"public": map[string]any{"type": "udp", "server": "1.1.1.1"},
				},
				"final": "public",
			},
		},
		"overlay": map[string]any{
			"inbounds": []map[string]any{},
		},
		"remote_access": map[string]any{
			"enabled":            true,
			"cert_chain_path":    certPath,
			"cert_key_path":      keyPath,
			"gateway_host_cidrs": []string{"192.0.2.10/32"},
			"endpoints": []map[string]any{{
				"tag":                   "ra-exit-dom",
				"protocol":              "trojan",
				"listen_port":           18443,
				"bind_address":          "198.51.100.10",
				"users":                 []map[string]any{{"name": "ra-u-tester", "secret": "trojan-integration-secret-0123"}},
				"scope":                 "lan_direct_exit",
				"lan_cidrs":             []string{"192.168.1.0/24"},
				"allowed_gateway_ports": []int{8080},
				"allow_domain_targets":  true,
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rawOut, err := Render(reqBody)
	if err != nil {
		t.Fatalf("render.Render failed: %v", err)
	}
	var renderResp struct {
		Content string `json:"content"`
		Meta    struct {
			Degradations []any `json:"degradations"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(rawOut, &renderResp); err != nil {
		t.Fatal(err)
	}
	if len(renderResp.Meta.Degradations) != 0 {
		t.Fatalf("unexpected degradations: %+v", renderResp.Meta.Degradations)
	}

	// Step A: Run `<bin> check -c <rendered.json>` to verify sing-box accepts the rendered ACL & DNS schema.
	// On non-Linux hosts (e.g. macOS developer runs), strip only Linux-specific outbound `routing_mark`.
	checkBytes := []byte(renderResp.Content)
	if runtime.GOOS != "linux" {
		var checkDoc map[string]any
		if err := json.Unmarshal(checkBytes, &checkDoc); err != nil {
			t.Fatal(err)
		}
		for _, item := range checkDoc["outbounds"].([]any) {
			delete(item.(map[string]any), "routing_mark")
		}
		checkBytes, err = json.MarshalIndent(checkDoc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
	}
	unmodifiedPath := filepath.Join(dir, "rendered.json")
	if err := os.WriteFile(unmodifiedPath, checkBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", unmodifiedPath).CombinedOutput(); err != nil {
		t.Fatalf("%s check failed on rendered config: %v\n%s", bin, err, string(out))
	}

	// Step B: Launch in-process Mock DNS + local SOCKS5 sinks for ra-exit and ra-lan.
	var rebindCount atomic.Int32
	var udpDomainQueries atomic.Int32
	var mu sync.Mutex
	dnsLog := map[string]int{}

	mockDNSPort := startMockDNSServer(t, func(qname string, qtype uint16) ([]net.IP, bool) {
		name := strings.TrimSuffix(strings.ToLower(qname), ".")
		mu.Lock()
		dnsLog[name]++
		mu.Unlock()
		switch name {
		case "public.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("1.2.3.4")}, false
			}
			return nil, false
		case "udp.example.test":
			udpDomainQueries.Add(1)
			if qtype == 1 {
				return []net.IP{net.ParseIP("1.2.3.4")}, false
			}
			return nil, false
		case "mixed-cgnat.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("100.64.0.1")}, false
			}
			return nil, false
		case "mixed-loopback.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("1.2.3.4"), net.ParseIP("127.0.0.1")}, false
			}
			return nil, false
		case "lan.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("192.168.1.10")}, false
			}
			return nil, false
		case "gateway.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("192.0.2.10")}, false
			}
			return nil, false
		case "fakeip.example.test":
			if qtype == 1 {
				return []net.IP{net.ParseIP("198.18.0.5")}, false
			}
			return nil, false
		case "ipv6only.example.test":
			if qtype == 28 {
				return []net.IP{net.ParseIP("2001:db8::1")}, false
			}
			return nil, false
		case "v4in6.example.test":
			if qtype == 28 {
				return []net.IP{net.ParseIP("::ffff:127.0.0.1")}, false
			}
			return nil, false
		case "nxdomain.example.test":
			return nil, true
		case "rebind.example.test":
			if qtype != 1 {
				return nil, false
			}
			n := rebindCount.Add(1)
			if n == 1 {
				return []net.IP{net.ParseIP("1.2.3.4")}, false
			}
			return []net.IP{net.ParseIP("100.64.0.1")}, false
		default:
			return nil, true
		}
	})

	exitSinkPort, exitHits := startMockSOCKS5Sink(t, "EXIT_OK")
	lanSinkPort, lanHits := startMockSOCKS5Sink(t, "LAN_OK")
	trojanPort := reserveFreeTCPPort(t)

	// Patch ONLY transport endpoints (DNS server, inbound listen, and ra-exit/ra-lan outbounds);
	// keep EVERY route.rules entry 100% verbatim from render.Render!
	var runtimeDoc map[string]any
	if err := json.Unmarshal([]byte(renderResp.Content), &runtimeDoc); err != nil {
		t.Fatal(err)
	}
	dnsObj := runtimeDoc["dns"].(map[string]any)
	for _, item := range dnsObj["servers"].([]any) {
		srv := item.(map[string]any)
		if srv["tag"] == "public" {
			srv["server"] = "127.0.0.1"
			srv["server_port"] = mockDNSPort
		}
	}
	for _, item := range runtimeDoc["inbounds"].([]any) {
		ib := item.(map[string]any)
		if ib["tag"] == "ra-exit-dom" {
			ib["listen"] = "127.0.0.1"
			ib["listen_port"] = trojanPort
		}
	}
	newOutbounds := make([]any, 0)
	for _, item := range runtimeDoc["outbounds"].([]any) {
		ob := item.(map[string]any)
		switch ob["tag"] {
		case "ra-exit":
			newOutbounds = append(newOutbounds, map[string]any{
				"type":        "socks",
				"tag":         "ra-exit",
				"server":      "127.0.0.1",
				"server_port": exitSinkPort,
			})
		case "ra-lan":
			newOutbounds = append(newOutbounds, map[string]any{
				"type":        "socks",
				"tag":         "ra-lan",
				"server":      "127.0.0.1",
				"server_port": lanSinkPort,
			})
		default:
			newOutbounds = append(newOutbounds, ob)
		}
	}
	runtimeDoc["outbounds"] = newOutbounds
	runtimeBytes, err := json.MarshalIndent(runtimeDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	runtimePath := filepath.Join(dir, "runtime.json")
	if err := os.WriteFile(runtimePath, runtimeBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "run", "-c", runtimePath)
	var sbLogs bytes.Buffer
	cmd.Stdout = &sbLogs
	cmd.Stderr = &sbLogs
	if err := cmd.Start(); err != nil {
		t.Fatalf("failed to start %s: %v", bin, err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	waitForTCP(t, fmt.Sprintf("127.0.0.1:%d", trojanPort), 5*time.Second, &sbLogs)

	const secret = "trojan-integration-secret-0123"
	dialAddr := fmt.Sprintf("127.0.0.1:%d", trojanPort)

	// Case 1: Public TCP domain -> reaches ra-exit sink.
	resp, err := trojanTCPRequest(dialAddr, secret, "public.example.test", 80)
	if err != nil || !strings.HasPrefix(resp, "EXIT_OK:") {
		t.Fatalf("Case 1 (public TCP domain) failed: resp=%q err=%v\nlogs:\n%s", resp, err, sbLogs.String())
	}

	// Case 2: UDP domain -> rejected before resolve; zero Mock DNS queries and zero exit hits.
	exitBefore := exitHits.Load()
	if err := trojanUDPAttempt(dialAddr, secret, "udp.example.test", 53); err == nil {
		t.Fatalf("Case 2 (UDP domain) unexpectedly received response\nlogs:\n%s", sbLogs.String())
	}
	if udpDomainQueries.Load() != 0 {
		t.Fatalf("Case 2 (UDP domain) triggered %d Mock DNS queries, expected 0", udpDomainQueries.Load())
	}
	if exitHits.Load() != exitBefore {
		t.Fatalf("Case 2 (UDP domain) unexpectedly reached ra-exit sink")
	}

	// Case 3: Mixed multi-A (public + CGNAT / public + loopback) -> MUST be rejected.
	for _, host := range []string{"mixed-cgnat.example.test", "mixed-loopback.example.test"} {
		exitBefore = exitHits.Load()
		lanBefore := lanHits.Load()
		if got, err := trojanTCPRequest(dialAddr, secret, host, 80); err == nil {
			t.Fatalf("Case 3 (%s) unexpectedly succeeded with %q\nlogs:\n%s", host, got, sbLogs.String())
		}
		if exitHits.Load() != exitBefore || lanHits.Load() != lanBefore {
			t.Fatalf("Case 3 (%s) leaked traffic to sink (exit=%d/%d lan=%d/%d)", host, exitBefore, exitHits.Load(), lanBefore, lanHits.Load())
		}
	}

	// Case 4: Domains resolving to lan_cidrs, GATEWAY_LAN_IP:8080, FakeIP, IPv6, 4-in-6, NXDOMAIN -> ALL rejected;
	// meanwhile literal TCP 192.0.2.10:8080 reaches ra-lan sink!
	for _, tc := range []struct {
		host string
		port uint16
	}{
		{"lan.example.test", 80},
		{"gateway.example.test", 8080},
		{"fakeip.example.test", 80},
		{"ipv6only.example.test", 80},
		{"v4in6.example.test", 80},
		{"nxdomain.example.test", 80},
	} {
		exitBefore = exitHits.Load()
		lanBefore := lanHits.Load()
		if got, err := trojanTCPRequest(dialAddr, secret, tc.host, tc.port); err == nil {
			t.Fatalf("Case 4 (%s:%d) unexpectedly succeeded with %q\nlogs:\n%s", tc.host, tc.port, got, sbLogs.String())
		}
		if exitHits.Load() != exitBefore || lanHits.Load() != lanBefore {
			t.Fatalf("Case 4 (%s:%d) leaked traffic to sink", tc.host, tc.port)
		}
	}
	if got, err := trojanTCPRequest(dialAddr, secret, "192.0.2.10", 8080); err != nil || !strings.HasPrefix(got, "LAN_OK:") {
		t.Fatalf("Case 4 (literal TCP 192.0.2.10:8080) expected LAN_OK, got resp=%q err=%v\nlogs:\n%s", got, err, sbLogs.String())
	}

	// Case 5: Rebinding / disable_cache=true -> query #1 returns 1.2.3.4 (TTL 300, allowed),
	// query #2 returns 100.64.0.1 (must re-query DNS and reject!).
	if got, err := trojanTCPRequest(dialAddr, secret, "rebind.example.test", 80); err != nil || !strings.HasPrefix(got, "EXIT_OK:") {
		t.Fatalf("Case 5 first rebind request failed: resp=%q err=%v\nlogs:\n%s", got, err, sbLogs.String())
	}
	exitBefore = exitHits.Load()
	if got, err := trojanTCPRequest(dialAddr, secret, "rebind.example.test", 80); err == nil {
		t.Fatalf("Case 5 second rebind request (100.64.0.1) unexpectedly succeeded with %q (cache leak!)\nlogs:\n%s", got, sbLogs.String())
	}
	if exitHits.Load() != exitBefore {
		t.Fatalf("Case 5 second rebind request leaked to ra-exit sink")
	}
	if rebindCount.Load() < 2 {
		t.Fatalf("Case 5 expected >= 2 Mock DNS queries for rebind.example.test (disable_cache=true), got %d", rebindCount.Load())
	}
}

func writeSelfSignedTestCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitForTCP(t *testing.T, addr string, timeout time.Duration, logs *bytes.Buffer) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s; logs:\n%s", addr, logs.String())
}

// startMockDNSServer starts a minimal RFC 1035 UDP DNS responder on 127.0.0.1:0.
func startMockDNSServer(t *testing.T, lookup func(qname string, qtype uint16) ([]net.IP, bool)) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			qname, qtype, qEnd, ok := parseDNSQuestion(req)
			if !ok {
				continue
			}
			ips, nxdomain := lookup(qname, qtype)
			resp := buildDNSResponse(req, qEnd, qtype, ips, nxdomain)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func parseDNSQuestion(pkt []byte) (string, uint16, int, bool) {
	idx := 12
	var labels []string
	for idx < len(pkt) {
		l := int(pkt[idx])
		idx++
		if l == 0 {
			break
		}
		if idx+l > len(pkt) {
			return "", 0, 0, false
		}
		labels = append(labels, string(pkt[idx:idx+l]))
		idx += l
	}
	if idx+4 > len(pkt) {
		return "", 0, 0, false
	}
	qtype := binary.BigEndian.Uint16(pkt[idx : idx+2])
	return strings.Join(labels, "."), qtype, idx + 4, true
}

func buildDNSResponse(req []byte, qEnd int, qtype uint16, ips []net.IP, nxdomain bool) []byte {
	var out bytes.Buffer
	out.Write(req[0:2]) // TXID
	flags := uint16(0x8180)
	if nxdomain {
		flags = 0x8183 // NXDOMAIN
	}
	_ = binary.Write(&out, binary.BigEndian, flags)
	_ = binary.Write(&out, binary.BigEndian, uint16(1)) // QDCOUNT
	ansCount := uint16(0)
	if !nxdomain {
		for _, ip := range ips {
			if qtype == 1 && ip.To4() != nil {
				ansCount++
			} else if qtype == 28 && ip.To16() != nil {
				ansCount++
			}
		}
	}
	_ = binary.Write(&out, binary.BigEndian, ansCount)
	_ = binary.Write(&out, binary.BigEndian, uint16(0)) // NSCOUNT
	_ = binary.Write(&out, binary.BigEndian, uint16(0)) // ARCOUNT
	out.Write(req[12:qEnd])
	if !nxdomain {
		for _, ip := range ips {
			if qtype == 1 {
				v4 := ip.To4()
				if v4 == nil {
					continue
				}
				out.Write([]byte{0xc0, 0x0c}) // name pointer to offset 12
				_ = binary.Write(&out, binary.BigEndian, uint16(1))   // A
				_ = binary.Write(&out, binary.BigEndian, uint16(1))   // IN
				_ = binary.Write(&out, binary.BigEndian, uint32(300)) // TTL 300s (tests disable_cache)
				_ = binary.Write(&out, binary.BigEndian, uint16(4))
				out.Write(v4)
			} else if qtype == 28 {
				v16 := ip.To16()
				if v16 == nil {
					continue
				}
				out.Write([]byte{0xc0, 0x0c})
				_ = binary.Write(&out, binary.BigEndian, uint16(28)) // AAAA
				_ = binary.Write(&out, binary.BigEndian, uint16(1))
				_ = binary.Write(&out, binary.BigEndian, uint32(300))
				_ = binary.Write(&out, binary.BigEndian, uint16(16))
				out.Write(v16)
			}
		}
	}
	return out.Bytes()
}

// startMockSOCKS5Sink accepts SOCKS5 CONNECT requests, increments hit counter,
// replies with SOCKS5 success, and echoes "<tag>:<dstHost>:<dstPort>\n".
func startMockSOCKS5Sink(t *testing.T, tag string) (int, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var hits atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockSOCKS5(c, tag, &hits)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &hits
}

func handleMockSOCKS5(c net.Conn, tag string, hits *atomic.Int32) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(c, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(pb)
	hits.Add(1)
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	_, _ = fmt.Fprintf(c, "%s:%s:%d\n", tag, host, port)
}

func encodeSocksAddr(host string, port uint16) []byte {
	var buf bytes.Buffer
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf.WriteByte(1)
			buf.Write(v4)
		} else {
			buf.WriteByte(4)
			buf.Write(ip.To16())
		}
	} else {
		buf.WriteByte(3)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	_ = binary.Write(&buf, binary.BigEndian, port)
	return buf.Bytes()
}

func trojanTCPRequest(addr, secret, dstHost string, dstPort uint16) (string, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	sum := sha256.Sum224([]byte(secret))
	var req bytes.Buffer
	req.WriteString(hex.EncodeToString(sum[:]))
	req.WriteString("\r\n")
	req.WriteByte(1) // CONNECT (TCP)
	req.Write(encodeSocksAddr(dstHost, dstPort))
	req.WriteString("\r\n")
	req.WriteString("PING")
	if _, err := conn.Write(req.Bytes()); err != nil {
		return "", err
	}
	out, err := io.ReadAll(conn)
	if len(out) == 0 {
		if err != nil {
			return "", err
		}
		return "", io.EOF
	}
	return strings.TrimSpace(string(out)), nil
}

func trojanUDPAttempt(addr, secret, dstHost string, dstPort uint16) error {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(800 * time.Millisecond))

	sum := sha256.Sum224([]byte(secret))
	addrBytes := encodeSocksAddr(dstHost, dstPort)
	payload := []byte("hello")

	var req bytes.Buffer
	req.WriteString(hex.EncodeToString(sum[:]))
	req.WriteString("\r\n")
	req.WriteByte(3) // UDP ASSOCIATE
	req.Write(addrBytes)
	req.WriteString("\r\n")
	// First Trojan UDP packet: ATYP+DST.ADDR+DST.PORT + LENGTH(2) + CRLF + PAYLOAD
	req.Write(addrBytes)
	_ = binary.Write(&req, binary.BigEndian, uint16(len(payload)))
	req.WriteString("\r\n")
	req.Write(payload)
	if _, err := conn.Write(req.Bytes()); err != nil {
		return err
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		if err == nil {
			return io.EOF
		}
		return err
	}
	return nil
}
