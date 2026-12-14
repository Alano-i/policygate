package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestTLSEchoServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return srv, srv.Certificate()
}

func makeCertPool(certs ...*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		if c != nil {
			pool.AddCert(c)
		}
	}
	return pool
}

func TestWANProbeEndpointUDSOnlyAuthParamsAndRateLimit(t *testing.T) {
	srv, _, udsClient, token, _ := startTestEnv(t, true)

	// Stub fast local HTTPS echo servers so UDS call never touches the public internet.
	s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34\n"))
	})
	s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34\n"))
	})
	s3, c3 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34\n"))
	})

	fakeNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	srv.wanProber = newWANProberWithOptions(srv.cfg, wanProbeOptions{
		v4Sources: []wanEchoSource{
			{Name: "s1", URL: s1.URL},
			{Name: "s2", URL: s2.URL},
			{Name: "s3", URL: s3.URL},
		},
		v6Sources:         []wanEchoSource{},
		rootCAs:           makeCertPool(c1, c2, c3),
		allowLoopbackDial: true,
		socketMarkSet:     true,
		socketMark:        0,
		minInterval:       10 * time.Second,
		burstLimit:        2,
		nowFunc:           func() time.Time { return fakeNow },
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return []localInterfaceAddr{
				{InterfaceName: "eth0", Addr: netip.MustParseAddr("93.184.216.34"), IsUp: true},
			}, nil
		},
	})

	// 1. Unauthenticated over UDS -> 401
	resp, _ := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/wan-probe", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Bearer token, got %d", resp.StatusCode)
	}

	// 2. Authenticated over HTTP TCP -> 403 RA_UDS_ONLY
	tcpSrv := httptest.NewServer(srv.Handler(transportHTTP))
	t.Cleanup(tcpSrv.Close)
	req, _ := http.NewRequest(http.MethodGet, tcpSrv.URL+"/v1/remote-access/wan-probe", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	tcpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http wan-probe request failed: %v", err)
	}
	defer tcpResp.Body.Close()
	var tcpBody map[string]any
	_ = json.NewDecoder(tcpResp.Body).Decode(&tcpBody)
	if tcpResp.StatusCode != http.StatusForbidden || tcpBody["error_code"] != "RA_UDS_ONLY" {
		t.Fatalf("expected 403 RA_UDS_ONLY over HTTP, got (%d): %v", tcpResp.StatusCode, tcpBody)
	}

	// 3. POST method -> 405 Method Not Allowed
	resp, _ = doAuthedJSON(t, udsClient, http.MethodPost, "/v1/remote-access/wan-probe", token, map[string]any{})
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST /v1/remote-access/wan-probe, got %d", resp.StatusCode)
	}

	// 4. Arbitrary URL / host query parameter -> 400 RA_WAN_PROBE_PARAMS_FORBIDDEN
	resp, badParamBody := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/wan-probe?url=https://evil.example", token, nil)
	if resp.StatusCode != http.StatusBadRequest || badParamBody["error_code"] != "RA_WAN_PROBE_PARAMS_FORBIDDEN" {
		t.Fatalf("expected 400 RA_WAN_PROBE_PARAMS_FORBIDDEN, got (%d): %v", resp.StatusCode, badParamBody)
	}

	// 5. UDS + Bearer succeeds (uses burst token 1 & 2)
	for i := 0; i < 2; i++ {
		resp, body := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/wan-probe", token, nil)
		if resp.StatusCode != http.StatusOK || body["ok"] != true {
			t.Fatalf("expected 200 ok on probe #%d, got (%d): %v", i+1, resp.StatusCode, body)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store, got %q", resp.Header.Get("Cache-Control"))
		}
		v4, _ := body["ipv4"].(map[string]any)
		if v4["evidence_level"] != "verified_direct" || v4["candidate_ip"] != "93.184.216.34" || v4["direct_interface_match"] != true {
			t.Fatalf("unexpected ipv4 result: %v", v4)
		}
	}

	// 6. 3rd immediate call hits rate limit -> 429 RA_WAN_PROBE_RATE_LIMITED + Retry-After
	resp, rlBody := doAuthedJSON(t, udsClient, http.MethodGet, "/v1/remote-access/wan-probe", token, nil)
	if resp.StatusCode != http.StatusTooManyRequests || rlBody["error_code"] != "RA_WAN_PROBE_RATE_LIMITED" {
		t.Fatalf("expected 429 RA_WAN_PROBE_RATE_LIMITED, got (%d): %v", resp.StatusCode, rlBody)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
}

func TestWANProbeIgnoresEnvironmentProxies(t *testing.T) {
	var proxyHits atomic.Int32
	trapProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		http.Error(w, "proxy must never be contacted", http.StatusTeapot)
	}))
	t.Cleanup(trapProxy.Close)

	t.Setenv("HTTP_PROXY", trapProxy.URL)
	t.Setenv("HTTPS_PROXY", trapProxy.URL)
	t.Setenv("ALL_PROXY", trapProxy.URL)
	t.Setenv("SUB_FETCH_PROXY", trapProxy.URL)

	s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34"))
	})
	s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("93.184.216.34"))
	})

	prober := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources: []wanEchoSource{
			{Name: "s1", URL: s1.URL},
			{Name: "s2", URL: s2.URL},
		},
		v6Sources:         []wanEchoSource{},
		rootCAs:           makeCertPool(c1, c2),
		allowLoopbackDial: true,
		disableRateLimit:  true,
		socketMarkSet:     true,
		socketMark:        0,
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return []localInterfaceAddr{
				{InterfaceName: "eth0", Addr: netip.MustParseAddr("93.184.216.34"), IsUp: true},
			}, nil
		},
	})

	res := prober.Probe(context.Background())
	if proxyHits.Load() != 0 {
		t.Fatalf("wan-probe contacted environment proxy (%d hits), MUST ignore HTTP_PROXY/HTTPS_PROXY!", proxyHits.Load())
	}
	if res.IPv4.EvidenceLevel != "verified_direct" || res.IPv4.CandidateIP != "93.184.216.34" {
		t.Fatalf("expected verified_direct 93.184.216.34 bypassing proxy, got %+v", res.IPv4)
	}
}

func TestWANProbeEvidenceLevelsAndConsensus(t *testing.T) {
	t.Run("unverified_upstream_behind_nat", func(t *testing.T) {
		s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34\n")) })
		s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34\n")) })
		s3, c3 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34\n")) })

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}, {Name: "s3", URL: s3.URL}},
			v6Sources:         []wanEchoSource{},
			rootCAs:           makeCertPool(c1, c2, c3),
			allowLoopbackDial: true,
			disableRateLimit:  true,
			socketMarkSet:     true,
			socketMark:        0,
			directVerifiedSet: true,
			directVerified:    false,
			listInterfaces: func() ([]localInterfaceAddr, error) {
				// Host only has RFC1918 LAN IP behind main router
				return []localInterfaceAddr{
					{InterfaceName: "eth0", Addr: netip.MustParseAddr("192.168.1.2"), IsUp: true},
				}, nil
			},
		})
		res := prober.Probe(context.Background())
		if res.IPv4.EvidenceLevel != "unverified_upstream" || res.IPv4.DirectInterfaceMatch || res.IPv4.ExplicitDirectRouteVerified {
			t.Fatalf("expected unverified_upstream when host is behind NAT without explicit verification, got %+v", res.IPv4)
		}
		if res.IPv4.SourcesSucceeded != 3 || res.IPv4.SourcesAgreed != 3 || res.IPv4.CandidateIP != "93.184.216.34" {
			t.Fatalf("expected 3/3 agreed candidate 93.184.216.34, got %+v", res.IPv4)
		}
	})

	t.Run("verified_direct_with_explicit_direct_route_and_2_of_3_sources", func(t *testing.T) {
		s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })
		s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })
		s3, c3 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "down", http.StatusInternalServerError) })

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}, {Name: "s3", URL: s3.URL}},
			v6Sources:         []wanEchoSource{},
			rootCAs:           makeCertPool(c1, c2, c3),
			allowLoopbackDial: true,
			disableRateLimit:  true,
			socketMarkSet:     true,
			socketMark:        0,
			directVerifiedSet: true,
			directVerified:    true,
			listInterfaces: func() ([]localInterfaceAddr, error) {
				return []localInterfaceAddr{
					{InterfaceName: "eth0", Addr: netip.MustParseAddr("192.168.1.2"), IsUp: true},
				}, nil
			},
		})
		res := prober.Probe(context.Background())
		if res.IPv4.EvidenceLevel != "verified_direct" || !res.IPv4.ExplicitDirectRouteVerified {
			t.Fatalf("expected verified_direct with explicit direct route verification, got %+v", res.IPv4)
		}
		if res.IPv4.SourcesSucceeded != 2 || res.IPv4.SourcesAgreed != 2 || res.IPv4.SourcesTotal != 3 {
			t.Fatalf("expected 2/3 agreed, got %+v", res.IPv4)
		}
	})

	t.Run("local_cgnat_blocks_explicit_direct_promotion", func(t *testing.T) {
		s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })
		s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}},
			v6Sources:         []wanEchoSource{},
			rootCAs:           makeCertPool(c1, c2),
			allowLoopbackDial: true,
			disableRateLimit:  true,
			socketMarkSet:     true,
			socketMark:        0,
			directVerifiedSet: true,
			directVerified:    true,
			listInterfaces: func() ([]localInterfaceAddr, error) {
				return []localInterfaceAddr{
					{InterfaceName: "wan0", Addr: netip.MustParseAddr("100.64.12.34"), IsUp: true},
				}, nil
			},
		})
		res := prober.Probe(context.Background())
		if res.IPv4.EvidenceLevel != "unverified_upstream" || !res.IPv4.LocalCGNATDetected {
			t.Fatalf("expected local CGNAT to block verified_direct promotion, got %+v", res.IPv4)
		}
	})

	t.Run("inconsistent_sources_rejected", func(t *testing.T) {
		s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })
		s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.35")) })
		s3, c3 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}, {Name: "s3", URL: s3.URL}},
			v6Sources:         []wanEchoSource{},
			rootCAs:           makeCertPool(c1, c2, c3),
			allowLoopbackDial: true,
			disableRateLimit:  true,
			socketMarkSet:     true,
			socketMark:        0,
			listInterfaces:    func() ([]localInterfaceAddr, error) { return nil, nil },
		})
		res := prober.Probe(context.Background())
		if res.IPv4.EvidenceLevel != "inconsistent" || res.IPv4.CandidateIP != "" {
			t.Fatalf("expected inconsistent with empty candidate_ip when sources disagree, got %+v", res.IPv4)
		}
	})

	t.Run("single_source_is_unavailable", func(t *testing.T) {
		s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("93.184.216.34")) })
		s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "err", http.StatusBadGateway) })
		s3, c3 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "err", http.StatusBadGateway) })

		prober := newWANProberWithOptions(Config{}, wanProbeOptions{
			v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}, {Name: "s3", URL: s3.URL}},
			v6Sources:         []wanEchoSource{},
			rootCAs:           makeCertPool(c1, c2, c3),
			allowLoopbackDial: true,
			disableRateLimit:  true,
			socketMarkSet:     true,
			socketMark:        0,
			listInterfaces:    func() ([]localInterfaceAddr, error) { return nil, nil },
		})
		res := prober.Probe(context.Background())
		if res.IPv4.EvidenceLevel != "unavailable" || res.IPv4.CandidateIP != "" || res.IPv4.SourcesSucceeded != 1 {
			t.Fatalf("expected unavailable with <2 sources, got %+v", res.IPv4)
		}
	})
}

func TestWANProbeFiltersPrivateCGNATDocAndReservedIPs(t *testing.T) {
	nonGlobalCases := []string{
		"10.1.2.3",
		"172.16.5.4",
		"192.168.1.99",
		"100.64.10.20",
		"127.0.0.1",
		"169.254.169.254",
		"192.0.2.10",
		"198.51.100.22",
		"203.0.113.44",
		"198.18.0.1",
		"224.0.0.1",
		"240.0.0.1",
	}

	for _, badIP := range nonGlobalCases {
		t.Run(badIP, func(t *testing.T) {
			if isStrictGlobalPublicIP(netip.MustParseAddr(badIP)) {
				t.Fatalf("expected %s to be rejected by isStrictGlobalPublicIP", badIP)
			}
			s1, c1 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(badIP)) })
			s2, c2 := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(badIP)) })
			prober := newWANProberWithOptions(Config{}, wanProbeOptions{
				v4Sources:         []wanEchoSource{{Name: "s1", URL: s1.URL}, {Name: "s2", URL: s2.URL}},
				v6Sources:         []wanEchoSource{},
				rootCAs:           makeCertPool(c1, c2),
				allowLoopbackDial: true,
				disableRateLimit:  true,
				socketMarkSet:     true,
				socketMark:        0,
				directVerifiedSet: true,
				directVerified:    true,
				listInterfaces:    func() ([]localInterfaceAddr, error) { return nil, nil },
			})
			res := prober.Probe(context.Background())
			if res.IPv4.EvidenceLevel != "cgnat_or_private" || res.IPv4.CandidateIP != "" {
				t.Fatalf("expected cgnat_or_private with empty candidate_ip for %s, got %+v", badIP, res.IPv4)
			}
		})
	}

	// Verify IPv6 non-global exclusions
	for _, badV6 := range []string{"::1", "fe80::1", "fc00::1", "fd12:3456::1", "2001:db8::1", "ff02::1", "::ffff:93.184.216.34", "64:ff9b::93.184.216.34"} {
		if isStrictGlobalPublicIP(netip.MustParseAddr(badV6)) {
			t.Fatalf("expected IPv6 %s to be rejected", badV6)
		}
	}
	if !isStrictGlobalPublicIP(netip.MustParseAddr("93.184.216.34")) {
		t.Fatalf("expected 93.184.216.34 to be accepted as global public IPv4")
	}
	if !isStrictGlobalPublicIP(netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")) {
		t.Fatalf("expected IANA example.com IPv6 to be accepted as global public IPv6")
	}
}

func TestWANProbeRejectsOversizedBodyAndRedirects(t *testing.T) {
	var redirectTargetHits atomic.Int32
	redirectTarget, cTarget := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		_, _ = w.Write([]byte("93.184.216.34"))
	})
	redirectSrc, cRedir := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	})
	oversizedSrc, cOver := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		// >256 bytes payload must be rejected even if prefixed with a valid IP
		_, _ = w.Write([]byte("93.184.216.34" + strings.Repeat(" ", 300)))
	})
	htmlSrc, cHTML := newTestTLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>93.184.216.34</body></html>"))
	})

	prober := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources: []wanEchoSource{
			{Name: "redir", URL: redirectSrc.URL},
			{Name: "oversized", URL: oversizedSrc.URL},
			{Name: "html", URL: htmlSrc.URL},
		},
		v6Sources:         []wanEchoSource{},
		rootCAs:           makeCertPool(cTarget, cRedir, cOver, cHTML),
		allowLoopbackDial: true,
		disableRateLimit:  true,
		socketMarkSet:     true,
		socketMark:        0,
		listInterfaces:    func() ([]localInterfaceAddr, error) { return nil, nil },
	})

	res := prober.Probe(context.Background())
	if redirectTargetHits.Load() != 0 {
		t.Fatalf("wan-probe followed 302 redirect (%d hits); redirects MUST be blocked!", redirectTargetHits.Load())
	}
	if res.IPv4.SourcesSucceeded != 0 || res.IPv4.EvidenceLevel != "unavailable" || res.IPv4.CandidateIP != "" {
		t.Fatalf("expected all 3 hostile sources (redirect/oversized/html) to fail, got %+v", res.IPv4)
	}
}

func TestWANProbeIPv6StableVsTemporaryAndProcParser(t *testing.T) {
	// Test Linux /proc/net/if_inet6 parser for temporary (0x01), deprecated (0x20), and permanent (0x80) flags.
	rawProc := strings.Join([]string{
		"26062800022000010248189325c81946 02 40 00 80 eth0",
		"26062800022000010248189325c89999 02 40 00 01 eth0",
		"26062800022000010248189325c88888 02 40 00 20 eth0",
	}, "\n")
	parsed := parseLinuxProcIfInet6(rawProc)
	stableKey := "eth0|2606:2800:220:1:248:1893:25c8:1946"
	tempKey := "eth0|2606:2800:220:1:248:1893:25c8:9999"
	depKey := "eth0|2606:2800:220:1:248:1893:25c8:8888"

	if !parsed[stableKey].Permanent || parsed[stableKey].Temporary || parsed[stableKey].Deprecated {
		t.Fatalf("unexpected flags for stable IPv6: %+v", parsed[stableKey])
	}
	if !parsed[tempKey].Temporary {
		t.Fatalf("expected Temporary=true for 0x01 flag: %+v", parsed[tempKey])
	}
	if !parsed[depKey].Deprecated {
		t.Fatalf("expected Deprecated=true for 0x20 flag: %+v", parsed[depKey])
	}

	// Verify matchLocalInterfaceAddr rejects temporary/deprecated/virtual/unknown-flags interfaces for IPv6.
	stableAddr := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")
	tempAddr := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:9999")
	unknownAddr := netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:6666")
	addrs := []localInterfaceAddr{
		{InterfaceName: "eth0", Addr: stableAddr, IsUp: true, FlagsKnown: true, Temporary: false},
		{InterfaceName: "eth0", Addr: tempAddr, IsUp: true, FlagsKnown: true, Temporary: true},
		{InterfaceName: "eth0", Addr: unknownAddr, IsUp: true, FlagsKnown: false},
		{InterfaceName: "docker0", Addr: netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:7777"), IsUp: true, IsVirtual: true, FlagsKnown: true},
	}
	if iface, stable, tempOnly, unknownFlags := matchLocalInterfaceAddr(addrs, stableAddr, "ipv6", ""); !stable || iface != "eth0" || tempOnly || unknownFlags {
		t.Fatalf("expected stable match on eth0, got iface=%q stable=%v tempOnly=%v unknown=%v", iface, stable, tempOnly, unknownFlags)
	}
	if iface, stable, tempOnly, unknownFlags := matchLocalInterfaceAddr(addrs, tempAddr, "ipv6", ""); stable || !tempOnly || iface != "" || unknownFlags {
		t.Fatalf("expected temporary IPv6 rejected with tempOnly=true, got iface=%q stable=%v tempOnly=%v unknown=%v", iface, stable, tempOnly, unknownFlags)
	}
	if iface, stable, tempOnly, unknownFlags := matchLocalInterfaceAddr(addrs, unknownAddr, "ipv6", ""); stable || tempOnly || !unknownFlags || iface != "" {
		t.Fatalf("expected unknown-flags IPv6 rejected with unknownFlags=true, got iface=%q stable=%v tempOnly=%v unknown=%v", iface, stable, tempOnly, unknownFlags)
	}
	if _, stable, _, _ := matchLocalInterfaceAddr(addrs, netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:7777"), "ipv6", ""); stable {
		t.Fatalf("expected virtual docker0 interface IPv6 NOT to match direct_interface_match")
	}
}

func TestWANProbeIPv6UnknownFlagsSkippedNeverTreatedAsStable(t *testing.T) {
	const globalV6 = "2606:2800:220:1:248:1893:25c8:1946"
	const otherV6 = "2606:2800:220:1:248:1893:25c8:2222"

	// 1. Nil v6Flags map (non-Linux or unreadable /proc/net/if_inet6) -> FlagsKnown MUST stay false!
	base := []localInterfaceAddr{
		{InterfaceName: "eth0", Addr: netip.MustParseAddr(globalV6), IsUp: true},
		{InterfaceName: "eth0", Addr: netip.MustParseAddr(otherV6), IsUp: true},
	}
	noFlags := enrichIPv6InterfaceFlags(base, nil)
	for _, entry := range noFlags {
		if entry.FlagsKnown {
			t.Fatalf("expected FlagsKnown=false when v6Flags is nil, got %+v", entry)
		}
	}
	if picked := pickStableGlobalIPv6Source(noFlags, ""); picked.IsValid() {
		t.Fatalf("pickStableGlobalIPv6Source MUST skip unknown-flags IPv6, got %v", picked)
	}

	// 2. Partial v6Flags map -> only entry present in map gets FlagsKnown=true; missing entry stays skipped!
	partial := enrichIPv6InterfaceFlags(base, map[string]ipv6AddrFlags{
		"eth0|" + otherV6: {Permanent: true},
	})
	if partial[0].FlagsKnown || !partial[1].FlagsKnown {
		t.Fatalf("expected partial enrichment [false, true], got [%v, %v]", partial[0].FlagsKnown, partial[1].FlagsKnown)
	}
	if picked := pickStableGlobalIPv6Source(partial, ""); picked != netip.MustParseAddr(otherV6) {
		t.Fatalf("expected pickStableGlobalIPv6Source to skip unknown-flags addr and select verified %s, got %v", otherV6, picked)
	}

	// 3. End-to-end IPv6 probe with missing flags -> MUST NOT return verified_direct!
	s1, c1 := newTestIPv6TLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(globalV6 + "\n")) })
	s2, c2 := newTestIPv6TLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(globalV6 + "\n")) })
	prober := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources:         []wanEchoSource{},
		v6Sources:         []wanEchoSource{{Name: "v6-1", URL: s1.URL}, {Name: "v6-2", URL: s2.URL}},
		rootCAs:           makeCertPool(c1, c2),
		allowLoopbackDial: true,
		disableRateLimit:  true,
		socketMarkSet:     true,
		socketMark:        0,
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return noFlags, nil
		},
	})
	res := prober.Probe(context.Background())
	if res.IPv6.DirectInterfaceMatch || res.IPv6.EvidenceLevel != "unverified_upstream" || res.IPv6.Reason != "ipv6_flags_unavailable_cannot_verify_stability" {
		t.Fatalf("expected unknown-flags IPv6 to fail closed as unverified_upstream, got %+v", res.IPv6)
	}
}

func TestWANProbeEnvConfigParsing(t *testing.T) {
	t.Setenv("GATEWAY_WAN_PROBE_MARK", "0x0600")
	t.Setenv("GATEWAY_WAN_PROBE_IFACE", "eth0")
	t.Setenv("GATEWAY_WAN_PROBE_DIRECT_VERIFIED", "1")
	cfg := LoadConfig()
	if cfg.WANProbeMark != 0x0600 {
		t.Fatalf("expected WANProbeMark=0x0600, got 0x%x", cfg.WANProbeMark)
	}
	if cfg.WANProbeIface != "eth0" {
		t.Fatalf("expected WANProbeIface=eth0, got %q", cfg.WANProbeIface)
	}
	if !cfg.WANProbeDirectVerified {
		t.Fatalf("expected WANProbeDirectVerified=true")
	}
}

func newTestIPv6TLSEchoServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *x509.Certificate) {
	t.Helper()
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable in this test environment: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, srv.Certificate()
}

func TestWANProbeIPv6EndToEndStableVsTemporary(t *testing.T) {
	const globalV6 = "2606:2800:220:1:248:1893:25c8:1946"
	s1, c1 := newTestIPv6TLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(globalV6 + "\n")) })
	s2, c2 := newTestIPv6TLSEchoServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(globalV6 + "\n")) })

	// 1. Temporary IPv6 on eth0 -> MUST stay unverified_upstream (never verified_direct, even if directVerified=true)
	tempProber := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources:         []wanEchoSource{},
		v6Sources:         []wanEchoSource{{Name: "v6-1", URL: s1.URL}, {Name: "v6-2", URL: s2.URL}},
		rootCAs:           makeCertPool(c1, c2),
		allowLoopbackDial: true,
		disableRateLimit:  true,
		socketMarkSet:     true,
		socketMark:        0,
		directVerifiedSet: true,
		directVerified:    true,
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return []localInterfaceAddr{
				{InterfaceName: "eth0", Addr: netip.MustParseAddr(globalV6), IsUp: true, FlagsKnown: true, Temporary: true},
			}, nil
		},
	})
	tempRes := tempProber.Probe(context.Background())
	if tempRes.IPv6.EvidenceLevel != "unverified_upstream" || tempRes.IPv6.DirectInterfaceMatch || !tempRes.IPv6.TemporaryOrDeprecatedOnly {
		t.Fatalf("expected temporary IPv6 to produce unverified_upstream + temporary_or_deprecated_only, got %+v", tempRes.IPv6)
	}

	// 2. Stable non-temporary IPv6 on eth0 -> verified_direct + direct_interface_match=true
	stableProber := newWANProberWithOptions(Config{}, wanProbeOptions{
		v4Sources:         []wanEchoSource{},
		v6Sources:         []wanEchoSource{{Name: "v6-1", URL: s1.URL}, {Name: "v6-2", URL: s2.URL}},
		rootCAs:           makeCertPool(c1, c2),
		allowLoopbackDial: true,
		disableRateLimit:  true,
		socketMarkSet:     true,
		socketMark:        0,
		listInterfaces: func() ([]localInterfaceAddr, error) {
			return []localInterfaceAddr{
				{InterfaceName: "eth0", Addr: netip.MustParseAddr(globalV6), IsUp: true, FlagsKnown: true, Temporary: false},
			}, nil
		},
	})
	stableRes := stableProber.Probe(context.Background())
	if stableRes.IPv6.EvidenceLevel != "verified_direct" || !stableRes.IPv6.DirectInterfaceMatch || stableRes.IPv6.MatchedInterface != "eth0" || stableRes.IPv6.CandidateIP != globalV6 {
		t.Fatalf("expected stable IPv6 to produce verified_direct on eth0, got %+v", stableRes.IPv6)
	}
}
