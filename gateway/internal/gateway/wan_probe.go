package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultWANProbeMark        = 0x0200
	defaultWANProbeSourceWait  = 4 * time.Second
	defaultWANProbeTotalWait   = 8 * time.Second
	defaultWANProbeMinInterval = 2 * time.Second
	defaultWANProbeBurst       = 3
	maxWANProbeBodyBytes       = 512
)

// Fixed audited independent China HTTPS WAN IP echo sources (NEVER configurable via request params).
var (
	defaultWANProbeV4Sources = []wanEchoSource{
		{Name: "pubyun-v4", URL: "https://ip.3322.net/"},
		{Name: "ipip-v4", URL: "https://myip.ipip.net/s"},
		{Name: "oray-v4", URL: "https://ddns.oray.com/checkip"},
	}
	defaultWANProbeV6Sources = []wanEchoSource{
		{Name: "ipw-v6", URL: "https://6.ipw.cn/"},
		{Name: "neu6-v6", URL: "https://speed.neu6.edu.cn/getIP.php"},
		{Name: "yinghualuo-v6", URL: "https://v6.yinghualuo.cn/bejson"},
	}
)

type wanEchoSource struct {
	Name string
	URL  string
}

type ipv6AddrFlags struct {
	Temporary  bool
	Deprecated bool
	Tentative  bool
	DADFailed  bool
	Permanent  bool
}

type localInterfaceAddr struct {
	InterfaceName string
	Addr          netip.Addr
	IsUp          bool
	IsVirtual     bool
	FlagsKnown    bool
	Temporary     bool
	Deprecated    bool
	Tentative     bool
	DADFailed     bool
}

// wanProbeOptions holds internal test hooks ONLY (never populated from HTTP requests).
type wanProbeOptions struct {
	v4Sources         []wanEchoSource
	v6Sources         []wanEchoSource
	rootCAs           *x509.CertPool
	listInterfaces    func() ([]localInterfaceAddr, error)
	sourceTimeout     time.Duration
	totalTimeout      time.Duration
	allowLoopbackDial bool
	disableRateLimit  bool
	minInterval       time.Duration
	burstLimit        int
	nowFunc           func() time.Time
	socketMarkSet     bool
	socketMark        int
	bindIfaceSet      bool
	bindIface         string
	directVerifiedSet  bool
	directVerified     bool
	dialControlFactory func(mark int, bindIface string, onMarkApplied func(int)) func(network, address string, c syscall.RawConn) error
}

// WANProbeConfigSummary reports non-secret probe transport settings.
type WANProbeConfigSummary struct {
	SocketMark                  string `json:"socket_mark"`
	BindIface                   string `json:"bind_iface"`
	ExplicitDirectRouteVerified bool   `json:"explicit_direct_route_verified"`
	OS                          string `json:"os"`
}

// WANProbeFamilyResult represents honest, anti-pollution WAN evidence for one IP family.
type WANProbeFamilyResult struct {
	Family                      string `json:"family"`
	CandidateIP                 string `json:"candidate_ip"`
	SourcesSucceeded            int    `json:"sources_succeeded"`
	SourcesAgreed               int    `json:"sources_agreed"`
	SourcesTotal                int    `json:"sources_total"`
	DirectInterfaceMatch        bool   `json:"direct_interface_match"`
	MatchedInterface            string `json:"matched_interface"`
	TemporaryOrDeprecatedOnly   bool   `json:"temporary_or_deprecated_only,omitempty"`
	LocalCGNATDetected          bool   `json:"local_cgnat_detected,omitempty"`
	ExplicitDirectRouteVerified bool   `json:"explicit_direct_route_verified"`
	EvidenceLevel               string `json:"evidence_level"`
	Reason                      string `json:"reason"`
	LocalInterfacesChecked      int    `json:"local_interfaces_checked"`
}

// WANProbeResponse is returned by UDS+Bearer GET /v1/remote-access/wan-probe.
type WANProbeResponse struct {
	OK          bool                  `json:"ok"`
	ProbedAt    string                `json:"probed_at"`
	ProbeConfig WANProbeConfigSummary `json:"probe_config"`
	IPv4        WANProbeFamilyResult  `json:"ipv4"`
	IPv6        WANProbeFamilyResult  `json:"ipv6"`
}

// WANProber executes strict direct, proxy-free, rate-limited WAN IP probing.
type WANProber struct {
	cfg  Config
	opts wanProbeOptions

	probeMu sync.Mutex

	rateMu      sync.Mutex
	tokens      float64
	lastRefill  time.Time
	initialized bool
}

func NewWANProber(cfg Config) *WANProber {
	return newWANProberWithOptions(cfg, wanProbeOptions{})
}

func newWANProberWithOptions(cfg Config, opts wanProbeOptions) *WANProber {
	return &WANProber{
		cfg:  cfg,
		opts: opts,
	}
}

func (p *WANProber) effectiveNow() time.Time {
	if p.opts.nowFunc != nil {
		return p.opts.nowFunc().UTC()
	}
	return time.Now().UTC()
}

func (p *WANProber) effectiveSocketMark() int {
	if p.opts.socketMarkSet {
		return p.opts.socketMark
	}
	return p.cfg.WANProbeMark
}

func (p *WANProber) effectiveBindIface() string {
	if p.opts.bindIfaceSet {
		return strings.TrimSpace(p.opts.bindIface)
	}
	return strings.TrimSpace(p.cfg.WANProbeIface)
}

func (p *WANProber) effectiveDirectVerified() bool {
	if p.opts.directVerifiedSet {
		return p.opts.directVerified
	}
	return p.cfg.WANProbeDirectVerified
}

// AllowRequest enforces token-bucket rate limiting on /v1/remote-access/wan-probe.
// Returns (allowed, retryAfterSeconds).
func (p *WANProber) AllowRequest() (bool, int) {
	if p.opts.disableRateLimit {
		return true, 0
	}
	minInterval := p.opts.minInterval
	if minInterval <= 0 {
		minInterval = defaultWANProbeMinInterval
	}
	burst := p.opts.burstLimit
	if burst <= 0 {
		burst = defaultWANProbeBurst
	}

	now := p.effectiveNow()
	p.rateMu.Lock()
	defer p.rateMu.Unlock()

	if !p.initialized {
		p.initialized = true
		p.tokens = float64(burst)
		p.lastRefill = now
	} else {
		elapsed := now.Sub(p.lastRefill)
		if elapsed > 0 {
			refill := elapsed.Seconds() / minInterval.Seconds()
			p.tokens += refill
			if p.tokens > float64(burst) {
				p.tokens = float64(burst)
			}
			p.lastRefill = now
		}
	}

	if p.tokens >= 1.0 {
		p.tokens -= 1.0
		return true, 0
	}
	needed := (1.0 - p.tokens) * minInterval.Seconds()
	retryAfter := int(needed)
	if float64(retryAfter) < needed || retryAfter < 1 {
		retryAfter++
	}
	return false, retryAfter
}

// Probe executes a strictly direct, proxy-free WAN probe for both IPv4 and IPv6.
func (p *WANProber) Probe(ctx context.Context) WANProbeResponse {
	p.probeMu.Lock()
	defer p.probeMu.Unlock()

	totalWait := p.opts.totalTimeout
	if totalWait <= 0 {
		totalWait = defaultWANProbeTotalWait
	}
	probeCtx, cancel := context.WithTimeout(ctx, totalWait)
	defer cancel()

	v4Sources := p.opts.v4Sources
	if v4Sources == nil {
		v4Sources = defaultWANProbeV4Sources
	}
	v6Sources := p.opts.v6Sources
	if v6Sources == nil {
		v6Sources = defaultWANProbeV6Sources
	}

	localAddrs, _ := p.collectLocalAddrs()
	mark := p.effectiveSocketMark()
	bindIface := p.effectiveBindIface()
	directVerified := p.effectiveDirectVerified()

	var (
		v4Res WANProbeFamilyResult
		v6Res WANProbeFamilyResult
		wg    sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		v4Res = p.probeFamily(probeCtx, "ipv4", v4Sources, localAddrs, mark, bindIface, directVerified)
	}()
	go func() {
		defer wg.Done()
		v6Res = p.probeFamily(probeCtx, "ipv6", v6Sources, localAddrs, mark, bindIface, directVerified)
	}()
	wg.Wait()

	return WANProbeResponse{
		OK:       true,
		ProbedAt: p.effectiveNow().Format(time.RFC3339),
		ProbeConfig: WANProbeConfigSummary{
			SocketMark:                  fmt.Sprintf("0x%04x", mark),
			BindIface:                   bindIface,
			ExplicitDirectRouteVerified: directVerified,
			OS:                          runtime.GOOS,
		},
		IPv4: v4Res,
		IPv6: v6Res,
	}
}

func (p *WANProber) probeFamily(
	ctx context.Context,
	family string,
	sources []wanEchoSource,
	localAddrs []localInterfaceAddr,
	mark int,
	bindIface string,
	directVerified bool,
) WANProbeFamilyResult {
	localChecked := countEligibleLocalInterfaces(localAddrs, family, bindIface)
	localCGNAT := hasLocalCGNAT(localAddrs, bindIface)

	// Select an optional stable global IPv6 LocalAddr to bind source IP on real networks.
	var localBindIP netip.Addr
	if family == "ipv6" && !p.opts.allowLoopbackDial {
		localBindIP = pickStableGlobalIPv6Source(localAddrs, bindIface)
	}

	type echoOutcome struct {
		addr              netip.Addr
		ok                bool
		bypassMarkApplied bool
		err               string
	}
	outcomes := make([]echoOutcome, len(sources))
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s wanEchoSource) {
			defer wg.Done()
			addr, bypassApplied, errCode := p.queryEchoSource(ctx, family, s, mark, bindIface, localBindIP)
			if errCode == "" && addr.IsValid() {
				outcomes[idx] = echoOutcome{addr: addr, ok: true, bypassMarkApplied: bypassApplied}
			} else {
				outcomes[idx] = echoOutcome{ok: false, err: errCode}
			}
		}(i, src)
	}
	wg.Wait()

	counts := make(map[netip.Addr]int)
	succeeded := 0
	bypassAppliedCount := 0
	var responded []netip.Addr
	for _, out := range outcomes {
		if !out.ok || !out.addr.IsValid() {
			continue
		}
		succeeded++
		if out.bypassMarkApplied {
			bypassAppliedCount++
		}
		counts[out.addr]++
		responded = append(responded, out.addr)
	}

	maxAgreed := 0
	var topIP netip.Addr
	for ip, cnt := range counts {
		if cnt > maxAgreed {
			maxAgreed = cnt
			topIP = ip
		}
	}

	res := WANProbeFamilyResult{
		Family:                 family,
		SourcesSucceeded:       succeeded,
		SourcesAgreed:          maxAgreed,
		SourcesTotal:           len(sources),
		LocalCGNATDetected:     family == "ipv4" && localCGNAT,
		LocalInterfacesChecked: localChecked,
	}

	if succeeded == 0 {
		res.EvidenceLevel = "unavailable"
		res.Reason = "no_echo_sources_succeeded"
		return res
	}

	if succeeded == 1 {
		if !isStrictGlobalPublicIP(responded[0]) {
			res.EvidenceLevel = "cgnat_or_private"
			res.Reason = "echo_returned_non_global_address"
			return res
		}
		res.EvidenceLevel = "unavailable"
		res.Reason = "insufficient_echo_sources_succeeded"
		return res
	}

	// succeeded >= 2: ALL succeeded sources MUST agree identically.
	if len(counts) > 1 {
		res.EvidenceLevel = "inconsistent"
		res.Reason = "echo_sources_disagreed"
		return res
	}

	agreed := topIP
	if !isStrictGlobalPublicIP(agreed) {
		res.EvidenceLevel = "cgnat_or_private"
		res.Reason = "echo_returned_non_global_address"
		return res
	}

	// Valid strict global unicast IP agreed across >=2 independent sources.
	res.CandidateIP = agreed.String()

	matchedIface, stableMatch, tempOrDepMatch, unknownFlagsMatch := matchLocalInterfaceAddr(localAddrs, agreed, family, bindIface)
	res.DirectInterfaceMatch = stableMatch
	if stableMatch {
		res.MatchedInterface = matchedIface
	}
	if family == "ipv6" && !stableMatch && tempOrDepMatch {
		res.TemporaryOrDeprecatedOnly = true
	}

	if family == "ipv6" {
		// IPv6 MUST directly match a stable, non-temporary, non-deprecated global address on a local service interface
		// whose kernel flags were explicitly verified (unknown flags are NEVER treated as stable!).
		if stableMatch {
			res.ExplicitDirectRouteVerified = true
			res.EvidenceLevel = "verified_direct"
			res.Reason = "local_stable_ipv6_interface_verified"
		} else {
			res.ExplicitDirectRouteVerified = false
			res.EvidenceLevel = "unverified_upstream"
			if tempOrDepMatch {
				res.Reason = "temporary_or_deprecated_ipv6"
			} else if unknownFlagsMatch {
				res.Reason = "ipv6_flags_unavailable_cannot_verify_stability"
			} else {
				res.Reason = "ipv6_not_assigned_to_local_service_interface"
			}
		}
		return res
	}

	// IPv4:
	// 1. Direct non-virtual local WAN interface match -> verified_direct.
	// 2. Local non-virtual interface holds ISP CGNAT (100.64.0.0/10) -> stay unverified_upstream.
	// 3. Explicit operator-verified direct route (GATEWAY_WAN_PROBE_DIRECT_VERIFIED=1) -> verified_direct.
	// 4. Standard home deployment behind main router NAT: requires transparent-proxy bypass bit (0x0200)
	//    configured AND actually applied by the dialer on all agreed sources (>=2) -> consensus_public;
	//    otherwise fail closed to unverified_upstream (bypass_mark_not_applied).
	if stableMatch {
		res.ExplicitDirectRouteVerified = true
		res.EvidenceLevel = "verified_direct"
		res.Reason = "local_direct_wan_interface_verified"
		return res
	}
	if localCGNAT {
		res.ExplicitDirectRouteVerified = false
		res.EvidenceLevel = "unverified_upstream"
		res.Reason = "local_interface_cgnat_detected"
		return res
	}
	if directVerified {
		res.ExplicitDirectRouteVerified = true
		res.EvidenceLevel = "verified_direct"
		res.Reason = "explicit_direct_route_verified"
		return res
	}
	if hasBypassMarkBit(mark) && bypassAppliedCount == succeeded && bypassAppliedCount >= 2 {
		res.ExplicitDirectRouteVerified = false
		res.EvidenceLevel = "consensus_public"
		res.Reason = "consistent_multi_source_public_ipv4"
		return res
	}
	res.ExplicitDirectRouteVerified = false
	res.EvidenceLevel = "unverified_upstream"
	res.Reason = "bypass_mark_not_applied"
	return res
}

func hasBypassMarkBit(mark int) bool {
	return mark > 0 && (mark&defaultWANProbeMark) == defaultWANProbeMark
}

func (p *WANProber) queryEchoSource(
	ctx context.Context,
	family string,
	src wanEchoSource,
	mark int,
	bindIface string,
	localBindIP netip.Addr,
) (netip.Addr, bool, string) {
	parsedURL, err := url.Parse(src.URL)
	if err != nil || !strings.EqualFold(parsedURL.Scheme, "https") || parsedURL.Hostname() == "" {
		return netip.Addr{}, false, "invalid_source_url"
	}

	sourceWait := p.opts.sourceTimeout
	if sourceWait <= 0 {
		sourceWait = defaultWANProbeSourceWait
	}
	reqCtx, cancel := context.WithTimeout(ctx, sourceWait)
	defer cancel()

	tcpNet := "tcp4"
	ipLookupNet := "ip4"
	if family == "ipv6" {
		tcpNet = "tcp6"
		ipLookupNet = "ip6"
	}

	var localTCPAddr net.Addr
	if localBindIP.IsValid() {
		localTCPAddr = &net.TCPAddr{IP: net.IP(localBindIP.AsSlice())}
	}

	var (
		markApplied atomic.Bool
		appliedMark atomic.Int64
	)
	onMarkApplied := func(applied int) {
		appliedMark.Store(int64(applied))
		markApplied.Store(true)
	}
	dialControlBuilder := wanProbeDialControl
	if p.opts.dialControlFactory != nil {
		dialControlBuilder = p.opts.dialControlFactory
	}

	dialer := &net.Dialer{
		Timeout:   minDuration(sourceWait, 3*time.Second),
		LocalAddr: localTCPAddr,
		Control:   dialControlBuilder(mark, bindIface, onMarkApplied),
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    p.opts.rootCAs,
	}

	transport := &http.Transport{
		// Strictly disable all HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / SUB_FETCH_PROXY env vars!
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   minDuration(sourceWait, 3*time.Second),
		ResponseHeaderTimeout: sourceWait,
		TLSClientConfig:       tlsCfg,
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			markApplied.Store(false)
			appliedMark.Store(0)
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, splitErr
			}
			// If host is already an IP literal, validate it directly.
			if literalIP, parseErr := netip.ParseAddr(host); parseErr == nil {
				if family == "ipv4" && !literalIP.Is4() {
					return nil, errors.New("echo target family mismatch (expected ipv4)")
				}
				if family == "ipv6" && (!literalIP.Is6() || literalIP.Is4In6()) {
					return nil, errors.New("echo target family mismatch (expected ipv6)")
				}
				if !p.opts.allowLoopbackDial && !isStrictGlobalPublicIP(literalIP) {
					return nil, errors.New("echo target resolved to non-global address")
				}
				return dialer.DialContext(dctx, tcpNet, net.JoinHostPort(literalIP.String(), port))
			}

			ips, lookupErr := net.DefaultResolver.LookupNetIP(dctx, ipLookupNet, host)
			if lookupErr != nil || len(ips) == 0 {
				if lookupErr != nil {
					return nil, lookupErr
				}
				return nil, errors.New("no DNS records for echo target")
			}
			var chosen netip.Addr
			for _, candidate := range ips {
				if family == "ipv4" && !candidate.Is4() {
					continue
				}
				if family == "ipv6" && (!candidate.Is6() || candidate.Is4In6()) {
					continue
				}
				if !p.opts.allowLoopbackDial && !isStrictGlobalPublicIP(candidate) {
					continue
				}
				chosen = candidate
				break
			}
			if !chosen.IsValid() {
				return nil, errors.New("echo target resolved only to non-global addresses")
			}
			return dialer.DialContext(dctx, tcpNet, net.JoinHostPort(chosen.String(), port))
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   sourceWait,
		// Strictly forbid following redirects!
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, src.URL, nil)
	if err != nil {
		return netip.Addr{}, false, "request_build_failed"
	}
	req.Header.Set("User-Agent", "PolicyGate-WANProbe/1")
	req.Header.Set("Accept", "text/plain, application/json;q=0.9, */*;q=0.1")
	req.Header.Set("Connection", "close")

	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, false, "request_failed"
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64))
		return netip.Addr{}, false, "redirect_blocked"
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64))
		return netip.Addr{}, false, "non_200_status"
	}

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxWANProbeBodyBytes+1))
	if readErr != nil {
		return netip.Addr{}, false, "body_read_failed"
	}
	if len(raw) > maxWANProbeBodyBytes {
		return netip.Addr{}, false, "body_too_large"
	}

	addr, ok := parseWANProbeBody(raw, family)
	if !ok {
		return netip.Addr{}, false, "invalid_ip_body"
	}
	bypassOK := markApplied.Load() &&
		hasBypassMarkBit(mark) &&
		int(appliedMark.Load()) == mark &&
		hasBypassMarkBit(int(appliedMark.Load()))
	return addr, bypassOK, ""
}

const currentIPAddressPrefix = "current ip address:"

// parseWANProbeBody strictly parses an echo response matching one of three controlled formats:
//  1. Pure single-line IP text (e.g. "93.184.216.34")
//  2. Case-insensitive "Current IP Address: <IP>" prefix format
//  3. Controlled small JSON object containing a single string "ip" field (e.g. {"ip":"..."})
//
// It NEVER scrapes IPs from arbitrary HTML or multi-line prose, and strictly validates target family.
func parseWANProbeBody(raw []byte, family string) (netip.Addr, bool) {
	if len(raw) == 0 || len(raw) > maxWANProbeBodyBytes {
		return netip.Addr{}, false
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return netip.Addr{}, false
	}

	var candidate string
	switch {
	case strings.HasPrefix(text, "{") && strings.HasSuffix(text, "}"):
		extracted, ok := extractJSONIPField(text)
		if !ok {
			return netip.Addr{}, false
		}
		candidate = extracted
	case len(text) > len(currentIPAddressPrefix) && strings.EqualFold(text[:len(currentIPAddressPrefix)], currentIPAddressPrefix):
		candidate = strings.TrimSpace(text[len(currentIPAddressPrefix):])
	default:
		candidate = text
	}

	return parseStrictFamilyIP(candidate, family)
}

func extractJSONIPField(text string) (string, bool) {
	dec := json.NewDecoder(strings.NewReader(text))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return "", false
	}
	var ipVal string
	foundIP := false
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return "", false
		}
		key, ok := kTok.(string)
		if !ok {
			return "", false
		}
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return "", false
		}
		if strings.EqualFold(key, "ip") {
			if foundIP {
				return "", false
			}
			trimmedVal := bytes.TrimSpace(rawVal)
			if len(trimmedVal) == 0 || bytes.Equal(trimmedVal, []byte("null")) {
				return "", false
			}
			var s string
			if err := json.Unmarshal(trimmedVal, &s); err != nil {
				return "", false
			}
			ipVal = strings.TrimSpace(s)
			foundIP = true
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return "", false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", false
	}
	if !foundIP || ipVal == "" {
		return "", false
	}
	return ipVal, true
}

func parseStrictFamilyIP(candidate, family string) (netip.Addr, bool) {
	if candidate == "" || len(candidate) > 64 {
		return netip.Addr{}, false
	}
	if strings.ContainsAny(candidate, " \t\r\n<>\"'{}[];,") {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(candidate)
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	if family == "ipv4" {
		if !addr.Is4() {
			return netip.Addr{}, false
		}
		return addr, true
	}
	if family == "ipv6" {
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, false
		}
		return addr, true
	}
	return netip.Addr{}, false
}

// ---------------- Strict Non-Global IP Classification ----------------

var (
	excludedV4Prefixes = mustParsePrefixes([]string{
		"0.0.0.0/8",       // Unspecified / this-network
		"10.0.0.0/8",      // RFC1918
		"100.64.0.0/10",   // CGNAT RFC 6598
		"127.0.0.0/8",     // Loopback
		"169.254.0.0/16",  // Link-local & cloud metadata
		"172.16.0.0/12",   // RFC1918
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1 documentation
		"192.168.0.0/16",  // RFC1918
		"198.18.0.0/15",   // Benchmarking / FakeIP
		"198.51.100.0/24", // TEST-NET-2 documentation
		"203.0.113.0/24",  // TEST-NET-3 documentation
		"224.0.0.0/4",     // Multicast
		"240.0.0.0/4",     // Reserved & broadcast
	})
	cgnatV4Prefix       = netip.MustParsePrefix("100.64.0.0/10")
	globalUnicastV6Root = netip.MustParsePrefix("2000::/3")
	excludedV6Prefixes  = mustParsePrefixes([]string{
		"::/128",           // Unspecified
		"::1/128",          // Loopback
		"::ffff:0:0/96",    // IPv4-mapped
		"64:ff9b::/96",     // NAT64 well-known
		"64:ff9b:1::/48",   // NAT64 local-use
		"100::/64",         // Discard
		"2001::/32",        // Teredo
		"2001:2::/48",      // Benchmarking
		"2001:10::/28",     // ORCHID
		"2001:20::/28",     // ORCHIDv2
		"2001:db8::/32",    // Documentation RFC 3849
		"2002::/16",        // 6to4
		"fc00::/7",         // ULA private
		"fe80::/10",        // Link-local
		"ff00::/8",         // Multicast
		"fd00:ec2::254/128", // Cloud metadata
	})
)

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, item := range raw {
		out = append(out, netip.MustParsePrefix(item))
	}
	return out
}

// isStrictGlobalPublicIP returns true ONLY for routable global unicast IPv4/IPv6 addresses,
// strictly rejecting RFC1918, CGNAT, loopback, link-local, multicast, documentation, and reserved ranges.
func isStrictGlobalPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.Is4In6() {
		return false
	}
	if addr.Is4() {
		for _, pfx := range excludedV4Prefixes {
			if pfx.Contains(addr) {
				return false
			}
		}
		return addr.IsGlobalUnicast()
	}
	if addr.Is6() {
		if !globalUnicastV6Root.Contains(addr) {
			return false
		}
		for _, pfx := range excludedV6Prefixes {
			if pfx.Contains(addr) {
				return false
			}
		}
		return addr.IsGlobalUnicast()
	}
	return false
}

// ---------------- Local Host Interface Inspection ----------------

func (p *WANProber) collectLocalAddrs() ([]localInterfaceAddr, error) {
	if p.opts.listInterfaces != nil {
		return p.opts.listInterfaces()
	}
	return inspectHostInterfaceAddrs()
}

func inspectHostInterfaceAddrs() ([]localInterfaceAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	v6Flags := readLinuxIPv6AddrFlags()
	var out []localInterfaceAddr
	for _, iface := range ifaces {
		isUp := iface.Flags&net.FlagUp != 0
		isLoopback := iface.Flags&net.FlagLoopback != 0
		if isLoopback {
			continue
		}
		isVirtual := isVirtualOrTunnelIfaceName(iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			entry := localInterfaceAddr{
				InterfaceName: iface.Name,
				Addr:          addr,
				IsUp:          isUp,
				IsVirtual:     isVirtual,
				FlagsKnown:    addr.Is4(),
			}
			out = append(out, entry)
		}
	}
	return enrichIPv6InterfaceFlags(out, v6Flags), nil
}

// enrichIPv6InterfaceFlags attaches Linux /proc/net/if_inet6 flags to IPv6 interface entries.
// Any IPv6 address missing from v6Flags (or when v6Flags is nil on non-Linux / unreadable procfs)
// keeps FlagsKnown=false so it is NEVER assumed to be a stable global address.
func enrichIPv6InterfaceFlags(addrs []localInterfaceAddr, v6Flags map[string]ipv6AddrFlags) []localInterfaceAddr {
	enriched := make([]localInterfaceAddr, len(addrs))
	copy(enriched, addrs)
	for i := range enriched {
		item := &enriched[i]
		if !item.Addr.Is6() || item.Addr.Is4In6() {
			continue
		}
		if v6Flags == nil {
			item.FlagsKnown = false
			continue
		}
		key := item.InterfaceName + "|" + item.Addr.String()
		fl, found := v6Flags[key]
		if !found {
			item.FlagsKnown = false
			continue
		}
		item.FlagsKnown = true
		item.Temporary = fl.Temporary
		item.Deprecated = fl.Deprecated
		item.Tentative = fl.Tentative
		item.DADFailed = fl.DADFailed
	}
	return enriched
}

// parseLinuxProcIfInet6 parses Linux `/proc/net/if_inet6` lines to identify temporary/deprecated/tentative IPv6 flags.
// Kernel flags from include/uapi/linux/if_addr.h:
//
//	0x01 IFA_F_TEMPORARY, 0x08 IFA_F_DADFAILED, 0x20 IFA_F_DEPRECATED, 0x40 IFA_F_TENTATIVE, 0x80 IFA_F_PERMANENT.
func parseLinuxProcIfInet6(raw string) map[string]ipv6AddrFlags {
	res := make(map[string]ipv6AddrFlags)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		hexIP := strings.TrimSpace(fields[0])
		if len(hexIP) != 32 {
			continue
		}
		ipBytes, err := hex.DecodeString(hexIP)
		if err != nil || len(ipBytes) != 16 {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipBytes)
		if !ok {
			continue
		}
		flagVal, err := strconv.ParseUint(strings.TrimSpace(fields[4]), 16, 32)
		if err != nil {
			continue
		}
		ifname := strings.TrimSpace(fields[5])
		res[ifname+"|"+addr.String()] = ipv6AddrFlags{
			Temporary:  flagVal&0x01 != 0,
			DADFailed:  flagVal&0x08 != 0,
			Deprecated: flagVal&0x20 != 0,
			Tentative:  flagVal&0x40 != 0,
			Permanent:  flagVal&0x80 != 0,
		}
	}
	return res
}

func isDockerBridgeIfaceName(lower string) bool {
	if !strings.HasPrefix(lower, "br-") || len(lower) != 15 {
		return false
	}
	for i := 3; i < len(lower); i++ {
		c := lower[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isVirtualOrTunnelIfaceName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "lo" {
		return true
	}
	if isDockerBridgeIfaceName(lower) {
		return true
	}
	for _, pfx := range []string{
		"docker",
		"veth",
		"tun",
		"tap",
		"wg",
		"tailscale",
		"utun",
		"cni",
		"flannel",
		"podman",
		"virbr",
	} {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

func countEligibleLocalInterfaces(addrs []localInterfaceAddr, family, bindIface string) int {
	seen := make(map[string]struct{})
	for _, item := range addrs {
		if !item.IsUp {
			continue
		}
		if bindIface != "" && item.InterfaceName != bindIface {
			continue
		}
		if bindIface == "" && item.IsVirtual {
			continue
		}
		if family == "ipv4" && !item.Addr.Is4() {
			continue
		}
		if family == "ipv6" && (!item.Addr.Is6() || item.Addr.Is4In6()) {
			continue
		}
		seen[item.InterfaceName] = struct{}{}
	}
	return len(seen)
}

func hasLocalCGNAT(addrs []localInterfaceAddr, bindIface string) bool {
	for _, item := range addrs {
		if !item.IsUp {
			continue
		}
		if bindIface != "" && item.InterfaceName != bindIface {
			continue
		}
		if bindIface == "" && item.IsVirtual {
			continue
		}
		if item.Addr.Is4() && cgnatV4Prefix.Contains(item.Addr) {
			return true
		}
	}
	return false
}

func matchLocalInterfaceAddr(
	addrs []localInterfaceAddr,
	target netip.Addr,
	family string,
	bindIface string,
) (matchedIface string, stableMatch bool, tempOrDeprecatedMatch bool, unknownFlagsMatch bool) {
	for _, item := range addrs {
		if !item.IsUp || item.Addr != target {
			continue
		}
		if bindIface != "" && item.InterfaceName != bindIface {
			continue
		}
		if bindIface == "" && item.IsVirtual {
			continue
		}
		if family == "ipv6" {
			// Fail-Closed: IPv6 addresses without verified kernel flags are skipped and NEVER treated as stable!
			if !item.FlagsKnown {
				unknownFlagsMatch = true
				continue
			}
			if item.Temporary || item.Deprecated || item.Tentative || item.DADFailed {
				tempOrDeprecatedMatch = true
				continue
			}
		}
		return item.InterfaceName, true, false, false
	}
	return "", false, tempOrDeprecatedMatch, unknownFlagsMatch
}

func pickStableGlobalIPv6Source(addrs []localInterfaceAddr, bindIface string) netip.Addr {
	for _, item := range addrs {
		if !item.IsUp {
			continue
		}
		if bindIface != "" && item.InterfaceName != bindIface {
			continue
		}
		if bindIface == "" && item.IsVirtual {
			continue
		}
		if !item.Addr.Is6() || item.Addr.Is4In6() {
			continue
		}
		if !item.FlagsKnown || item.Temporary || item.Deprecated || item.Tentative || item.DADFailed {
			continue
		}
		if isStrictGlobalPublicIP(item.Addr) {
			return item.Addr
		}
	}
	return netip.Addr{}
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}
