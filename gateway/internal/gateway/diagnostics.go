package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type DiagnosticsResponse struct {
	NetworkMode string                `json:"network_mode"`
	ProxyEngine string                `json:"proxy_engine"`
	Sysctls     map[string]*int       `json:"sysctls"`
	PBRReturn   PBRDiagnostics        `json:"pbr_return"`
	Dataplane   DataplaneDiagnostics  `json:"dataplane"`
	DNSInbound  DNSInboundDiagnostics `json:"dns_inbound"`
	Platform    string                `json:"platform"`
}

type PBRDiagnostics struct {
	Status         string         `json:"status"`
	Summary        string         `json:"summary"`
	RoutePresent   bool           `json:"route_present"`
	TablePresent   bool           `json:"table_present"`
	RulePresent    bool           `json:"rule_present"`
	PolicyIPRules  []string       `json:"policy_ip_rules"`
	TablePreview   []string       `json:"table_preview"`
	PacketCounters map[string]int `json:"packet_counters"`
}

type DataplaneDiagnostics struct {
	Status                string `json:"status"`
	Summary               string `json:"summary"`
	TProxyTablePresent    bool   `json:"tproxy_table_present"`
	TProxyRulePresent     bool   `json:"tproxy_rule_present"`
	TProxyRoutePresent    bool   `json:"tproxy_route_present"`
	TunRoutePresent       bool   `json:"tun_route_present"`
	TProxyPackets         int    `json:"tproxy_packets"`
	TunTablePresent       bool   `json:"tun_table_present"`
	TunRulePresent        bool   `json:"tun_rule_present"`
	TunIfaceUp            bool   `json:"tun_iface_up"`
	SendRedirectsDisabled *bool  `json:"send_redirects_disabled,omitempty"`
	HookInstalled         bool   `json:"hook_installed"`
}

type DNSInboundDiagnostics struct {
	Port      int  `json:"port"`
	Listening bool `json:"listening"`
}

type diagProbeSnapshot struct {
	IsLinux                         bool
	Platform                        string
	Sysctls                         map[string]*int
	DNSPort                         int
	DNSListening                    bool
	HookInstalled                   bool
	TunIfaceUp                      bool
	NFTTablesRaw                    string
	NFTErr                          error
	IPRulesRaw                      string
	IPErr                           error
	PBRTableName                    string
	PBRTableRaw                     string
	TProxyTableRaw                  string
	TunTableRaw                     string
	TProxyRoute, TunRoute, PBRRoute bool
}

var (
	counterPacketsRe = regexp.MustCompile(`packets\s+(\d+)`)
)

// Mirror the hook's interface selection on each probe: Docker may renumber
// interfaces on restart. A route via another hop is not a transit attachment.
func resolveTransitIface(ctx context.Context, iface string) string {
	if iface != "auto" {
		return iface
	}
	gw := strings.TrimSpace(os.Getenv("GATEWAY_PBR_GW"))
	if net.ParseIP(gw).To4() == nil {
		return ""
	}
	raw, err := runReadOnlyCmd(ctx, "ip", "-4", "route", "get", gw)
	if err != nil {
		return ""
	}
	line, _, _ := strings.Cut(raw, "\n")
	fields := strings.Fields(line)
	dev := ""
	for i, field := range fields {
		if field == "via" {
			return ""
		}
		if field == "dev" && i+1 < len(fields) && fields[i+1] != "lo" {
			dev = fields[i+1]
		}
	}
	return dev
}

func resolveLANIface(ctx context.Context, cfg Config) string {
	if cfg.LANIface != "auto" {
		return cfg.LANIface
	}
	raw, err := runReadOnlyCmd(ctx, "ip", "-4", "-o", "addr", "show")
	if err != nil {
		return ""
	}
	lan := strings.TrimSpace(os.Getenv("GATEWAY_LAN_IP"))
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[2] != "inet" {
			continue
		}
		dev, _, _ := strings.Cut(fields[1], "@")
		addr, _, _ := strings.Cut(fields[3], "/")
		if dev != "lo" && dev != cfg.TransitIface && (lan == "" || addr == lan) {
			return dev
		}
	}
	return ""
}

// CollectDiagnostics performs a strictly read-only inspection of sysctls, nftables, ip rules, TUN, and DNS port.
func CollectDiagnostics(ctx context.Context, cfg Config, overlay ConfigOverlaySummary, hook *DataplaneHook) DiagnosticsResponse {
	cfg.TransitIface = resolveTransitIface(ctx, cfg.TransitIface)
	cfg.LANIface = resolveLANIface(ctx, cfg)
	sysctls := map[string]*int{
		"ip_forward":             readSysctlInt("/proc/sys/net/ipv4/ip_forward"),
		"rp_filter_all":          readSysctlInt("/proc/sys/net/ipv4/conf/all/rp_filter"),
		"rp_filter_default":      readSysctlInt("/proc/sys/net/ipv4/conf/default/rp_filter"),
		"send_redirects_all":     readSysctlInt("/proc/sys/net/ipv4/conf/all/send_redirects"),
		"send_redirects_default": readSysctlInt("/proc/sys/net/ipv4/conf/default/send_redirects"),
	}
	if cfg.LANIface != "" {
		sysctls["rp_filter_lan"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", cfg.LANIface))
		sysctls["send_redirects_lan"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/send_redirects", cfg.LANIface))
	}
	if cfg.TransitIface != "" {
		sysctls["rp_filter_transit"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/rp_filter", cfg.TransitIface))
		sysctls["send_redirects_transit"] = readSysctlInt(fmt.Sprintf("/proc/sys/net/ipv4/conf/%s/send_redirects", cfg.TransitIface))
	}

	dnsPort := 1053
	if overlay.DNSPort != nil && *overlay.DNSPort > 0 {
		dnsPort = *overlay.DNSPort
	}

	snap := diagProbeSnapshot{
		IsLinux:       runtime.GOOS == "linux",
		Platform:      runtime.GOOS + "/" + runtime.GOARCH,
		Sysctls:       sysctls,
		DNSPort:       dnsPort,
		DNSListening:  probeLocalPortListening(dnsPort),
		HookInstalled: hook != nil && hook.Available(),
		TunIfaceUp:    probeTunInterfaceUp(cfg.TunIface),
	}

	if snap.IsLinux {
		snap.NFTTablesRaw, snap.NFTErr = runReadOnlyCmd(ctx, "nft", "list", "tables")
		snap.IPRulesRaw, snap.IPErr = runReadOnlyCmd(ctx, "ip", "-4", "-N", "rule", "show")
		if cfg.NetworkMode != "none" {
			if cfg.ProxyEngine == "tun" {
				snap.TunRoute = tunPolicy(cfg).routePresent(ctx)
			} else {
				snap.TProxyRoute = tproxyPolicy().routePresent(ctx)
			}
			if cfg.NetworkMode == "pbr_return" {
				snap.PBRRoute = pbrPolicy(cfg).routePresent(ctx)
			}
		}
		if snap.NFTErr == nil {
			if strings.Contains(snap.NFTTablesRaw, "policygate_tproxy") {
				snap.TProxyTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_tproxy")
			}
			if strings.Contains(snap.NFTTablesRaw, "policygate_tun") {
				snap.TunTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_tun")
			}
			switch {
			case strings.Contains(snap.NFTTablesRaw, "policygate_pbr"):
				snap.PBRTableName = "policygate_pbr"
				snap.PBRTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "policygate_pbr")
			case strings.Contains(snap.NFTTablesRaw, "pbr_return"):
				snap.PBRTableName = "pbr_return"
				snap.PBRTableRaw, _ = runReadOnlyCmd(ctx, "nft", "list", "table", "inet", "pbr_return")
			}
		}
	}

	return evaluateDiagnostics(cfg, snap)
}

func evaluateDiagnostics(cfg Config, snap diagProbeSnapshot) DiagnosticsResponse {
	sendRedirDisabled := evalSendRedirectsDisabled(snap.Sysctls)

	resp := DiagnosticsResponse{
		NetworkMode: cfg.NetworkMode,
		ProxyEngine: cfg.ProxyEngine,
		Sysctls:     snap.Sysctls,
		Platform:    snap.Platform,
		DNSInbound: DNSInboundDiagnostics{
			Port:      snap.DNSPort,
			Listening: snap.DNSListening,
		},
		Dataplane: DataplaneDiagnostics{
			Status:                "skipped",
			Summary:               "dataplane probe skipped",
			HookInstalled:         snap.HookInstalled,
			TunIfaceUp:            snap.TunIfaceUp,
			SendRedirectsDisabled: sendRedirDisabled,
		},
		PBRReturn: PBRDiagnostics{
			Status:         "skipped",
			Summary:        "network mode does not require pbr_return",
			PolicyIPRules:  []string{},
			TablePreview:   []string{},
			PacketCounters: map[string]int{},
		},
	}

	if !snap.IsLinux {
		resp.PBRReturn.Summary = fmt.Sprintf("read-only Linux nftables/ip-rule probe unavailable on %s", snap.Platform)
		resp.Dataplane.Summary = resp.PBRReturn.Summary
		return resp
	}

	policyRules := extractPolicyIPRules(snap.IPRulesRaw)
	hasTProxyRule := snap.IPErr == nil && tproxyPolicy().matches(policyRules)
	hasTunRule := snap.IPErr == nil && tunPolicy(cfg).matches(policyRules)
	hasPBRRule := snap.IPErr == nil && pbrPolicy(cfg).matches(policyRules)
	resp.Dataplane.TunRoutePresent = snap.TunRoute
	resp.Dataplane.TProxyRoutePresent = snap.TProxyRoute
	resp.PBRReturn.RoutePresent = snap.PBRRoute

	if cfg.NetworkMode == "none" {
		resp.Dataplane.Status = "skipped"
		resp.Dataplane.Summary = "network_mode=none skips dataplane rules"
		resp.PBRReturn.Status = "skipped"
		resp.PBRReturn.Summary = "network_mode=none skips pbr_return probe"
		resp.PBRReturn.PolicyIPRules = policyRules
		return resp
	}

	// Evaluate dataplane (tproxy / tun)
	if cfg.ProxyEngine == "tun" {
		tunTablePresent := snap.NFTErr == nil && strings.Contains(snap.NFTTablesRaw, "policygate_tun")
		resp.Dataplane.TunTablePresent = tunTablePresent
		resp.Dataplane.TunRulePresent = hasTunRule
		switch {
		case !snap.TunIfaceUp:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = fmt.Sprintf("TUN interface (%s) is not up", cfg.TunIface)
		case !snap.TunRoute:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = fmt.Sprintf("missing default route via %s in table %s", cfg.TunIface, tunPolicy(cfg).table)
		case !tunTablePresent || !hasTunRule:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = "TUN interface is up, but policygate_tun table or policy routing rule (table 101) is missing"
		case cfg.NetworkMode == "side_router" && sendRedirDisabled != nil && !*sendRedirDisabled:
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = "TUN dataplane active, but send_redirects is not disabled (risk of ICMP Redirect loops)"
		default:
			resp.Dataplane.Status = "ok"
			resp.Dataplane.Summary = fmt.Sprintf("TUN dataplane (%s) and policy routing rule (table 101) active", cfg.TunIface)
		}
	} else {
		if snap.NFTErr != nil && snap.IPErr != nil {
			resp.Dataplane.Status = "warn"
			resp.Dataplane.Summary = fmt.Sprintf("nft/ip probe unavailable: %v", snap.NFTErr)
		} else {
			tproxyPresent := snap.NFTErr == nil && strings.Contains(snap.NFTTablesRaw, "policygate_tproxy")
			resp.Dataplane.TProxyTablePresent = tproxyPresent
			resp.Dataplane.TProxyRulePresent = hasTProxyRule
			if tproxyPresent && snap.TProxyTableRaw != "" {
				resp.Dataplane.TProxyPackets = sumCounterPackets(snap.TProxyTableRaw)
			}
			switch {
			case !snap.TProxyRoute:
				resp.Dataplane.Status = "warn"
				resp.Dataplane.Summary = fmt.Sprintf("missing local default route via lo in table %s", tproxyPolicy().table)
			case tproxyPresent && hasTProxyRule && cfg.NetworkMode == "side_router" && sendRedirDisabled != nil && !*sendRedirDisabled:
				resp.Dataplane.Status = "warn"
				resp.Dataplane.Summary = "TProxy table/rule active, but send_redirects is not 0 in side_router mode"
			case tproxyPresent && hasTProxyRule:
				resp.Dataplane.Status = "ok"
				if cfg.NetworkMode == "side_router" {
					resp.Dataplane.Summary = "TProxy table (policygate_tproxy), ip rule (table 100), and send_redirects=0 active"
				} else {
					resp.Dataplane.Summary = "TProxy table (policygate_tproxy) and ip rule (table 100) active"
				}
			case !snap.HookInstalled:
				resp.Dataplane.Status = "skipped"
				resp.Dataplane.Summary = "dataplane hook script not installed"
			default:
				resp.Dataplane.Status = "warn"
				resp.Dataplane.Summary = fmt.Sprintf(
					"TProxy dataplane incomplete (table_present=%t, rule_present=%t)",
					tproxyPresent,
					hasTProxyRule,
				)
			}
		}
	}

	// Evaluate PBR return
	if cfg.NetworkMode == "side_router" {
		resp.PBRReturn.Status = "skipped"
		resp.PBRReturn.Summary = "side_router mode does not use symmetric pbr_return (table 90); transparent proxy runs directly on LAN interface"
		resp.PBRReturn.PolicyIPRules = policyRules
		return resp
	}

	if snap.NFTErr != nil && snap.IPErr != nil {
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("nft/ip probe unavailable in current environment: %v", snap.NFTErr)
		return resp
	}

	resp.PBRReturn.PolicyIPRules = policyRules
	resp.PBRReturn.RulePresent = hasPBRRule

	if snap.PBRTableName != "" {
		resp.PBRReturn.TablePresent = true
		preview, counters := parsePBRTableOutput(snap.PBRTableRaw)
		resp.PBRReturn.TablePreview = preview
		resp.PBRReturn.PacketCounters = counters
	}

	switch {
	case resp.PBRReturn.TablePresent && hasPBRRule && !snap.PBRRoute:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("missing PBR default route in table %s", pbrPolicy(cfg).table)
	case resp.PBRReturn.TablePresent && hasPBRRule:
		resp.PBRReturn.Status = "ok"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table and symmetric PBR routing rule (table 90)", snap.PBRTableName)
	case resp.PBRReturn.TablePresent:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = fmt.Sprintf("detected nftables %s table, but symmetric PBR ip rule (0x1000 / table 90) not found", snap.PBRTableName)
	case hasPBRRule:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = "detected symmetric PBR ip rule (table 90), but policygate_pbr nftables table not found"
	default:
		resp.PBRReturn.Status = "warn"
		resp.PBRReturn.Summary = "policygate_pbr table and symmetric PBR routing rules (table 90) not detected"
	}

	return resp
}

func evalSendRedirectsDisabled(sysctls map[string]*int) *bool {
	allVal, hasAll := sysctls["send_redirects_all"]
	lanVal, hasLan := sysctls["send_redirects_lan"]
	if (!hasAll || allVal == nil) && (!hasLan || lanVal == nil) {
		return nil
	}
	ok := true
	if hasAll && allVal != nil && *allVal != 0 {
		ok = false
	}
	if hasLan && lanVal != nil && *lanVal != 0 {
		ok = false
	}
	return &ok
}

func extractPolicyIPRules(ipRulesRaw string) []string {
	var policyRules []string
	for _, ln := range strings.Split(ipRulesRaw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		lower := strings.ToLower(ln)
		if (strings.Contains(lower, "fwmark") || strings.Contains(lower, "lookup") || strings.Contains(lower, "from ")) &&
			!strings.Contains(lower, "lookup main") &&
			!strings.Contains(lower, "lookup local") &&
			!strings.Contains(lower, "lookup default") {
			policyRules = append(policyRules, ln)
		}
	}
	if policyRules == nil {
		return []string{}
	}
	return policyRules
}

// policyRoute mirrors the mark/mask, priority and destination installed by the hook.
type policyRoute struct {
	pref, table string
	mark        uint64
	route       string
}

func tunPolicy(cfg Config) policyRoute {
	return policyRoute{envOrDefault("TUN_PREF", "1100"), envOrDefault("TUN_TABLE", "101"), 2, "default dev " + cfg.TunIface}
}

func tproxyPolicy() policyRoute {
	return policyRoute{envOrDefault("TPROXY_PREF", "1000"), envOrDefault("TPROXY_TABLE", "100"), 1, "local default dev lo"}
}

func pbrPolicy(cfg Config) policyRoute {
	return policyRoute{envOrDefault("PBR_PREF", "2000"), envOrDefault("PBR_RETURN_TABLE", envOrDefault("PBR_TABLE", "90")), 0x1000, "default via " + strings.TrimSpace(os.Getenv("GATEWAY_PBR_GW")) + " dev " + cfg.TransitIface}
}

func (p policyRoute) matches(rules []string) bool {
	for _, line := range rules {
		f := strings.Fields(line)
		if len(f) != 7 || f[0] != p.pref+":" || f[1] != "from" || f[2] != "all" || f[3] != "fwmark" || f[5] != "lookup" || f[6] != p.table {
			continue
		}
		value, mask, ok := strings.Cut(f[4], "/")
		v, e1 := strconv.ParseUint(value, 0, 32)
		m, e2 := strconv.ParseUint(mask, 0, 32)
		if ok && e1 == nil && e2 == nil && v == p.mark && m == p.mark {
			return true
		}
	}
	return false
}

func (p policyRoute) routePresent(ctx context.Context) bool {
	raw, err := runReadOnlyCmd(ctx, "ip", "-4", "route", "show", "table", p.table)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(raw, "\n") {
		normalized := strings.Join(strings.Fields(line), " ") + " "
		if strings.HasPrefix(normalized, p.route+" ") && !strings.Contains(normalized, " linkdown ") {
			return true
		}
	}
	return false
}

func dataplaneReady(ctx context.Context, cfg Config) bool {
	if cfg.NetworkMode == "" || cfg.NetworkMode == "none" {
		return true
	}
	raw, err := runReadOnlyCmd(ctx, "ip", "-4", "-N", "rule", "show")
	if err != nil {
		return false
	}
	rules := extractPolicyIPRules(raw)
	check := func(p policyRoute) bool { return p.matches(rules) && p.routePresent(ctx) }
	if cfg.ProxyEngine == "tun" {
		return probeTunInterfaceUp(cfg.TunIface) && check(tunPolicy(cfg))
	}
	if cfg.NetworkMode == "pbr_return" {
		cfg.TransitIface = resolveTransitIface(ctx, cfg.TransitIface)
		if cfg.TransitIface == "" || !check(pbrPolicy(cfg)) {
			return false
		}
	}
	return check(tproxyPolicy())
}

// pbrDataplaneDrift is only for the slow watcher tick. List table names once
// instead of dumping rules or inferring absence from localized nft errors.
func pbrDataplaneDrift(ctx context.Context, cfg Config) (bool, error) {
	out, err := runReadOnlyCmd(ctx, "nft", "-j", "list", "tables")
	if err != nil {
		return false, fmt.Errorf("nft list tables: %w: %s", err, strings.TrimSpace(out))
	}
	var listing struct {
		NFTables []struct {
			Metainfo json.RawMessage
			Table    struct{ Family, Name string }
		}
	}
	if json.Unmarshal([]byte(out), &listing) != nil || listing.NFTables == nil {
		return false, fmt.Errorf("invalid nft table listing")
	}
	var pbr, tproxy bool
	for _, entry := range listing.NFTables {
		if entry.Metainfo != nil {
			continue
		}
		if entry.Table.Family == "" || entry.Table.Name == "" {
			return false, fmt.Errorf("incomplete nft table listing")
		}
		if entry.Table.Family != "inet" {
			continue
		}
		switch entry.Table.Name {
		case "policygate_pbr":
			pbr = true
		case "policygate_tproxy":
			tproxy = true
		}
	}
	if !pbr || !tproxy {
		return true, nil
	}

	// A renamed LAN or an already repaired route can leave stale iifname rules.
	dir := envOrDefault("GATEWAY_DATAPLANE_STATE_DIR", "/run/policygate")
	raw, err := os.ReadFile(filepath.Join(dir, "dataplane-ifaces.state"))
	ifaces := strings.Fields(string(raw))
	if err != nil || len(ifaces) != 2 {
		return false, nil
	}
	cfg.TransitIface = resolveTransitIface(ctx, cfg.TransitIface)
	lan := resolveLANIface(ctx, cfg)
	return cfg.TransitIface != "" && lan != "" && (cfg.TransitIface != ifaces[0] || lan != ifaces[1]), nil
}

func parsePBRTableOutput(out string) ([]string, map[string]int) {
	preview := []string{}
	counters := map[string]int{
		"prerouting_orig": 0,
		"dstnat_dns53":    0,
		"output_reply":    0,
	}
	for _, ln := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		if len(preview) < 16 {
			preview = append(preview, strings.TrimRight(ln, " \t"))
		}
		if strings.Contains(trimmed, "ct direction original") {
			counters["prerouting_orig"] += firstCounterPackets(trimmed)
		} else if strings.Contains(trimmed, "dport 53") || strings.Contains(trimmed, "dnat") {
			counters["dstnat_dns53"] += firstCounterPackets(trimmed)
		} else if strings.Contains(trimmed, "ct direction reply") {
			counters["output_reply"] += firstCounterPackets(trimmed)
		}
	}
	return preview, counters
}

func readSysctlInt(path string) *int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil
	}
	return &v
}

func runReadOnlyCmd(ctx context.Context, name string, args ...string) (string, error) {
	if _, err := exec.LookPath(name); err != nil {
		return "", err
	}
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, name, args...).CombinedOutput()
	return string(out), err
}

func firstCounterPackets(line string) int {
	m := counterPacketsRe.FindStringSubmatch(line)
	if len(m) < 2 {
		return 0
	}
	v, _ := strconv.Atoi(m[1])
	return v
}

func sumCounterPackets(output string) int {
	total := 0
	for _, m := range counterPacketsRe.FindAllStringSubmatch(output, -1) {
		if len(m) >= 2 {
			v, _ := strconv.Atoi(m[1])
			total += v
		}
	}
	return total
}

func probeTunInterfaceUp(expectedIface string) bool {
	iface, err := net.InterfaceByName(expectedIface)
	return err == nil && iface.Flags&net.FlagUp != 0
}

func probeLocalPortListening(port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	// Check TCP listener first (sing-box direct inbound listens on TCP & UDP).
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return true
	}
	conn6, err := net.DialTimeout("tcp", fmt.Sprintf("[::1]:%d", port), 150*time.Millisecond)
	if err == nil {
		_ = conn6.Close()
		return true
	}
	// Fallback: inspect Linux /proc/net/{udp,udp6,tcp,tcp6} for UDP-only or non-loopback listeners.
	if runtime.GOOS == "linux" {
		hexPort := fmt.Sprintf(":%04X", port)
		for _, procFile := range []string{"/proc/net/udp", "/proc/net/udp6", "/proc/net/tcp", "/proc/net/tcp6"} {
			if procNetHasLocalPort(procFile, hexPort) {
				return true
			}
		}
	}
	return false
}

func procNetHasLocalPort(procPath, hexPortSuffix string) bool {
	raw, err := os.ReadFile(procPath)
	if err != nil {
		return false
	}
	lines := strings.Split(string(raw), "\n")
	for i := 1; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 4 {
			continue
		}
		if strings.HasSuffix(strings.ToUpper(fields[1]), hexPortSuffix) {
			return true
		}
	}
	return false
}
