package gateway

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func intPtr(v int) *int { return &v }

func TestConfigValidateModeEngineMatrix(t *testing.T) {
	base := Config{
		SocketPath: "/tmp/test.sock",
		ConfigPath: "/tmp/config.json",
		SingBoxBin: "/usr/local/bin/sing-box",
	}

	// pbr_return + tun must fail-closed
	c1 := base
	c1.NetworkMode = "pbr_return"
	c1.ProxyEngine = "tun"
	if err := c1.Validate(); err == nil {
		t.Fatalf("expected fail-closed error for pbr_return + tun, got nil")
	}

	// side_router + tun is allowed
	c2 := base
	c2.NetworkMode = "side_router"
	c2.ProxyEngine = "tun"
	if err := c2.Validate(); err != nil {
		t.Fatalf("expected side_router + tun valid, got: %v", err)
	}

	// none + tproxy is allowed
	c3 := base
	c3.NetworkMode = "none"
	c3.ProxyEngine = "tproxy"
	if err := c3.Validate(); err != nil {
		t.Fatalf("expected none + tproxy valid, got: %v", err)
	}

	// invalid mode fails
	c4 := base
	c4.NetworkMode = "invalid_mode"
	c4.ProxyEngine = "tproxy"
	if err := c4.Validate(); err == nil {
		t.Fatalf("expected error for invalid mode, got nil")
	}
}

func TestDataplaneHookSkipsNoneMode(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := filepath.Join(dir, "dataplane.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}
	logs := NewLogBuffer(20)
	hook := NewDataplaneHook(script, logs)
	hook.NetworkMode = "none"

	if err := hook.Run(context.Background(), "apply"); err != nil {
		t.Fatalf("expected nil error in none mode, got: %v", err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("script should not have executed in none mode")
	}
}

func TestEvaluateDiagnosticsPBRReturnHealthy(t *testing.T) {
	cfg := Config{NetworkMode: "pbr_return", ProxyEngine: "tproxy"}
	snap := diagProbeSnapshot{
		IsLinux:       true,
		Platform:      "linux/amd64",
		DNSPort:       1053,
		DNSListening:  true,
		HookInstalled: true,
		Sysctls: map[string]*int{
			"ip_forward":         intPtr(1),
			"rp_filter_all":      intPtr(0),
			"send_redirects_all": intPtr(0),
		},
		TProxyRoute:  true,
		NFTTablesRaw: "table inet policygate_pbr\ntable inet policygate_tproxy\n",
		IPRulesRaw: "0:\tfrom all lookup local\n" +
			"1000:\tfrom all fwmark 0x1/0x1 lookup 100\n" +
			"2000:\tfrom all fwmark 0x1000/0x1000 lookup 90\n" +
			"32766:\tfrom all lookup main\n",
		PBRRoute:     true,
		PBRTableName: "policygate_pbr",
		PBRTableRaw: `table inet policygate_pbr {
	chain prerouting {
		iifname "eth1" ct direction original ct mark set ct mark | 0x00001000 counter packets 120 bytes 9600
		iifname != "eth1" ct direction reply ct mark & 0x00001000 == 0x00001000 meta mark set meta mark | 0x00001000 counter packets 10 bytes 800
	}
	chain dstnat {
		iifname "eth1" ip saddr 192.168.1.0/24 meta l4proto udp th dport 53 counter packets 7 bytes 490 dnat ip to 192.168.1.2:1053
	}
	chain output {
		ct direction reply ct mark & 0x00001000 == 0x00001000 meta mark set meta mark | 0x00001000 counter packets 110 bytes 8800
	}
}`,
		TProxyTableRaw: `table inet policygate_tproxy {
	chain prerouting {
		meta l4proto tcp tproxy ip to :7895 meta mark set meta mark | 0x00000001 counter packets 300 bytes 24000 accept
		meta l4proto udp tproxy ip to :7895 meta mark set meta mark | 0x00000001 counter packets 45 bytes 3600 accept
	}
}`,
	}

	res := evaluateDiagnostics(cfg, snap)
	if res.PBRReturn.Status != "ok" || !res.PBRReturn.TablePresent || !res.PBRReturn.RulePresent {
		t.Fatalf("expected pbr_return ok with table+rule, got %+v", res.PBRReturn)
	}
	if res.PBRReturn.PacketCounters["prerouting_orig"] != 120 ||
		res.PBRReturn.PacketCounters["dstnat_dns53"] != 7 ||
		res.PBRReturn.PacketCounters["output_reply"] != 120 {
		t.Fatalf("unexpected pbr packet counters: %+v", res.PBRReturn.PacketCounters)
	}
	if res.Dataplane.Status != "ok" || !res.Dataplane.TProxyTablePresent || !res.Dataplane.TProxyRulePresent || res.Dataplane.TProxyPackets != 345 {
		t.Fatalf("expected dataplane ok with 345 packets, got %+v", res.Dataplane)
	}
}

func TestEvaluateDiagnosticsPBRReturnMissingTable90RuleWarns(t *testing.T) {
	cfg := Config{NetworkMode: "pbr_return", ProxyEngine: "tproxy"}
	snap := diagProbeSnapshot{
		IsLinux:       true,
		Platform:      "linux/amd64",
		HookInstalled: true,
		Sysctls:       map[string]*int{"send_redirects_all": intPtr(0)},
		TProxyRoute:   true,
		NFTTablesRaw:  "table inet policygate_pbr\ntable inet policygate_tproxy\n",
		// Only table 100 rule present; table 90 rule missing!
		IPRulesRaw:   "1000:\tfrom all fwmark 0x1/0x1 lookup 100\n",
		PBRTableName: "policygate_pbr",
		PBRTableRaw:  "table inet policygate_pbr {}\n",
	}

	res := evaluateDiagnostics(cfg, snap)
	if res.PBRReturn.Status != "warn" || res.PBRReturn.RulePresent {
		t.Fatalf("expected pbr_return warn when table 90 rule missing, got %+v", res.PBRReturn)
	}
	if res.Dataplane.Status != "ok" {
		t.Fatalf("expected dataplane ok, got %+v", res.Dataplane)
	}
}

func TestEvaluateDiagnosticsSideRouterTProxyAndSendRedirects(t *testing.T) {
	cfg := Config{NetworkMode: "side_router", ProxyEngine: "tproxy", LANIface: "eth0"}
	baseSnap := diagProbeSnapshot{
		IsLinux:        true,
		Platform:       "linux/amd64",
		HookInstalled:  true,
		TProxyRoute:    true,
		NFTTablesRaw:   "table inet policygate_tproxy\n",
		IPRulesRaw:     "1000:\tfrom all fwmark 0x1/0x1 lookup 100\n",
		TProxyTableRaw: "table inet policygate_tproxy { chain prerouting { counter packets 12 bytes 900 } }",
		Sysctls: map[string]*int{
			"ip_forward":         intPtr(1),
			"send_redirects_all": intPtr(0),
			"send_redirects_lan": intPtr(0),
		},
	}

	okRes := evaluateDiagnostics(cfg, baseSnap)
	if okRes.PBRReturn.Status != "skipped" {
		t.Fatalf("expected pbr_return skipped in side_router, got %+v", okRes.PBRReturn)
	}
	if okRes.Dataplane.Status != "ok" || okRes.Dataplane.SendRedirectsDisabled == nil || !*okRes.Dataplane.SendRedirectsDisabled {
		t.Fatalf("expected dataplane ok with send_redirects_disabled=true, got %+v", okRes.Dataplane)
	}

	// If send_redirects_lan == 1 in side_router, dataplane must warn
	badSnap := baseSnap
	badSnap.Sysctls = map[string]*int{
		"ip_forward":         intPtr(1),
		"send_redirects_all": intPtr(0),
		"send_redirects_lan": intPtr(1),
	}
	warnRes := evaluateDiagnostics(cfg, badSnap)
	if warnRes.PBRReturn.Status != "skipped" {
		t.Fatalf("expected pbr_return skipped, got %+v", warnRes.PBRReturn)
	}
	if warnRes.Dataplane.Status != "warn" || warnRes.Dataplane.SendRedirectsDisabled == nil || *warnRes.Dataplane.SendRedirectsDisabled {
		t.Fatalf("expected dataplane warn when send_redirects_lan=1, got %+v", warnRes.Dataplane)
	}
}

func TestEvaluateDiagnosticsSideRouterTunAndNone(t *testing.T) {
	cfgTun := Config{NetworkMode: "side_router", ProxyEngine: "tun", TunIface: "tun0"}
	snapTun := diagProbeSnapshot{
		IsLinux:       true,
		Platform:      "linux/arm64",
		HookInstalled: true,
		TunIfaceUp:    true,
		TunRoute:      true,
		NFTTablesRaw:  "table inet policygate_tun\n",
		IPRulesRaw:    "1100:\tfrom all fwmark 0x2/0x2 lookup 101\n",
		Sysctls:       map[string]*int{"send_redirects_all": intPtr(0)},
	}
	resTun := evaluateDiagnostics(cfgTun, snapTun)
	if resTun.PBRReturn.Status != "skipped" {
		t.Fatalf("expected pbr_return skipped for tun, got %+v", resTun.PBRReturn)
	}
	if resTun.Dataplane.Status != "ok" || !resTun.Dataplane.TunIfaceUp || !resTun.Dataplane.TunTablePresent || !resTun.Dataplane.TunRulePresent {
		t.Fatalf("expected dataplane ok for tun, got %+v", resTun.Dataplane)
	}

	cfgNone := Config{NetworkMode: "none", ProxyEngine: "tproxy"}
	resNone := evaluateDiagnostics(cfgNone, snapTun)
	if resNone.PBRReturn.Status != "skipped" || resNone.Dataplane.Status != "skipped" {
		t.Fatalf("expected both skipped in none mode, got pbr=%+v dp=%+v", resNone.PBRReturn, resNone.Dataplane)
	}
}

func TestProcNetHasLocalPort(t *testing.T) {
	dir := t.TempDir()
	procFile := filepath.Join(dir, "udp")
	// 1053 decimal == 0x041D hex
	content := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:041D 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12345\n"
	if err := os.WriteFile(procFile, []byte(content), 0o600); err != nil {
		t.Fatalf("write proc file: %v", err)
	}
	if !procNetHasLocalPort(procFile, ":041D") {
		t.Fatalf("expected port 1053 (:041D) to be detected")
	}
	if procNetHasLocalPort(procFile, ":0035") {
		t.Fatalf("did not expect port 53 (:0035) to match")
	}
}

func TestPrepareUnprivilegedBootstrapInNoneMode(t *testing.T) {
	dir := t.TempDir()
	bootPath := filepath.Join(dir, "bootstrap.json")
	raw := `{
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "::", "listen_port": 7895},
			{"type": "direct", "tag": "dns-in", "listen": "::", "listen_port": 1053},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890}
		],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"default_mark": 512, "final": "direct"}
	}`
	if err := os.WriteFile(bootPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write bootstrap: %v", err)
	}
	cfg := Config{
		ConfigPath:      filepath.Join(dir, "config.json"),
		BootstrapConfig: bootPath,
		NetworkMode:     "none",
	}
	sup := NewSupervisor(cfg, NewLogBuffer(20), nil)
	resolved, err := sup.resolveStartupConfigPath()
	if err != nil {
		t.Fatalf("resolve startup config: %v", err)
	}
	if resolved == bootPath {
		t.Fatalf("expected sanitized bootstrap path in none mode, got original %s", resolved)
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		t.Fatalf("read sanitized bootstrap: %v", err)
	}
	text := string(data)
	if len(text) == 0 {
		t.Fatalf("empty sanitized bootstrap")
	}
	for _, forbidden := range []string{`"tproxy"`, `"default_mark"`} {
		if containsSubstr(text, forbidden) {
			t.Fatalf("sanitized none-mode bootstrap must not contain %s: %s", forbidden, text)
		}
	}
	if !containsSubstr(text, `"dns-in"`) || !containsSubstr(text, `"mixed-in"`) {
		t.Fatalf("sanitized bootstrap must retain dns-in and mixed-in: %s", text)
	}
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestAutoInterfaceSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("GATEWAY_PBR_GW", " 192.0.2.1 ")
	t.Setenv("GATEWAY_LAN_IP", "")
	stub := `#!/bin/sh
case "$*" in
  "-4 route get 192.0.2.1") echo "$ROUTE" ;;
  "-4 -o addr show")
    echo "1: lo inet 127.0.0.1/8"
    echo "2: eth0@if5 inet 192.0.2.2/24"
    echo "3: eth1@if6 inet 198.51.100.2/24" ;;
  "-4 route show table 90") echo "default via 192.0.2.1 dev eth0" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(stub), 0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	t.Setenv("ROUTE", "192.0.2.1 dev eth0 src 192.0.2.2")
	cfg := Config{LANIface: "auto", TransitIface: resolveTransitIface(ctx, "auto")}
	if cfg.TransitIface != "eth0" || resolveLANIface(ctx, cfg) != "eth1" || !pbrPolicy(cfg).routePresent(ctx) {
		t.Fatal("unexpected LAN or transit selection")
	}
	t.Setenv("ROUTE", "192.0.2.1 via 192.0.2.3 dev eth1")
	if resolveTransitIface(ctx, "auto") != "" {
		t.Fatal("accepted an off-link gateway")
	}
}

func TestHookFailureIncludesRedactedStderr(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hook")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho unrelated\necho '  invalid route example-value  ' >&2\nexit 2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	hook := NewDataplaneHook(path, NewLogBuffer(4, "example-value"))
	err := hook.Run(context.Background(), "apply")
	if err == nil || !strings.HasSuffix(err.Error(), "exit status 2: invalid route ***") || strings.Contains(err.Error(), "unrelated") {
		t.Fatalf("unexpected hook error: %v", err)
	}
}
