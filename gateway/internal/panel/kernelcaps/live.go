package kernelcaps

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

const file = "cache/gateway_kernel.json"

var clashVersion = regexp.MustCompile(`(?i)^sing-box\s+(?:version\s+)?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$`)

func (k *Resolver) key(rt config.Runtime) string {
	endpoint := rt.RouterSSH + "|" + rt.GatewayAPIURL
	if rt.GatewayDriver == "native_agent" {
		endpoint = api.Or(rt.GatewayCtlSocket, rt.GatewayCtlURL)
		if k.Drivers != nil {
			endpoint = api.S(k.Drivers.For(rt).Metadata(), "control_endpoint")
		}
	}
	if rt.DeploymentMode == "client_only" {
		endpoint = "client_only"
	}
	return rt.GatewayDriver + "::" + endpoint
}

func (k *Resolver) RecordClash(gen uint64, raw string) {
	k.RecordClashAt(gen, k.ProbeEpoch(), raw)
}

func (k *Resolver) RecordClashAt(gen, epoch uint64, raw string) {
	if k == nil {
		return
	}
	match := clashVersion.FindStringSubmatch(raw)
	if match == nil {
		return
	}
	k.recordAt(gen, epoch, api.M{"source": "clash_api_version", "detected_version": match[1], "tags_known": false, "tags": []string{}})
}

// Network returns only a recent native probe for the current settings. Keep
// addresses in memory and out of the persisted kernel and capabilities data.
func (k *Resolver) Network() api.M {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.networkFresh() {
		return nil
	}
	return k.network
}

// Caller holds k.mu.
func (k *Resolver) networkFresh() bool {
	return k.networkGeneration == k.Settings.Generation() && k.networkEpoch == k.probeEpoch && time.Now().Before(k.networkUntil)
}

func (k *Resolver) NextTraceAvailable() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.networkFresh() {
		return k.nextTrace
	}
	// Remote agents are not probed on ordinary feature reads.
	rt := k.Runtime()
	var cached api.M
	return rt.GatewayDriver == "native_agent" && rt.DeploymentMode != "client_only" &&
		store.ReadJSON(k.DataDir, file, &cached) == nil && cached["cache_key"] == k.key(rt) &&
		cached["nexttrace_available"] == true
}

func (k *Resolver) clearNetworkAt(gen, epoch uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if gen == k.networkGeneration && epoch == k.probeEpoch {
		k.network = nil
		k.nextTrace = false
	}
}

func (k *Resolver) RecordInfo(gen uint64, info api.M, driver string) {
	k.RecordInfoAt(gen, k.ProbeEpoch(), info, driver)
}

func (k *Resolver) RecordInfoAt(gen, epoch uint64, info api.M, driver string) {
	if k == nil {
		return
	}
	available := driver == "native_agent" && api.Obj(info["nexttrace"])["available"] == true
	if driver == "native_agent" {
		k.mu.Lock()
		if gen == k.Settings.Generation() && epoch == k.probeEpoch {
			k.network = api.Copy(api.Obj(info["network_topology"]), "network_mode", "lan_iface", "lan_ip", "lan_subnet", "lan_gateway_ip", "transit_iface", "transit_ip", "transit_subnet", "pbr_gw")
			k.nextTrace = available
			k.networkGeneration = gen
			k.networkEpoch = epoch
			k.networkUntil = time.Now().Add(time.Minute)
		}
		k.mu.Unlock()
	}
	v := api.Obj(info["singbox"])
	p := api.Copy(info, "network_mode", "proxy_engine")
	p["nexttrace_available"] = available
	p["source"] = driver + "_live"
	p["detected_version"] = v["version"]
	p["tags"] = api.Strings(v["tags"])
	p["tags_known"] = driver == "native_agent" || v["tags"] != nil && v["tags_known"] != false
	p["runtime_hints"] = api.Copy(api.Obj(api.Default(v["runtime"], info["runtime"])), "ruleset_seeds", "lan_prefix", "dhcp_lease_files_ready", "has_libcronet", "kernel_tls_module", "os_kernel")
	k.recordAt(gen, epoch, p)
}

func (k *Resolver) recordAt(gen, epoch uint64, p api.M) {
	ver, _ := version(api.S(p, "detected_version"))
	if ver == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	rt := k.Runtime()
	if gen != k.Settings.Generation() || epoch != k.probeEpoch || rt.DeploymentMode == "client_only" {
		return
	}
	key := k.key(rt)
	var old api.M
	if p["source"] == "clash_api_version" && store.ReadJSON(k.DataDir, file, &old) == nil && old["cache_key"] == key && old["detected_version"] == ver && old["tags_known"] == true && old["source"] != "local_panel" {
		return
	}
	p["driver"], p["endpoint"], _ = strings.Cut(key, "::")
	p["cache_key"] = key
	p["detected_version"] = ver
	p["probed_at"] = api.Now()
	p["probed_epoch"] = time.Now().Unix()
	_ = store.WriteJSON(filepath.Join(k.DataDir, file), p)
	if k.Drivers != nil && len(k.Drivers.Pool()) > 1 {
		_ = store.WriteJSON(filepath.Join(k.DataDir, memberFile(gwdriver.PrimaryID)), p)
	}
}

func fastLocal(d gwdriver.GatewayController) bool {
	switch v := d.(type) {
	case *gwdriver.InProcessDriver:
		return true
	case *gwdriver.NativeAgentDriver:
		if v.Runtime.GatewayCtlSocket != "" {
			info, err := os.Stat(v.Runtime.GatewayCtlSocket)
			return err == nil && info.Mode()&os.ModeSocket != 0
		}
	}
	return false
}

func expiredProbe(p api.M) bool {
	return time.Now().Unix()-int64(api.Int(p["probed_epoch"])) >= 60
}

// RefreshExpired lets diff recheck a known target without turning a cold
// status request into a remote connection.
func (k *Resolver) RefreshExpired() {
	var old api.M
	if store.ReadJSON(k.DataDir, file, &old) == nil && old["cache_key"] == k.key(k.Runtime()) && expiredProbe(old) {
		k.live(false, true)
	}
}

func (k *Resolver) live(refresh, allowProbe bool) {
	if k.Drivers == nil {
		return
	}
	gen := k.Settings.Generation()
	epoch := k.ProbeEpoch()
	rt := k.Runtime()
	d := k.Drivers.ForCurrent(rt)
	if rt.DeploymentMode == "client_only" || !allowProbe && !fastLocal(d) {
		if rt.GatewayDriver == "native_agent" && rt.GatewayCtlSocket != "" {
			k.clearNetworkAt(gen, epoch)
		}
		return
	}
	var old api.M
	if !refresh && store.ReadJSON(k.DataDir, file, &old) == nil && old["cache_key"] == k.key(rt) && (old["source"] == rt.GatewayDriver+"_live" || rt.RouterSSH == "" && rt.GatewayDriver == "legacy_ssh" && old["source"] == "clash_api_version") && !expiredProbe(old) &&
		!(rt.GatewayDriver == "native_agent" && k.Network() == nil) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if d.Metadata()["control_available"] == true {
		if info, e := d.Call(ctx, "GET", "/v1/info", nil); e == nil && (rt.GatewayDriver == "native_agent" || api.S(api.Obj(info["singbox"]), "version") != "") {
			k.RecordInfoAt(gen, epoch, info, rt.GatewayDriver)
			return
		}
	}
	if rt.GatewayDriver == "native_agent" {
		k.clearNetworkAt(gen, epoch)
	}
	if allowProbe && rt.GatewayDriver == "legacy_ssh" && gwdriver.ValidURL(rt.GatewayAPIURL) {
		r, e := http.NewRequestWithContext(ctx, "GET", rt.GatewayAPIURL+"/version", nil)
		if e != nil {
			return
		}
		r.Header = gwdriver.Bearer(rt.GatewayAPISecret)
		var data api.M
		if gwdriver.JSON(gwdriver.Client(2500*time.Millisecond), r, &data) == nil {
			k.RecordClashAt(gen, epoch, api.S(data, "version"))
		}
	}
}
