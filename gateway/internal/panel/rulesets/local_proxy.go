package rulesets

import (
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

// canUseLocalGatewayLoopback reports whether the panel shares a loopback
// network namespace with the gateway (embedded AIO or host-network split).
// A Unix socket alone does not imply shared loopback (bridge containers can
// mount the UDS volume without sharing host loopback).
func canUseLocalGatewayLoopback(embedded bool, gatewayAPIURL string) bool {
	if embedded {
		return true
	}
	raw := strings.TrimSpace(gatewayAPIURL)
	if !gwdriver.ValidURL(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.IsLoopback()
	}
	return false
}

func localGateway(embedded bool, rt config.Runtime) bool {
	if rt.DeploymentMode == "client_only" || rt.GatewayDriver != "native_agent" {
		return false
	}
	endpoint := rt.GatewayCtlURL
	if endpoint == "" {
		if embedded {
			return true
		}
		endpoint = rt.GatewayCtlSocket
	}
	// A remote control URL must never opt into a local proxy, even if an
	// old socket path is still present in the settings.
	socket := strings.TrimPrefix(endpoint, "unix://")
	if filepath.IsAbs(socket) && !strings.HasPrefix(socket, "//") {
		return true
	}
	if !gwdriver.ValidURL(endpoint) {
		return false
	}
	u, _ := url.Parse(endpoint)
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// A live object with no inbounds is authoritative. An empty overlay, on
// the other hand, may just be the placeholder created at bootstrap.
func gatewayInbounds(st *api.State) []any {
	st.Live.RLock()
	var live *struct{ Inbounds []any }
	if json.Unmarshal(publishedSingbox(st), &live) != nil || live == nil {
		live = nil
		if store.ReadJSON(st.DataDir, "live/sing-box.json", &live) != nil {
			live = nil
		}
	}
	st.Live.RUnlock()
	if live != nil {
		if live.Inbounds == nil {
			return []any{}
		}
		return live.Inbounds
	}
	if overlay, err := st.LoadOverlay(); err == nil && api.Arr(overlay["inbounds"]) != nil {
		return api.Arr(overlay["inbounds"])
	}
	var fallback struct{ Inbounds []any }
	if store.ReadJSON(st.DataDir, "singbox-overlay.json", &fallback) != nil {
		return nil
	}
	return fallback.Inbounds
}

// GatewayListenHost maps a gateway wildcard or loopback listener into the
// panel's network namespace. A shared control socket need not imply shared
// loopback, unless the panel is embedded or reaches the gateway API via
// host loopback (host-network split deployment).
func GatewayListenHost(embedded bool, rt config.Runtime, listen string) string {
	sharedLoopback := canUseLocalGatewayLoopback(embedded, rt.GatewayAPIURL)
	switch listen {
	case "", "0.0.0.0", "::":
		if sharedLoopback {
			return "127.0.0.1"
		}
		if gwdriver.ValidURL(rt.GatewayAPIURL) {
			u, _ := url.Parse(rt.GatewayAPIURL)
			return u.Hostname()
		}
	case "127.0.0.1", "localhost", "::1":
		if sharedLoopback {
			return listen
		}
	}
	return ""
}

// LocalInbounds exposes only gateway listeners reachable from the panel.
// The proxy URL may include credentials and must never enter a response.
func LocalInbounds(st *api.State, rt config.Runtime) (local bool, mixed *url.URL, dns string) {
	return DiagnosticInbounds(st, rt, false)
}

// DiagnosticInbounds is only used for explicit gateway diagnostics. Local
// subscription and ruleset fetches keep their local-only transport checks.
func DiagnosticInbounds(st *api.State, rt config.Runtime, standby bool) (local bool, mixed *url.URL, dns string) {
	embedded := st.Config.Embedded && !standby
	if !standby && !localGateway(embedded, rt) {
		return false, nil, ""
	}
	list := gatewayInbounds(st)
	if list == nil && !standby && canUseLocalGatewayLoopback(embedded, rt.GatewayAPIURL) {
		return true, &url.URL{Scheme: "http", Host: "127.0.0.1:7890"}, ""
	}
	for _, raw := range list {
		in := api.Obj(raw)
		listen := api.S(in, "listen")
		if listen == "" {
			listen = "127.0.0.1"
		}
		host := GatewayListenHost(embedded, rt, listen)
		if host == "" {
			continue
		}
		switch {
		case in["type"] == "mixed" && mixed == nil:
			if proxy := loopbackProxy([]any{in}); proxy != nil {
				proxy.Host = net.JoinHostPort(host, proxy.Port())
				mixed = proxy
			}
		case in["tag"] == "dns-in" && in["type"] == "direct":
			if port := api.Int(in["listen_port"]); port > 0 && port <= 65535 {
				dns = net.JoinHostPort(host, strconv.Itoa(port))
			}
		}
	}
	return true, mixed, dns
}

// LocalFetchProxy resolves a reachable local gateway HTTP/mixed proxy URL
// for panel background fetches. The returned URL may include Basic Auth
// credentials and must only be passed to transport dialers (never logged,
// returned in API responses, or embedded in error messages).
func LocalFetchProxy(st *api.State, rt config.Runtime) *url.URL {
	if st == nil || !localGateway(st.Config.Embedded, rt) {
		return nil
	}
	return localFetchProxy(st.Config.Embedded, rt, gatewayInbounds(st))
}

// localFetchProxy resolves a reachable gateway HTTP/mixed proxy for automatic
// ruleset fetches, reusing GatewayListenHost so bridge/LAN split panels never
// mis-probe gateway-only loopback listeners.
func localFetchProxy(embedded bool, rt config.Runtime, inbounds []any) *url.URL {
	for _, kind := range []string{"mixed", "http"} {
		for _, item := range inbounds {
			in := api.Obj(item)
			if in["type"] != kind {
				continue
			}
			listen := api.S(in, "listen")
			if listen == "" {
				listen = "127.0.0.1"
			}
			host := GatewayListenHost(embedded, rt, listen)
			if host == "" {
				continue
			}
			if u := loopbackProxy([]any{in}); u != nil {
				u.Host = net.JoinHostPort(host, u.Port())
				return u
			}
		}
	}
	return nil
}

// Only the transport receives the URL. Keep diagnostics limited to Host.
func loopbackProxy(inbounds []any) *url.URL {
	for _, kind := range []string{"mixed", "http"} {
		for _, item := range inbounds {
			in := api.Obj(item)
			if in["type"] != kind || api.Obj(in["tls"])["enabled"] == true {
				continue
			}
			port, ok := in["listen_port"].(float64)
			if !ok || port < 1 || port > 65535 || port != float64(int(port)) {
				continue
			}
			host := "127.0.0.1"
			switch in["listen"] {
			case nil, "", "127.0.0.1", "localhost", "0.0.0.0", "::":
			case "::1":
				host = "::1"
			default:
				continue
			}
			u := &url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(int(port)))}
			users := api.Arr(in["users"])
			if in["users"] != nil && users == nil {
				continue
			}
			if len(users) > 0 {
				first := api.Obj(users[0])
				name, okName := first["username"].(string)
				password, okPassword := first["password"].(string)
				if !okName || !okPassword {
					continue
				}
				u.User = url.UserPassword(name, password)
			}
			return u
		}
	}
	return nil
}
