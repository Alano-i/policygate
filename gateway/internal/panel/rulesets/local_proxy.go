package rulesets

import (
	"encoding/json"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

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
