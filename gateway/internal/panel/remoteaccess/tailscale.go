package remoteaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/store"
)

const tsPath = "remote-access/tailscale.json"
const stateDir = "/var/lib/policygate-gateway/tailscale"

var hostnamePattern = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9-]{0,62}$")
var authPattern = regexp.MustCompile("^[A-Za-z0-9._-]{4,512}$")

type Tailscale struct {
	Enabled         bool     `json:"enabled"`
	AuthKey         string   `json:"auth_key,omitempty"`
	ControlURL      string   `json:"control_url"`
	Hostname        string   `json:"hostname"`
	AdvertiseRoutes []string `json:"advertise_routes"`
	Exit            bool     `json:"advertise_exit_node"`
	Accept          bool     `json:"accept_routes"`
	Ephemeral       bool     `json:"ephemeral"`
	StateDirectory  string   `json:"state_directory"`
}

func defaultTS() Tailscale {
	return Tailscale{Hostname: "policygate-gateway", StateDirectory: stateDir, AdvertiseRoutes: []string{}}
}

func (c *Tailscale) validate() error {
	if !hostnamePattern.MatchString(c.Hostname) {
		return errors.New("主机名仅支持字母、数字和短横线，最长 63 个字符")
	}
	if c.AuthKey != "" && !authPattern.MatchString(c.AuthKey) {
		return errors.New("Auth Key 格式无效")
	}
	if c.ControlURL != "" {
		u, err := url.Parse(c.ControlURL)
		if err != nil || !config.ValidDelayURL(c.ControlURL) || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.ContainsAny(u.Path, "\r\n\t\x00 ") {
			return errors.New("请输入完整的 HTTP 或 HTTPS 控制地址")
		}
	}
	if c.StateDirectory != stateDir && (!strings.HasPrefix(c.StateDirectory, stateDir+"/") || filepath.Clean(c.StateDirectory) != c.StateDirectory || !hostnamePattern.MatchString(filepath.Base(c.StateDirectory)) || filepath.Dir(c.StateDirectory) != stateDir) {
		return errors.New("状态目录必须位于网关 Tailscale 数据目录内")
	}
	if c.AdvertiseRoutes == nil || len(c.AdvertiseRoutes) > 128 {
		return errors.New("请填写有效的网段列表")
	}
	for i, v := range c.AdvertiseRoutes {
		p, e := netip.ParsePrefix(v)
		if e != nil || p.Bits() == 0 || p.Addr().Is4In6() {
			return errors.New("请输入有效 CIDR，默认路由请使用出口节点开关")
		}
		c.AdvertiseRoutes[i] = p.Masked().String()
	}
	return nil
}

func ParseTailscale(raw []byte) (Tailscale, error) {
	c := defaultTS()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if !json.Valid(raw) || dec.Decode(&c) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return c, os.ErrInvalid
	}
	return c, c.validate()
}

func LoadTailscale(root string) (Tailscale, error) {
	raw, e := store.ReadFile(root, tsPath)
	if errors.Is(e, os.ErrNotExist) {
		return defaultTS(), nil
	}
	if e != nil {
		return Tailscale{}, e
	}
	return ParseTailscale(raw)
}

// The renderer and immutable artifacts never receive enrollment credentials.
func (c Tailscale) Public() M {
	c.AuthKey = ""
	raw, _ := json.Marshal(c)
	var out M
	json.Unmarshal(raw, &out)
	return out
}

func (c Tailscale) Fingerprint() string {
	if !c.Enabled {
		return ""
	}
	return digest([]byte(canonical(c)))
}

func (a *Service) RegisterTailscale(m *http.ServeMux) {
	for _, method := range []string{"GET", "PUT"} {
		api.Bind(m, method+" "+baseURL+"/tailscale", func(r *http.Request, b M) (M, *api.Failure) {
			snapshot := a.Kernel.Resolve(false, true)
			a.Remote.Lock()
			defer a.Remote.Unlock()
			c, err := LoadTailscale(a.SecretsDir)
			if err != nil {
				return api.Fail(500, "无法读取 Tailscale 配置")
			}
			if r.Method == "PUT" {
				clear, ok := b["clear_auth_key"].(bool)
				if _, exists := b["clear_auth_key"]; exists && !ok {
					return api.Bad("清空密钥参数无效")
				}
				delete(b, "clear_auth_key")
				fields := c.Public()
				for name, value := range b {
					if value == nil || (name != "auth_key" && fields[name] == nil) {
						return api.Bad("Tailscale 配置项无效")
					}
				}
				if clear && b["auth_key"] != nil && b["auth_key"] != "" {
					return api.Bad("不能同时更新和清空密钥")
				}
				if clear {
					c.AuthKey = ""
				}
				if b["auth_key"] == "" {
					delete(b, "auth_key")
				}
				raw, _ := json.Marshal(b)
				if json.Unmarshal(raw, &c) != nil {
					return api.Bad("Tailscale 配置格式无效")
				}
				if e := c.validate(); e != nil {
					return api.Bad(e.Error())
				}
				if store.WriteJSON(filepath.Join(a.SecretsDir, tsPath), c) != nil {
					return api.Fail(500, "无法保存 Tailscale 配置")
				}
			}
			out := c.Public()
			out["has_auth_key"] = c.AuthKey != ""
			out["auth_key_preview"] = ""
			if c.AuthKey != "" {
				out["auth_key_preview"] = "••••••••"
			}
			out["kernel_version"] = str(snapshot, "detected_version")
			out["suggested_route"] = str(obj(snapshot["runtime_hints"]), "lan_prefix")
			out["supported"] = obj(snapshot["effective_map"])["tailscale_endpoint"] == true
			out["missing_tag_reason"] = ""
			if out["supported"] == false {
				out["missing_tag_reason"] = "需要已探测的 sing-box 1.12+ 网关及 with_tailscale 编译标签"
			}
			return out, nil
		})
	}
}

// GatewayConfig is the last step before apply. A reapply uses the verified
// live endpoint, never an unpublished key or a key for a different control URL.
func GatewayConfig(raw []byte, c Tailscale, compat M) ([]byte, error) {
	if !bytes.Contains(raw, []byte("ra-tailscale")) || c.AuthKey == "" || !c.Enabled || c.Fingerprint() != compat["tailscale_fingerprint"] {
		return raw, nil
	}
	var doc M
	if json.Unmarshal(raw, &doc) != nil {
		return nil, os.ErrInvalid
	}
	for _, v := range arr(doc["endpoints"]) {
		ep := obj(v)
		if ep["tag"] == "ra-tailscale" && ep["type"] == "tailscale" && str(ep, "control_url") == c.ControlURL {
			ep["auth_key"] = c.AuthKey
			return json.Marshal(doc)
		}
	}
	return raw, nil
}

// Recheck live artifacts after target changes, including device-only reloads.
func RecheckGateway(raw []byte, k *kernelcaps.Resolver) ([]byte, error) {
	if k == nil || (!bytes.Contains(raw, []byte("ra-tailscale")) && !bytes.Contains(raw, []byte("initial_path"))) {
		return raw, nil
	}
	snapshot := k.Resolve(false, true)
	features := obj(snapshot["effective_map"])
	var doc M
	if json.Unmarshal(raw, &doc) != nil {
		return nil, os.ErrInvalid
	}
	if features["tailscale_endpoint"] != true && doc["endpoints"] != nil {
		eps := slices.DeleteFunc(arr(doc["endpoints"]), func(v any) bool { return obj(v)["type"] == "tailscale" })
		if len(eps) == 0 {
			delete(doc, "endpoints")
		} else {
			doc["endpoints"] = eps
		}
	}
	seeds := obj(obj(snapshot["runtime_hints"])["ruleset_seeds"])
	for _, v := range arr(obj(doc["route"])["rule_set"]) {
		rs := obj(v)
		if features["ruleset_initial_path"] != true || seeds[str(rs, "tag")] != rs["initial_path"] {
			delete(rs, "initial_path")
		}
	}
	return json.Marshal(doc)
}
