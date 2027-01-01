package config

import (
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"policygate/gateway/internal/panel/store"
)

type RuntimeSettingsStore struct {
	base       Settings
	store      *store.PolicyStore
	mu         sync.RWMutex
	generation uint64
	// MirrorPrimary is installed before serving requests. Called under mu and ConfigWrite.
	MirrorPrimary func(Runtime) error
}

func NewRuntimeSettingsStore(base Settings, s *store.PolicyStore) *RuntimeSettingsStore {
	return &RuntimeSettingsStore{base: base, store: s}
}

const runtimeFile = "runtime_settings.json"

func (r *RuntimeSettingsStore) Generation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.generation
}

func (r *RuntimeSettingsStore) LoadPanelData() map[string]any {
	var panel map[string]any
	if store.ReadJSON(r.base.SecretsDir, runtimeFile, &panel) != nil || panel == nil {
		return map[string]any{}
	}
	return panel
}

func (r *RuntimeSettingsStore) SavePanelData(panel map[string]any) error {
	return r.SaveWithMirror(panel, r.MirrorPrimary)
}

// SaveWithMirror rolls back settings if the corresponding pool write fails.
func (r *RuntimeSettingsStore) SaveWithMirror(panel map[string]any, mirror func(Runtime) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old := r.LoadPanelData()
	if err := store.WriteJSON(filepath.Join(r.base.SecretsDir, runtimeFile), panel); err != nil {
		return err
	}
	if mirror != nil {
		rt, err := r.Preview(panel)
		if err == nil {
			err = mirror(rt)
		}
		if err != nil {
			return errors.Join(err, store.WriteJSON(filepath.Join(r.base.SecretsDir, runtimeFile), old))
		}
	}
	r.generation++
	return nil
}

func str(value any) string { s, _ := value.(string); return s }

func object(value any) map[string]any { v, _ := value.(map[string]any); return v }

// Snapshot reads one complete generation. Presence, not truthiness, selects
// overrides. Non-clearable fields retain the v1 fallback to a valid default.
func (r *RuntimeSettingsStore) Snapshot() (Runtime, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.Preview(r.LoadPanelData())
}
func (r *RuntimeSettingsStore) Preview(p map[string]any) (Runtime, error) {
	v := r.base.Runtime
	v.GatewayAPIURL = fallback(v.GatewayAPIURL, r.base.MomoAPIURL)
	for key, dst := range map[string]*string{
		"sub_base_url": &v.SubBaseURL, "gateway_api_url": &v.GatewayAPIURL, "gateway_ctl_url": &v.GatewayCtlURL,
		"gateway_ctl_socket": &v.GatewayCtlSocket, "router_ssh": &v.RouterSSH, "sub_fetch_proxy": &v.SubFetchProxy,
		"diag_dns_server": &v.DiagDNSServer, "dns_provider": &v.DNSProvider,
	} {
		if val, ok := p[key]; ok {
			*dst = strings.TrimSpace(str(val))
		}
	}
	v.SubBaseURL = baseURL(v.SubBaseURL)
	v.GatewayAPIURL = baseURL(v.GatewayAPIURL)
	v.GatewayCtlURL = baseURL(v.GatewayCtlURL)
	v.DNSProvider = strings.ToLower(v.DNSProvider)
	if !validDNS(v.DNSProvider) {
		return Runtime{}, errors.New("invalid DNS provider")
	}
	if val, ok := p["gateway_ctl_token"]; ok {
		v.GatewayCtlToken = str(val)
	}
	if val, ok := p["gateway_api_secret"]; ok {
		v.GatewayAPISecret = str(val)
	} else if r.store != nil {
		overlay, _ := r.store.LoadOverlay()
		v.GatewayAPISecret = strings.TrimSpace(str(object(object(overlay["experimental"])["clash_api"])["secret"]))
	}
	if completed, ok := p["setup_completed"].(bool); ok {
		v.SetupCompleted = &completed
	}
	switch mode := strings.ToLower(strings.TrimSpace(str(p["deployment_mode"]))); mode {
	case "pbr_router", "side_router", "client_only":
		v.DeploymentMode = mode
	}
	if val, ok := p["gateway_driver"]; ok {
		switch driver := strings.ToLower(strings.TrimSpace(str(val))); driver {
		case "", "native_agent", "legacy_ssh":
			v.GatewayDriver = driver
		}
	}
	if v.GatewayDriver == "" {
		_, err := os.Stat(defaultSocket)
		if r.base.Embedded || v.GatewayCtlURL != "" || v.GatewayCtlSocket != "" || err == nil {
			v.GatewayDriver = "native_agent"
		} else {
			v.GatewayDriver = "legacy_ssh"
		}
	}
	if _, ok := p["gateway_ctl_socket"]; !ok && v.GatewayCtlURL == "" && v.GatewayCtlSocket == "" {
		v.GatewayCtlSocket = defaultSocket
	}
	for key, dst := range map[string]*string{
		"gateway_reload_cmd": &v.GatewayReloadCmd, "gateway_local_check_url": &v.GatewayLocalCheckURL,
		"diag_domestic_domain": &v.DiagDomesticDomain, "diag_overseas_domain": &v.DiagOverseasDomain,
	} {
		*dst = fallback(strings.TrimSpace(str(p[key])), *dst)
	}
	if tri, ok := p["diag_pbr_probe_enabled"].(bool); ok {
		v.DiagPBRProbeEnabled = tri
	} else {
		v.DiagPBRProbeEnabled = v.DeploymentMode == "pbr_router" && v.DiagPBRProbeEnabled
	}
	if list, ok := p["conn_agents"].([]any); ok {
		v.ConnAgents = []Agent{}
		for _, entry := range list {
			a := object(entry)
			name := strings.TrimSpace(fallback(str(a["name"]), str(a["ip"])))
			u := baseURL(str(a["url"]))
			if name != "" && u != "" {
				v.ConnAgents = append(v.ConnAgents, Agent{name, u, str(a["token"])})
			}
		}
	} else {
		v.ConnAgents = append([]Agent{}, v.ConnAgents...)
	}
	if value, ok := p["direct_delay_test_url"]; ok {
		v.DirectDelayTestURL = str(value)
	}
	v.DirectDelayTestURL = directDelayURL(v.DirectDelayTestURL)
	if !validDelay(v.DelayTestURL) {
		v.DelayTestURL = DefaultDelayURL
	}
	if value, ok := p["delay_test_url"].(string); ok && (value == "" || validDelay(value)) {
		v.DelayTestURL = fallback(value, DefaultDelayURL)
	}
	switch ver := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(str(p["target_singbox_version"]))), "v"); ver {
	case "auto", "1.12", "1.13", "1.14":
		v.TargetSingBoxVersion = ver
	}
	v.KernelFeatureToggles = map[string]bool{}
	for _, k := range []string{"dns_optimistic", "ruleset_initial_path"} {
		enabled, set := object(p["kernel_feature_toggles"])[k].(bool)
		v.KernelFeatureToggles[k] = enabled || (!set && k == "ruleset_initial_path")
	}
	return v, nil
}

func (r *RuntimeSettingsStore) EffectiveGatewayCtlToken(v Runtime) string {
	if v.GatewayCtlToken != "" {
		return v.GatewayCtlToken
	}
	// A mounted local credential belongs to the configured socket only.
	if v.GatewayCtlSocket != "" && v.GatewayCtlSocket != fallback(r.base.GatewayCtlSocket, defaultSocket) {
		return ""
	}
	for _, path := range []string{r.base.GatewayCtlTokenFile, filepath.Join(r.base.SecretsDir, "gateway-ctl.token")} {
		if data, err := store.ReadFile(filepath.Dir(path), filepath.Base(path)); err == nil && strings.TrimSpace(string(data)) != "" {
			return strings.TrimSpace(string(data))
		}
	}
	return ""
}

func ValidDirectDelayURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") && validDelay(raw)
}

func directDelayURL(raw string) string {
	if ValidDirectDelayURL(raw) {
		return raw
	}
	return DefaultDirectDelayTestURL
}

func validDelay(raw string) bool {
	if utf8.RuneCountInString(raw) > 256 || strings.ContainsAny(raw, "\"'\x60,\\<>{}|^") {
		return false
	}
	for _, c := range raw {
		if !unicode.IsPrint(c) || unicode.IsSpace(c) {
			return false
		}
	}
	if _, e := url.PathUnescape(raw); e != nil {
		return false
	}
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	if u.Port() != "" {
		port, e := strconv.ParseUint(u.Port(), 10, 16)
		if e != nil || port == 0 {
			return false
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && ip.Is6() == strings.HasPrefix(u.Host, "[")
	}
	if strings.ContainsAny(u.Host, "[]") {
		return false
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if c != '-' && !unicode.IsLetter(c) && !unicode.IsDigit(c) {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// ValidDelayURL applies runtime settings constraints to per-group probes.
func ValidDelayURL(raw string) bool { return validDelay(raw) }

// Restore holds snapshot readers until either every replacement has
// succeeded or the original files have been reinstated.
func (r *RuntimeSettingsStore) Restore(apply func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := apply(); err != nil {
		return err
	}
	r.generation++
	return nil
}
