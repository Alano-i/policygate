// Package config separates process settings from hot-reloadable panel values.
package config

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const (
	DefaultDirectDelayTestURL = "https://connectivitycheck.platform.hicloud.com/generate_204"
	DefaultDelayURL           = "http://cp.cloudflare.com/generate_204"
	defaultSocket             = "/run/policygate/gateway-ctl.sock"
)

type Agent struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Token string `json:"-"`
}

type Settings struct {
	Embedded                                                                                                  bool
	DataDir, SecretsDir, FrontendDistDir, AGHEnvPath, UnifiEnvPath, IkuaiEnvPath, OpenWrtEnvPath, ASUSEnvPath string
	AdminToken, LegacySubPrefix, Listen                                                                       string
	MihomoBin, SingBoxBin                                                                                     string
	IPTVMSD, IPTVSourceURL, IPTVPlaylistName                                                                  string
	AutoWarmupRulesets, RulesetAutoRefresh, VPSAutoRefresh, SubAutoRefresh                                    bool
	DDNSAutoSync, ACMEAutoRenew, TrafficCollectorEnabled                                                      bool
	SysUpdateKernelEnabled                                                                                    bool
	RulesetRefreshTime, GithubProxyPrefix                                                                     string
	SubscriptionAllowPrivateCIDRs                                                                             []netip.Prefix
	GatewayCtlTokenFile, MomoAPIURL                                                                           string
	Runtime
}

type Runtime struct {
	SetupCompleted                                                          *bool
	DeploymentMode, GatewayDriver, DNSProvider                              string
	GatewayCtlSocket, GatewayCtlURL, GatewayCtlToken                        string
	GatewayAPIURL, GatewayAPISecret, GatewayLocalCheckURL, GatewayReloadCmd string
	SubBaseURL, SubFetchProxy, RouterSSH                                    string
	ConnAgents                                                              []Agent
	DirectDelayTestURL                                                      string
	DiagDomesticDomain, DiagOverseasDomain, DiagDNSServer, DelayTestURL     string
	DiagPBRProbeEnabled                                                     bool
	TargetSingBoxVersion                                                    string
	KernelFeatureToggles                                                    map[string]bool
}

func env(name string) string { return strings.TrimSpace(os.Getenv(name)) }

func fallback(value, def string) string {
	if value != "" {
		return value
	}
	return def
}

func enabled(name string) bool {
	switch strings.ToLower(env(name)) {
	case "0", "false", "no":
		return false
	}
	return true
}

func baseURL(raw string) string { return strings.TrimRight(strings.TrimSpace(raw), "/") }

func validDNS(provider string) bool {
	switch provider {
	case "auto", "builtin", "adguard", "disabled":
		return true
	}
	return false
}

func Load() (Settings, error) {
	var s Settings
	for key, dst := range map[string]*string{
		"DATA_DIR": &s.DataDir, "SECRETS_DIR": &s.SecretsDir, "FRONTEND_DIST_DIR": &s.FrontendDistDir,
		"AGH_ENV_PATH": &s.AGHEnvPath, "UNIFI_ENV_PATH": &s.UnifiEnvPath, "IKUAI_ENV_PATH": &s.IkuaiEnvPath, "OPENWRT_ENV_PATH": &s.OpenWrtEnvPath, "ASUS_ENV_PATH": &s.ASUSEnvPath,
	} {
		if v := env(key); v != "" {
			abs, err := filepath.Abs(v)
			if err != nil {
				return s, err
			}
			*dst = abs
		}
	}
	s.DataDir = fallback(s.DataDir, "/data")
	s.SecretsDir = fallback(s.SecretsDir, "/secrets")
	s.FrontendDistDir = fallback(s.FrontendDistDir, "/app/frontend/dist")
	s.UnifiEnvPath = fallback(s.UnifiEnvPath, filepath.Join(s.SecretsDir, "unifi.env"))
	s.IkuaiEnvPath = fallback(s.IkuaiEnvPath, filepath.Join(s.SecretsDir, "ikuai.env"))
	s.OpenWrtEnvPath = fallback(s.OpenWrtEnvPath, filepath.Join(s.SecretsDir, "openwrt.env"))
	s.ASUSEnvPath = fallback(s.ASUSEnvPath, filepath.Join(s.SecretsDir, "asus.env"))
	s.AGHEnvPath = fallback(s.AGHEnvPath, filepath.Join(s.SecretsDir, "agh.env"))
	s.Listen = fallback(env("PANEL_LISTEN"), ":"+fallback(env("PORT"), "8080"))
	s.AdminToken = fallback(env("ADMIN_TOKEN"), env("ADMIN_AUTH_TOKEN"))
	s.LegacySubPrefix = strings.Trim(env("LEGACY_SUB_PREFIX"), "/")
	s.MihomoBin = fallback(env("MIHOMO_BIN"), "mihomo")
	s.SingBoxBin = fallback(env("SINGBOX_BIN"), "sing-box")
	s.IPTVMSD = env("IPTV_MSD")
	s.IPTVSourceURL = env("IPTV_SOURCE_URL")
	s.IPTVPlaylistName = fallback(env("IPTV_PLAYLIST_NAME"), "playlist.m3u")
	s.AutoWarmupRulesets = enabled("AUTO_WARMUP_RULESETS")
	s.RulesetAutoRefresh = enabled("RULESET_AUTO_REFRESH")
	s.RulesetRefreshTime = fallback(env("RULESET_REFRESH_TIME"), "04:30")
	s.VPSAutoRefresh = enabled("VPS_AUTO_REFRESH")
	s.SubAutoRefresh = enabled("SUB_AUTO_REFRESH")
	s.DDNSAutoSync = enabled("DDNS_AUTO_SYNC")
	s.ACMEAutoRenew = enabled("ACME_AUTO_RENEW")
	s.TrafficCollectorEnabled = enabled("TRAFFIC_COLLECTOR_ENABLED")
	s.SysUpdateKernelEnabled = enabled("SYSUPDATE_KERNEL_ENABLED")
	s.GithubProxyPrefix = env("GITHUB_PROXY_PREFIX")
	s.GatewayCtlTokenFile = fallback(env("GATEWAY_CTL_TOKEN_FILE"), "/run/secrets/gateway-ctl/token")
	s.MomoAPIURL = baseURL(fallback(env("MOMO_API_URL"), env("GATEWAY_API_URL")))
	s.Runtime = Runtime{
		DeploymentMode: "pbr_router", TargetSingBoxVersion: "auto",
		GatewayDriver:    strings.ToLower(env("GATEWAY_DRIVER")),
		DNSProvider:      strings.ToLower(fallback(env("DNS_PROVIDER"), "auto")),
		GatewayCtlSocket: env("GATEWAY_CTL_SOCKET"), GatewayCtlURL: baseURL(env("GATEWAY_CTL_URL")), GatewayCtlToken: env("GATEWAY_CTL_TOKEN"),
		GatewayAPIURL:        baseURL(env("GATEWAY_API_URL")),
		GatewayLocalCheckURL: fallback(env("GATEWAY_LOCAL_CHECK_URL"), "http://127.0.0.1:9095/version"),
		GatewayReloadCmd:     fallback(env("GATEWAY_RELOAD_CMD"), "/etc/init.d/momo restart"),
		RouterSSH:            env("ROUTER_SSH"), SubBaseURL: baseURL(env("SUB_BASE_URL")),
		SubFetchProxy:      fallback(env("SUB_FETCH_PROXY"), env("GATEWAY_PROXY_URL")),
		DiagDomesticDomain: fallback(env("DIAG_DOMESTIC_DOMAIN"), "www.baidu.com"),
		DiagOverseasDomain: fallback(env("DIAG_OVERSEAS_DOMAIN"), "www.google.com"),
		DiagDNSServer:      env("DIAG_DNS_SERVER"), DiagPBRProbeEnabled: enabled("DIAG_PBR_PROBE_ENABLED"),
		DelayTestURL:       fallback(os.Getenv("DELAY_TEST_URL"), DefaultDelayURL),
		DirectDelayTestURL: directDelayURL(os.Getenv("DIRECT_DELAY_TEST_URL")),
	}
	if s.GatewayDriver != "" && s.GatewayDriver != "native_agent" && s.GatewayDriver != "legacy_ssh" {
		return s, errors.New("invalid GATEWAY_DRIVER")
	}
	if !validDNS(s.DNSProvider) {
		return s, errors.New("invalid DNS_PROVIDER")
	}
	for _, item := range strings.Split(env("CONN_AGENTS"), ",") {
		name, u, _ := strings.Cut(item, "=")
		name, u = strings.TrimSpace(name), baseURL(u)
		if name != "" && u != "" {
			s.ConnAgents = append(s.ConnAgents, Agent{name, u, env("CONN_AGENT_TOKEN")})
		}
	}
	if raw := env("SUBSCRIPTION_ALLOW_PRIVATE_CIDRS"); raw != "" {
		for _, value := range strings.Split(raw, ",") {
			value = strings.TrimSpace(value)
			if ip, e := netip.ParseAddr(value); e == nil {
				value = netip.PrefixFrom(ip, ip.BitLen()).String()
			}
			p, err := netip.ParsePrefix(value)
			if err != nil || p != p.Masked() {
				return s, errors.New("invalid SUBSCRIPTION_ALLOW_PRIVATE_CIDRS")
			}
			s.SubscriptionAllowPrivateCIDRs = append(s.SubscriptionAllowPrivateCIDRs, p)
		}
	}
	return s, nil
}
