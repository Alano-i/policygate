package gateway

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSocketPath             = "/run/policygate/gateway-ctl.sock"
	defaultTokenFile              = "/run/secrets/gateway-ctl/token"
	defaultConfigPath             = "/var/lib/policygate-gateway/config.json"
	defaultBootstrapConfig        = "/etc/policygate-gateway/bootstrap-config.json"
	defaultCertSourceDir          = "/run/policygate-cert-source"
	defaultSingBoxBin             = "/usr/local/bin/sing-box"
	defaultDataplaneScript        = "/usr/local/libexec/policygate-dataplane.sh"
	defaultNetworkMode            = "pbr_return"
	defaultProxyEngine            = "tproxy"
	defaultTunIface               = "tun0"
	defaultMaxRequestBytes        = 8 * 1024 * 1024 // 8 MiB
	defaultValidateTimeout        = 15 * time.Second
	defaultStopGraceTimeout       = 5 * time.Second
	defaultVerifyTimeout          = 10 * time.Second
	defaultStabilityWindow        = 1 * time.Second
	defaultProbeInterval          = 200 * time.Millisecond
	defaultDataplaneWatchInterval = 5 * time.Second
)

// Config holds runtime configuration for gateway-ctl.
type Config struct {
	DNS                    builtinDNSConfig
	SocketPath             string
	HTTPListen             string
	Token                  string
	TokenFile              string
	PrevToken              string
	PrevTokenFile          string
	ConfigPath             string
	BootstrapConfig        string
	SecretsDir             string
	CertSourceDir          string
	SingBoxBin             string
	DataplaneScript        string
	NetworkMode            string
	ProxyEngine            string
	LANIface               string
	TransitIface           string
	TunIface               string
	ClashProbeURL          string
	MaxRequestBytes        int64
	ValidateTimeout        time.Duration
	StopGraceTimeout       time.Duration
	VerifyTimeout          time.Duration
	StabilityWindow        time.Duration
	ProbeInterval          time.Duration
	DataplaneWatchInterval time.Duration
	CertPollInterval       time.Duration
	CertHotReloadWindow    time.Duration
	WANProbeMark           int
	WANProbeIface          string
	WANProbeDirectVerified bool
}

// LoadConfig reads gateway-ctl configuration from environment variables.
func LoadConfig() Config {
	socketPath := envOrDefault("GATEWAY_CTL_SOCKET", defaultSocketPath)
	if strings.EqualFold(socketPath, "none") || strings.EqualFold(socketPath, "disabled") {
		socketPath = ""
	}

	tokenFile := envOrDefault("GATEWAY_CTL_TOKEN_FILE", defaultTokenFile)
	token := strings.TrimSpace(os.Getenv("GATEWAY_CTL_TOKEN"))
	if token == "" && tokenFile != "" {
		if raw, err := os.ReadFile(tokenFile); err == nil {
			token = strings.TrimSpace(string(raw))
		}
	}

	prevToken := strings.TrimSpace(os.Getenv("GATEWAY_CTL_TOKEN_PREV"))
	prevFile := strings.TrimSpace(os.Getenv("GATEWAY_CTL_TOKEN_PREV_FILE"))
	if prevToken == "" && prevFile != "" {
		if raw, err := os.ReadFile(prevFile); err == nil {
			prevToken = strings.TrimSpace(string(raw))
		}
	}

	stabilityWindow := defaultStabilityWindow
	if raw := strings.TrimSpace(os.Getenv("GATEWAY_CTL_STABILITY_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 0 {
			stabilityWindow = time.Duration(ms) * time.Millisecond
		}
	}

	probeInterval := defaultProbeInterval
	if raw := strings.TrimSpace(os.Getenv("GATEWAY_CTL_PROBE_INTERVAL_MS")); raw != "" {
		if ms, err := strconv.Atoi(raw); err == nil && ms >= 10 {
			probeInterval = time.Duration(ms) * time.Millisecond
		}
	}

	verifyTimeout := defaultVerifyTimeout
	if raw := strings.TrimSpace(os.Getenv("GATEWAY_CTL_VERIFY_TIMEOUT_SEC")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec >= 1 {
			verifyTimeout = time.Duration(sec) * time.Second
		}
	}

	dataplaneWatchInterval := defaultDataplaneWatchInterval
	if raw := strings.TrimSpace(os.Getenv("GATEWAY_DATAPLANE_WATCH_INTERVAL_SEC")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec >= 0 {
			dataplaneWatchInterval = time.Duration(sec) * time.Second
		}
	}

	wanProbeMark := defaultWANProbeMark
	if raw := strings.TrimSpace(os.Getenv("GATEWAY_WAN_PROBE_MARK")); raw != "" {
		if parsed, err := strconv.ParseInt(raw, 0, 32); err == nil && parsed >= 0 {
			wanProbeMark = int(parsed)
		}
	}
	wanDirectRaw := strings.ToLower(strings.TrimSpace(os.Getenv("GATEWAY_WAN_PROBE_DIRECT_VERIFIED")))
	wanDirectVerified := wanDirectRaw == "1" || wanDirectRaw == "true" || wanDirectRaw == "yes"

	return Config{
		DNS:                    loadBuiltinDNSConfig(),
		SocketPath:             socketPath,
		HTTPListen:             strings.TrimSpace(os.Getenv("GATEWAY_CTL_LISTEN")),
		Token:                  token,
		TokenFile:              tokenFile,
		PrevToken:              prevToken,
		PrevTokenFile:          prevFile,
		ConfigPath:             envOrDefault("GATEWAY_CONFIG_PATH", defaultConfigPath),
		BootstrapConfig:        envOrDefault("GATEWAY_BOOTSTRAP_CONFIG", defaultBootstrapConfig),
		SecretsDir:             strings.TrimSpace(os.Getenv("SECRETS_DIR")),
		CertSourceDir:          envOrDefault("GATEWAY_CERT_SOURCE_DIR", defaultCertSourceDir),
		SingBoxBin:             envOrDefault("SINGBOX_BIN", defaultSingBoxBin),
		DataplaneScript:        envOrDefault("GATEWAY_DATAPLANE_SCRIPT", defaultDataplaneScript),
		NetworkMode:            strings.ToLower(envOrDefault("GATEWAY_NETWORK_MODE", defaultNetworkMode)),
		ProxyEngine:            strings.ToLower(envOrDefault("GATEWAY_PROXY_ENGINE", defaultProxyEngine)),
		LANIface:               strings.TrimSpace(os.Getenv("GATEWAY_LAN_IFACE")),
		TransitIface:           strings.TrimSpace(os.Getenv("GATEWAY_TRANSIT_IFACE")),
		TunIface:               envOrDefault("GATEWAY_TUN_IFACE", defaultTunIface),
		ClashProbeURL:          strings.TrimSpace(os.Getenv("GATEWAY_CLASH_PROBE_URL")),
		MaxRequestBytes:        defaultMaxRequestBytes,
		ValidateTimeout:        defaultValidateTimeout,
		StopGraceTimeout:       defaultStopGraceTimeout,
		VerifyTimeout:          verifyTimeout,
		StabilityWindow:        stabilityWindow,
		ProbeInterval:          probeInterval,
		DataplaneWatchInterval: dataplaneWatchInterval,
		CertPollInterval:       60 * time.Second,
		CertHotReloadWindow:    1500 * time.Millisecond,
		WANProbeMark:           wanProbeMark,
		WANProbeIface:          strings.TrimSpace(os.Getenv("GATEWAY_WAN_PROBE_IFACE")),
		WANProbeDirectVerified: wanDirectVerified,
	}
}

// Validate enforces Fail-Closed startup invariants.
func (c Config) Validate() error {
	if c.PrevTokenFile != "" && c.PrevToken == "" {
		return errors.New("GATEWAY_CTL_TOKEN_PREV_FILE is unreadable or empty")
	}
	if c.SocketPath == "" && c.HTTPListen == "" {
		return errors.New("at least one of GATEWAY_CTL_SOCKET or GATEWAY_CTL_LISTEN must be configured")
	}
	if c.HTTPListen != "" {
		if _, _, err := net.SplitHostPort(c.HTTPListen); err != nil {
			return fmt.Errorf("invalid GATEWAY_CTL_LISTEN %q: %w", c.HTTPListen, err)
		}
		if !isLoopbackListenAddr(c.HTTPListen) && c.Token == "" {
			return fmt.Errorf(
				"fail-closed: GATEWAY_CTL_LISTEN=%q binds a non-loopback address without GATEWAY_CTL_TOKEN or GATEWAY_CTL_TOKEN_FILE",
				c.HTTPListen,
			)
		}
	}
	if c.ConfigPath == "" {
		return errors.New("GATEWAY_CONFIG_PATH must not be empty")
	}
	if c.SingBoxBin == "" {
		return errors.New("SINGBOX_BIN must not be empty")
	}
	if c.NetworkMode != "" && c.NetworkMode != "pbr_return" && c.NetworkMode != "side_router" && c.NetworkMode != "none" {
		return fmt.Errorf("invalid GATEWAY_NETWORK_MODE %q (expected pbr_return, side_router, or none)", c.NetworkMode)
	}
	if c.ProxyEngine != "" && c.ProxyEngine != "tproxy" && c.ProxyEngine != "tun" {
		return fmt.Errorf("invalid GATEWAY_PROXY_ENGINE %q (expected tproxy or tun)", c.ProxyEngine)
	}
	if c.NetworkMode == "pbr_return" && c.ProxyEngine == "tun" {
		return errors.New("fail-closed: GATEWAY_PROXY_ENGINE=tun is not supported with GATEWAY_NETWORK_MODE=pbr_return (use tproxy or switch to side_router)")
	}
	return nil
}

// LKGPath returns the path to the Last-Known-Good configuration backup.
func (c Config) LKGPath() string {
	return c.ConfigPath + ".lkg"
}

// CommitMetaPath returns the path storing the last applied commit SHA metadata.
func (c Config) CommitMetaPath() string {
	return filepath.Join(filepath.Dir(c.ConfigPath), ".commit_sha")
}

// RevocationsPath returns the private file storing irreversible remote-access user revocations.
func (c Config) RevocationsPath() string {
	if strings.TrimSpace(c.ConfigPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.ConfigPath), ".ra_revocations.json")
}

// GenerationMetaPath returns the private file storing active remote-access generation metadata.
func (c Config) GenerationMetaPath() string {
	if strings.TrimSpace(c.ConfigPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.ConfigPath), ".ra_generation.json")
}

// FallbackSpecPath returns the private file storing the active sing-box fallback specification.
func (c Config) FallbackSpecPath() string {
	if strings.TrimSpace(c.ConfigPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.ConfigPath), ".fallback_spec.json")
}

// FallbackSpecLKGPath returns the private LKG backup path for the sing-box fallback specification.
func (c Config) FallbackSpecLKGPath() string {
	p := c.FallbackSpecPath()
	if p == "" {
		return ""
	}
	return p + ".lkg"
}

// PrivateTempRoot returns a private 0700 directory for temporary config checks instead of system /tmp.
func (c Config) PrivateTempRoot() string {
	if strings.TrimSpace(c.ConfigPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(c.ConfigPath), "tmp")
}

// EffectiveSecretsDir returns SECRETS_DIR when configured, or falls back to the directory of ConfigPath.
func (c Config) EffectiveSecretsDir() string {
	if s := strings.TrimSpace(c.SecretsDir); s != "" {
		return s
	}
	if strings.TrimSpace(c.ConfigPath) == "" {
		return ""
	}
	return filepath.Dir(c.ConfigPath)
}

// EffectiveCertSourceDir returns the controlled read-only root directory for Mode A external certificates.
func (c Config) EffectiveCertSourceDir() string {
	if d := strings.TrimSpace(c.CertSourceDir); d != "" {
		return d
	}
	return defaultCertSourceDir
}

// TLSBaseDir returns SECRETS_DIR/tls where private certificate generations and active copies live.
func (c Config) TLSBaseDir() string {
	base := c.EffectiveSecretsDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "tls")
}

// TLSStagedDir returns SECRETS_DIR/tls/staged where candidate Mode B managed certificate generations live.
func (c Config) TLSStagedDir() string {
	base := c.TLSBaseDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "staged")
}

// TLSActiveDir returns SECRETS_DIR/tls/active holding fixed runtime certificate paths for sing-box.
func (c Config) TLSActiveDir() string {
	base := c.TLSBaseDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "active")
}

// TLSActiveChainPath returns the fixed runtime certificate chain path installed for sing-box.
func (c Config) TLSActiveChainPath() string {
	dir := c.TLSActiveDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "chain.pem")
}

// TLSActiveKeyPath returns the fixed runtime private key path installed for sing-box.
func (c Config) TLSActiveKeyPath() string {
	dir := c.TLSActiveDir()
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "key.pem")
}

// TLSCurrentPointerPath returns SECRETS_DIR/tls/current.json.
func (c Config) TLSCurrentPointerPath() string {
	base := c.TLSBaseDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "current.json")
}

// TLSWatchConfigPath returns SECRETS_DIR/tls/watch_config.json.
func (c Config) TLSWatchConfigPath() string {
	base := c.TLSBaseDir()
	if base == "" {
		return ""
	}
	return filepath.Join(base, "watch_config.json")
}

// Tokens returns all currently accepted Bearer tokens (primary + optional previous for rotation).
func (c Config) Tokens() []string {
	var tokens []string
	if c.Token != "" {
		tokens = append(tokens, c.Token)
	}
	if c.PrevToken != "" && c.PrevToken != c.Token {
		tokens = append(tokens, c.PrevToken)
	}
	return tokens
}

func envOrDefault(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

// isLoopbackListenAddr returns true only when host is explicitly loopback (127.0.0.0/8, ::1, or localhost).
func isLoopbackListenAddr(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

const (
	defaultBuiltinDNSFailoverThreshold = 3
	defaultBuiltinDNSFailoverCooldown  = 15 * time.Second
	maxBuiltinDNSFallbackUpstreams     = 5
)

type builtinDNSConfig struct {
	Enabled                                       bool
	Listen, Upstream, RewritesPath, UpstreamsPath string
	FallbackUpstreams                             []string
	LogCapacity                                   int
	Timeout                                       time.Duration
	FailoverThreshold                             int
	FailoverCooldown                              time.Duration
}

func normalizeDNSUpstream(raw string) string {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		host := addr[1 : len(addr)-1]
		if ip := net.ParseIP(host); ip != nil {
			return net.JoinHostPort(host, "53")
		}
		return addr
	}
	if ip := net.ParseIP(addr); ip != nil {
		return net.JoinHostPort(addr, "53")
	}
	if !strings.Contains(addr, ":") {
		return net.JoinHostPort(addr, "53")
	}
	return addr
}

func normalizeFallbackUpstreams(primary string, raw []string) []string {
	seen := make(map[string]struct{}, len(raw)+1)
	if primary != "" {
		seen[primary] = struct{}{}
	}
	out := make([]string, 0, min(len(raw), maxBuiltinDNSFallbackUpstreams))
	for _, item := range raw {
		addr := normalizeDNSUpstream(item)
		if addr == "" {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
		if len(out) >= maxBuiltinDNSFallbackUpstreams {
			break
		}
	}
	return out
}

func defaultBuiltinDNSUpstreamsPath(rewritesPath string) string {
	if strings.TrimSpace(rewritesPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(rewritesPath), "dns-upstreams.json")
}

func loadBuiltinDNSConfig() builtinDNSConfig {
	enabled := strings.TrimSpace(os.Getenv("GATEWAY_BUILTIN_DNS_ENABLED"))
	capacity, err := strconv.Atoi(envOrDefault("GATEWAY_BUILTIN_DNS_LOG_CAPACITY", "10000"))
	if err != nil || capacity < 200 || capacity > 50000 {
		capacity = 10000
	}
	ms, err := strconv.ParseInt(envOrDefault("GATEWAY_BUILTIN_DNS_UPSTREAM_TIMEOUT_MS", "4000"), 10, 32)
	if err != nil || ms <= 0 {
		ms = 4000
	}
	upstream := normalizeDNSUpstream(envOrDefault("GATEWAY_BUILTIN_DNS_UPSTREAM", "127.0.0.1:1053"))
	var rawFallbacks []string
	if raw := os.Getenv("GATEWAY_BUILTIN_DNS_FALLBACK_UPSTREAMS"); raw != "" {
		rawFallbacks = strings.Split(raw, ",")
	}
	rewritesPath := envOrDefault("GATEWAY_BUILTIN_DNS_REWRITES_PATH", "/var/lib/policygate-gateway/dns-rewrites.json")
	upstreamsPath := strings.TrimSpace(os.Getenv("GATEWAY_BUILTIN_DNS_UPSTREAMS_PATH"))
	if upstreamsPath == "" {
		upstreamsPath = defaultBuiltinDNSUpstreamsPath(rewritesPath)
	}
	return builtinDNSConfig{
		Enabled:           enabled == "1" || strings.EqualFold(enabled, "true"),
		Listen:            envOrDefault("GATEWAY_BUILTIN_DNS_LISTEN", ":53"),
		Upstream:          upstream,
		FallbackUpstreams: normalizeFallbackUpstreams(upstream, rawFallbacks),
		RewritesPath:      rewritesPath,
		UpstreamsPath:     upstreamsPath,
		LogCapacity:       capacity,
		Timeout:           time.Duration(ms) * time.Millisecond,
		FailoverThreshold: defaultBuiltinDNSFailoverThreshold,
		FailoverCooldown:  defaultBuiltinDNSFailoverCooldown,
	}
}
