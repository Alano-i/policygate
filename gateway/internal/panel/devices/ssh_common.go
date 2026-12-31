package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

const (
	sshAuthModeKey      = "key"
	sshAuthModePassword = "password"

	sshKeySourcePasted  = "pasted"
	sshKeySourceManaged = "managed"
	sshKeySourcePath    = "path"

	sshMaxKeyBytes    = 64 << 10
	sshMaxOutputBytes = 4 << 20
	sshTotalTimeout   = 8 * time.Second
	sshDialTimeout    = 4 * time.Second
)

var (
	sshKnownHostsMu        sync.Mutex
	sshUserRE              = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	sshHostRE              = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	sshPEMRE               = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
	sshIPv4LinkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
	sshAWSIPv6MetadataAddr = netip.MustParseAddr("fd00:ec2::254")
)

type sshTargetSpec struct {
	label             string
	defaultPort       int
	defaultUser       string
	envPrefix         string
	reservedKeyFile   string
	knownHostsFile    string
	retestButtonLabel string
	keyAuthHint       string
	disallowedTarget  error
	hostKeyUntrusted  error
	outputLimit       error
}

type sshAddr string

func (a sshAddr) Network() string { return "tcp" }
func (a sshAddr) String() string  { return string(a) }

type sshHostKeyMismatchError struct {
	label            string
	Fingerprint      string
	OldFingerprint   string
	ExpectedMismatch bool
}

func (e *sshHostKeyMismatchError) Error() string {
	label := e.label
	if label == "" {
		label = "路由器"
	}
	if e.ExpectedMismatch {
		if e.Fingerprint != "" && e.OldFingerprint != "" {
			return fmt.Sprintf("%s SSH 主机指纹与已确认的新指纹不一致（当前实际指纹 %s，原登记指纹 %s），已保留原信任记录，请重新核对后确认", label, e.Fingerprint, e.OldFingerprint)
		}
		if e.Fingerprint != "" {
			return fmt.Sprintf("%s SSH 主机指纹与已确认的新指纹不一致（当前实际指纹 %s），已保留原信任记录，请重新核对后确认", label, e.Fingerprint)
		}
		return fmt.Sprintf("%s SSH 主机指纹与已确认的新指纹不一致，已保留原信任记录，请重新核对后确认", label)
	}
	if e.Fingerprint != "" && e.OldFingerprint != "" {
		return fmt.Sprintf("%s SSH 主机指纹已变更（新指纹 %s，原指纹 %s），若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试", label, e.Fingerprint, e.OldFingerprint)
	}
	if e.Fingerprint != "" {
		return fmt.Sprintf("%s SSH 主机指纹已变更（新指纹 %s），若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试", label, e.Fingerprint)
	}
	return fmt.Sprintf("%s SSH 主机指纹已变更，若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试", label)
}

type sshHostKeyState struct {
	saved          bool
	mismatch       bool
	fingerprint    string
	oldFingerprint string
	pendingKey     ssh.PublicKey
	pendingReplace bool
}

type sshLimitedBuffer struct {
	buf   bytes.Buffer
	limit int
	err   error
}

func (b *sshLimitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		return 0, b.err
	}
	return b.buf.Write(p)
}

type sshRouterConfig struct {
	host           string
	port           int
	username       string
	authMode       string
	keySource      string
	keyPath        string
	privateKey     string
	password       string
	secretsDir     string
	knownHostsPath string
}

type sshExecParams struct {
	cfg          sshRouterConfig
	spec         sshTargetSpec
	collectCmd   string
	trustUnknown bool
	resetHostKey bool
	expectedFP   string
	dialContext  func(ctx context.Context, network, addr string) (net.Conn, error)
	lookupNetIP  func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dialIP       func(ctx context.Context, network, addr string) (net.Conn, error)
	timeout      time.Duration
}

func normalizeSSHAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case sshAuthModeKey:
		return sshAuthModeKey
	case sshAuthModePassword:
		return sshAuthModePassword
	default:
		return ""
	}
}

func normalizeSSHKeySource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case sshKeySourcePasted:
		return sshKeySourcePasted
	case sshKeySourceManaged:
		return sshKeySourceManaged
	case sshKeySourcePath:
		return sshKeySourcePath
	default:
		return ""
	}
}

func effectiveSSHPort(port, defaultPort int) int {
	if port >= 1 && port <= 65535 {
		return port
	}
	if defaultPort >= 1 && defaultPort <= 65535 {
		return defaultPort
	}
	return 22
}

func effectiveSSHUsername(username, defaultUser string) string {
	if username != "" {
		return username
	}
	return defaultUser
}

func effectiveSSHAuthMode(authMode, password, privateKey, keyPath, keySource string) string {
	if m := normalizeSSHAuthMode(authMode); m != "" {
		return m
	}
	if password != "" && privateKey == "" && keyPath == "" && normalizeSSHKeySource(keySource) == "" {
		return sshAuthModePassword
	}
	return sshAuthModeKey
}

func effectiveSSHKeySource(keySource, keyPath string) string {
	if s := normalizeSSHKeySource(keySource); s != "" {
		return s
	}
	if strings.TrimSpace(keyPath) != "" {
		return sshKeySourcePath
	}
	return sshKeySourcePasted
}

// validateRouterIP 校验出站 SSH 目标 IP，拦截回环、未指定、组播、链路本地与云元数据地址。
func validateRouterIP(ip netip.Addr, disallowed error) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w（无效 IP 地址）", disallowed)
	}
	if ip.Zone() != "" {
		return fmt.Errorf("%w（禁止带作用域的链路本地地址）", disallowed)
	}
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback():
		return fmt.Errorf("%w（禁止回环地址 127.0.0.0/8 或 ::1）", disallowed)
	case ip.IsUnspecified():
		return fmt.Errorf("%w（禁止未指定地址 0.0.0.0 或 ::）", disallowed)
	case ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsLinkLocalMulticast():
		return fmt.Errorf("%w（禁止组播地址）", disallowed)
	case ip.IsLinkLocalUnicast() || sshIPv4LinkLocalPrefix.Contains(ip) || ip == sshAWSIPv6MetadataAddr:
		return fmt.Errorf("%w（禁止链路本地或云元数据地址）", disallowed)
	}
	return nil
}

// parseRouterEndpoint 归一化并严格校验路由器 SSH 目标地址、端口与用户名。
// 兼容 192.168.1.1、router.lan、[fd00::1]、192.168.1.1:2222、user@192.168.1.1:2222。
func parseRouterEndpoint(rawHost string, rawPort int, rawUser string, spec sshTargetSpec) (string, int, string, error) {
	if rawPort < 0 || rawPort > 65535 {
		return "", 0, "", errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	h := strings.TrimSpace(rawHost)
	u := strings.TrimSpace(rawUser)
	if h == "" {
		return "", 0, "", fmt.Errorf("%s 主机地址不能为空", spec.label)
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/?# \t\r\n") || strings.IndexFunc(h, unicode.IsControl) >= 0 {
		return "", 0, "", fmt.Errorf("%s 主机地址格式无效（请填写 IP 或主机名，勿包含协议前缀或路径）", spec.label)
	}
	if strings.IndexFunc(u, unicode.IsControl) >= 0 || strings.ContainsAny(u, " \t\r\n") {
		return "", 0, "", fmt.Errorf("%s SSH 用户名包含非法字符", spec.label)
	}

	embeddedUser := ""
	if strings.Contains(h, "@") {
		parts := strings.Split(h, "@")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", 0, "", fmt.Errorf("%s 主机地址中的用户名格式无效", spec.label)
		}
		embeddedUser, h = parts[0], parts[1]
	}

	embeddedPort := 0
	hostPart := h
	switch {
	case strings.HasPrefix(h, "["):
		if strings.HasSuffix(h, "]") {
			inner := h[1 : len(h)-1]
			addr, err := netip.ParseAddr(inner)
			if err != nil || !addr.Is6() {
				return "", 0, "", fmt.Errorf("%s IPv6 主机地址格式无效", spec.label)
			}
			hostPart = addr.String()
		} else {
			hp, pp, err := net.SplitHostPort(h)
			if err != nil {
				return "", 0, "", fmt.Errorf("%s 主机或端口格式无效", spec.label)
			}
			addr, err := netip.ParseAddr(hp)
			if err != nil || !addr.Is6() {
				return "", 0, "", fmt.Errorf("%s IPv6 主机地址格式无效", spec.label)
			}
			p, err := strconv.Atoi(pp)
			if err != nil || p < 1 || p > 65535 {
				return "", 0, "", errors.New("SSH 端口必须在 1 到 65535 之间")
			}
			hostPart = addr.String()
			embeddedPort = p
		}
	case strings.Count(h, ":") > 1:
		addr, err := netip.ParseAddr(h)
		if err != nil || !addr.Is6() {
			return "", 0, "", fmt.Errorf("%s IPv6 主机地址格式无效", spec.label)
		}
		hostPart = addr.String()
	case strings.Contains(h, ":"):
		hp, pp, err := net.SplitHostPort(h)
		if err != nil {
			return "", 0, "", fmt.Errorf("%s 主机或端口格式无效", spec.label)
		}
		p, err := strconv.Atoi(pp)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, "", errors.New("SSH 端口必须在 1 到 65535 之间")
		}
		hostPart = hp
		embeddedPort = p
	}

	if ip, err := netip.ParseAddr(hostPart); err == nil {
		if err := validateRouterIP(ip, spec.disallowedTarget); err != nil {
			return "", 0, "", err
		}
		hostPart = ip.Unmap().String()
	} else {
		hostPart = strings.TrimSuffix(hostPart, ".")
		if len(hostPart) == 0 || len(hostPart) > 253 || !sshHostRE.MatchString(hostPart) {
			return "", 0, "", fmt.Errorf("%s 主机地址必须为合法 IP 或主机名", spec.label)
		}
		lower := strings.ToLower(hostPart)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
			return "", 0, "", fmt.Errorf("%w（禁止回环主机名 localhost）", spec.disallowedTarget)
		}
	}

	port := rawPort
	if embeddedPort > 0 {
		if rawPort > 0 && rawPort != spec.defaultPort && rawPort != embeddedPort {
			return "", 0, "", errors.New("SSH 端口参数与主机地址中的端口不一致")
		}
		port = embeddedPort
	}
	if port == 0 {
		port = spec.defaultPort
	}

	user := u
	if embeddedUser != "" {
		if u != "" && u != spec.defaultUser && u != embeddedUser {
			return "", 0, "", errors.New("SSH 用户名参数与主机地址中的用户名不一致")
		}
		user = embeddedUser
	}
	if user == "" {
		user = spec.defaultUser
	}
	if !sshUserRE.MatchString(user) {
		return "", 0, "", fmt.Errorf("%s SSH 用户名格式无效", spec.label)
	}
	return hostPart, port, user, nil
}

// ValidatePrivateKey 严格校验 PEM/OpenSSH 无口令私钥，并返回签名器与 SHA256 公钥指纹。
func ValidatePrivateKey(raw string) (ssh.Signer, string, error) {
	if len(raw) > sshMaxKeyBytes {
		return nil, "", errors.New("SSH 私钥内容过大（超过 64 KiB）")
	}
	if !utf8.ValidString(raw) {
		return nil, "", errors.New("SSH 私钥内容不是有效的 UTF-8 文本")
	}
	for _, r := range raw {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return nil, "", errors.New("SSH 私钥包含非法控制字符")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, "", errors.New("SSH 私钥不能为空")
	}
	signer, err := ssh.ParsePrivateKey([]byte(trimmed + "\n"))
	if err != nil {
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			return nil, "", errors.New("暂不支持带口令加密的 SSH 私钥，请改用无口令的专用只读私钥")
		}
		return nil, "", errors.New("SSH 私钥格式无效，请提供完整的 OpenSSH / PEM 无口令私钥")
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), nil
}

func validSSHKeyPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\r\n\x00") && strings.IndexFunc(p, unicode.IsControl) < 0
}

func resolveSSHComparePath(p string) string {
	cleaned := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved
	}
	if dirResolved, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		return filepath.Join(dirResolved, filepath.Base(cleaned))
	}
	return cleaned
}

func isReservedSSHKeyPath(keyPath, secretsDir, reservedFile string) bool {
	if strings.TrimSpace(keyPath) == "" || strings.TrimSpace(secretsDir) == "" || reservedFile == "" {
		return false
	}
	cleanKey := filepath.Clean(strings.TrimSpace(keyPath))
	reserved := filepath.Clean(filepath.Join(secretsDir, reservedFile))
	if cleanKey == reserved {
		return true
	}
	if resolveSSHComparePath(cleanKey) == resolveSSHComparePath(reserved) {
		return true
	}
	st1, err1 := os.Lstat(cleanKey)
	st2, err2 := os.Lstat(reserved)
	if err1 == nil && err2 == nil && os.SameFile(st1, st2) {
		return true
	}
	return false
}

func readStoreKeyLimited(root, rel string) (string, error) {
	if root == "" {
		return "", os.ErrNotExist
	}
	f, err := store.OpenFile(root, rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, sshMaxKeyBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > sshMaxKeyBytes {
		return "", errors.New("SSH 私钥文件过大（超过 64 KiB）")
	}
	return string(raw), nil
}

func loadManagedSSHKey(secretsDir string) (string, error) {
	raw, err := readStoreKeyLimited(secretsDir, "ssh/id_ed25519")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("尚未生成面板托管 SSH 密钥，请先在面板中一键生成托管 SSH 密钥")
		}
		return "", errors.New("无法读取面板托管 SSH 密钥")
	}
	return raw, nil
}

func readAndValidateSSHKeyPath(p string) (string, ssh.Signer, string, error) {
	if !validSSHKeyPath(p) {
		return "", nil, "", errors.New("私钥文件路径必须为合法绝对路径")
	}
	st, err := os.Lstat(p)
	if err != nil {
		return "", nil, "", errors.New("无法读取指定的 SSH 私钥文件")
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return "", nil, "", errors.New("SSH 私钥路径必须指向普通文件，禁止符号链接")
	}
	raw, err := readStoreKeyLimited(filepath.Dir(p), filepath.Base(p))
	if err != nil {
		return "", nil, "", errors.New("无法读取指定的 SSH 私钥文件")
	}
	signer, fp, err := ValidatePrivateKey(raw)
	if err != nil {
		return "", nil, "", err
	}
	return raw, signer, fp, nil
}

func loadRouterSSHConfig(envPath, secretsDir string, spec sshTargetSpec) sshRouterConfig {
	e := config.ReadEnv(envPath)
	prefix := spec.envPrefix + "_"
	envFallback := false
	// Never pair an inherited password/key with a different destination.
	if _, err := os.Lstat(envPath); len(e) == 0 && os.IsNotExist(err) {
		envFallback = true
		for _, suffix := range []string{
			"HOST", "PORT", "USERNAME", "AUTH_MODE",
			"PASSWORD", "KEY_SOURCE", "KEY_PATH", "PRIVATE_KEY",
		} {
			k := prefix + suffix
			e[k] = strings.TrimSpace(os.Getenv(k))
		}
	}

	keyDir := secretsDir
	if keyDir == "" && envPath != "" {
		keyDir = filepath.Dir(envPath)
	}
	knownHosts := ""
	if keyDir != "" {
		knownHosts = filepath.Join(keyDir, spec.knownHostsFile)
	}

	rawPort := 0
	portValid := true
	if ps := strings.TrimSpace(e[prefix+"PORT"]); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n >= 1 && n <= 65535 {
			rawPort = n
		} else {
			portValid = false
		}
	}

	host, port, user := "", spec.defaultPort, spec.defaultUser
	if rawHost := strings.TrimSpace(e[prefix+"HOST"]); rawHost != "" && portValid {
		if h, p, usr, err := parseRouterEndpoint(rawHost, rawPort, e[prefix+"USERNAME"], spec); err == nil {
			host, port, user = h, p, usr
		}
	} else {
		if rawPort > 0 {
			port = rawPort
		}
		if usr := strings.TrimSpace(e[prefix+"USERNAME"]); usr != "" && sshUserRE.MatchString(usr) {
			user = usr
		}
	}

	cfg := sshRouterConfig{
		host:           host,
		port:           port,
		username:       user,
		authMode:       normalizeSSHAuthMode(e[prefix+"AUTH_MODE"]),
		keySource:      normalizeSSHKeySource(e[prefix+"KEY_SOURCE"]),
		keyPath:        strings.TrimSpace(e[prefix+"KEY_PATH"]),
		password:       e[prefix+"PASSWORD"],
		secretsDir:     keyDir,
		knownHostsPath: knownHosts,
	}

	if effectiveSSHAuthMode(cfg.authMode, cfg.password, cfg.privateKey, cfg.keyPath, cfg.keySource) == sshAuthModeKey {
		switch effectiveSSHKeySource(cfg.keySource, cfg.keyPath) {
		case sshKeySourcePasted:
			if envFallback {
				if envKey := os.Getenv(prefix + "PRIVATE_KEY"); strings.TrimSpace(envKey) != "" {
					cfg.privateKey = envKey
				}
			} else if raw, err := readStoreKeyLimited(keyDir, spec.reservedKeyFile); err == nil {
				cfg.privateKey = raw
			}
		case sshKeySourceManaged:
			if raw, err := readStoreKeyLimited(keyDir, "ssh/id_ed25519"); err == nil {
				cfg.privateKey = raw
			}
		case sshKeySourcePath:
			if raw, _, _, err := readAndValidateSSHKeyPath(cfg.keyPath); err == nil {
				cfg.privateKey = raw
			}
		}
	}

	return cfg
}

func routerSSHConfigured(cfg sshRouterConfig, spec sshTargetSpec) bool {
	port := effectiveSSHPort(cfg.port, spec.defaultPort)
	user := effectiveSSHUsername(cfg.username, spec.defaultUser)
	if cfg.host == "" || port < 1 || port > 65535 || !sshUserRE.MatchString(user) {
		return false
	}
	if effectiveSSHAuthMode(cfg.authMode, cfg.password, cfg.privateKey, cfg.keyPath, cfg.keySource) == sshAuthModePassword {
		return cfg.password != ""
	}
	if effectiveSSHKeySource(cfg.keySource, cfg.keyPath) == sshKeySourcePath {
		if !validSSHKeyPath(cfg.keyPath) {
			return false
		}
		if cfg.privateKey != "" {
			_, _, err := ValidatePrivateKey(cfg.privateKey)
			return err == nil
		}
		_, _, _, err := readAndValidateSSHKeyPath(cfg.keyPath)
		return err == nil
	}
	if strings.TrimSpace(cfg.privateKey) == "" {
		return false
	}
	_, _, err := ValidatePrivateKey(cfg.privateKey)
	return err == nil
}

func routerSSHKeyFingerprint(cfg sshRouterConfig) string {
	if effectiveSSHAuthMode(cfg.authMode, cfg.password, cfg.privateKey, cfg.keyPath, cfg.keySource) != sshAuthModeKey || strings.TrimSpace(cfg.privateKey) == "" {
		return ""
	}
	_, fp, err := ValidatePrivateKey(cfg.privateKey)
	if err != nil {
		return ""
	}
	return fp
}

// encodeKnownHostAddr 统一编码 known_hosts 的主机字段。
// x/crypto/ssh/knownhosts.New 对 '[' 开头的条目强制要求 ':port'，因此 IPv6 即使使用默认 22 端口
// 也必须显式写出 [IPv6]:22，避免 knownhosts.Line 写出裸 [IPv6] 导致整库解析失败。
func encodeKnownHostAddr(address string) string {
	s := strings.TrimSpace(address)
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		port = "22"
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	if port != "22" {
		return "[" + host + "]:" + port
	}
	return host
}

func formatKnownHostLine(addr string, key ssh.PublicKey) string {
	return encodeKnownHostAddr(addr) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// repairKnownHosts 仅修复历史遗留的裸 [IPv6]（无端口方括号 IPv6）条目为 [IPv6]:22，
// 严格保留所有其他已知主机记录与注释，绝不清空信任库。
func repairKnownHosts(raw []byte) ([]byte, bool) {
	if len(raw) == 0 {
		return raw, false
	}
	changed := false
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		rest := trimmed
		marker := ""
		if idx := strings.IndexAny(rest, " \t"); idx > 0 {
			first := rest[:idx]
			if first == "@cert-authority" || first == "@revoked" {
				marker = first
				rest = strings.TrimLeft(rest[idx:], " \t")
			}
		}
		idx := strings.IndexAny(rest, " \t")
		if idx <= 0 {
			continue
		}
		hostField := rest[:idx]
		tail := rest[idx:]
		patterns := strings.Split(hostField, ",")
		lineChanged := false
		for j, pat := range patterns {
			if pat == "" || strings.HasPrefix(pat, "|") {
				continue
			}
			neg := ""
			hp := pat
			if strings.HasPrefix(hp, "!") {
				neg = "!"
				hp = hp[1:]
			}
			if strings.HasPrefix(hp, "[") && strings.HasSuffix(hp, "]") {
				inner := hp[1 : len(hp)-1]
				if ip, err := netip.ParseAddr(inner); err == nil && ip.Is6() {
					patterns[j] = neg + "[" + ip.String() + "]:22"
					lineChanged = true
				}
			}
		}
		if lineChanged {
			rebuilt := strings.Join(patterns, ",") + tail
			if marker != "" {
				rebuilt = marker + " " + rebuilt
			}
			lines[i] = rebuilt
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	return []byte(strings.Join(lines, "\n")), true
}

func removeSSHKnownHost(knownHostsPath, addr string) error {
	if knownHostsPath == "" || addr == "" {
		return nil
	}
	sshKnownHostsMu.Lock()
	defer sshKnownHostsMu.Unlock()
	raw, err := store.ReadFile(filepath.Dir(knownHostsPath), filepath.Base(knownHostsPath))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	kept := filterKnownHosts(raw, addr)
	if len(kept) == 0 {
		if err := os.Remove(knownHostsPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return store.AtomicWrite(knownHostsPath, kept)
}

func checkKnownHost(path, addr string, remote net.Addr, key ssh.PublicKey) error {
	if path == "" {
		return &knownhosts.KeyError{}
	}
	raw, err := store.ReadFile(filepath.Dir(path), filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return &knownhosts.KeyError{}
	}
	if err != nil {
		return err
	}
	if repaired, changed := repairKnownHosts(raw); changed {
		if err := store.AtomicWrite(path, repaired); err != nil {
			return err
		}
	}
	check, err := knownhosts.New(path)
	if err != nil {
		return err
	}
	return check(addr, remote, key)
}

func sshHostKeyStatus(knownHostsPath, addr string) (bool, string) {
	if addr == "" || knownHostsPath == "" {
		return false, ""
	}
	sshKnownHostsMu.Lock()
	defer sshKnownHostsMu.Unlock()
	placeholder, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		return false, ""
	}
	var mismatch *knownhosts.KeyError
	err = checkKnownHost(knownHostsPath, addr, sshAddr(addr), placeholder)
	if err == nil {
		return true, ssh.FingerprintSHA256(placeholder)
	}
	if errors.As(err, &mismatch) && len(mismatch.Want) > 0 {
		return true, ssh.FingerprintSHA256(mismatch.Want[0].Key)
	}
	return false, ""
}

func sshHostAlgorithms(knownHostsPath, addr string) []string {
	if knownHostsPath == "" {
		return nil
	}
	sshKnownHostsMu.Lock()
	defer sshKnownHostsMu.Unlock()
	placeholder, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		return nil
	}
	var mismatch *knownhosts.KeyError
	if !errors.As(checkKnownHost(knownHostsPath, addr, sshAddr(addr), placeholder), &mismatch) || len(mismatch.Want) == 0 {
		return nil
	}
	var algs []string
	for _, known := range mismatch.Want {
		if known.Key.Type() == ssh.KeyAlgoRSA {
			algs = append(algs, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
		algs = append(algs, known.Key.Type())
	}
	// 将已知算法置于最前以规避 Dropbear 多算法协商漂移，同时保留其余标准算法作为回退，
	// 确保固件重刷后切换密钥算法（如 RSA → Ed25519）时仍可触发清晰的指纹变更告警。
	algs = append(algs,
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
		ssh.KeyAlgoRSA,
	)
	return api.Unique(algs)
}

func filterKnownHosts(raw []byte, addr string) []byte {
	repaired, _ := repairKnownHosts(raw)
	targetCanon := encodeKnownHostAddr(addr)
	targets := []string{targetCanon, knownhosts.Normalize(addr), addr}

	var out bytes.Buffer
	for _, line := range strings.Split(string(repaired), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			out.WriteString(line)
			out.WriteByte('\n')
			continue
		}
		marker, hosts, _, _, _, err := ssh.ParseKnownHosts([]byte(trimmed))
		if err == nil && len(hosts) > 0 {
			var remain []string
			matchedAny := false
			for _, h := range hosts {
				canon := encodeKnownHostAddr(h)
				if slices.Contains(targets, h) || (targetCanon != "" && canon == targetCanon) {
					matchedAny = true
					continue
				}
				remain = append(remain, h)
			}
			if matchedAny {
				if len(remain) == 0 {
					continue
				}
				rest := trimmed
				if marker != "" {
					if idx := strings.IndexAny(rest, " \t"); idx > 0 {
						rest = strings.TrimLeft(rest[idx:], " \t")
					}
				}
				if idx := strings.IndexAny(rest, " \t"); idx > 0 {
					rebuilt := strings.Join(remain, ",") + rest[idx:]
					if marker != "" {
						rebuilt = "@" + marker + " " + rebuilt
					}
					out.WriteString(rebuilt)
					out.WriteByte('\n')
					continue
				}
			}
		}
		out.WriteString(trimmed)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// writeKnownHostLocked 统一收口 known_hosts 的首次追加与原子替换写入（调用方须持有 sshKnownHostsMu）。
func writeKnownHostLocked(path, addr string, key ssh.PublicKey, replace bool) error {
	raw, rerr := store.ReadFile(filepath.Dir(path), filepath.Base(path))
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	var base []byte
	if replace {
		base = filterKnownHosts(raw, addr)
	} else {
		base, _ = repairKnownHosts(raw)
		if len(base) > 0 && base[len(base)-1] != '\n' {
			base = append(base, '\n')
		}
	}
	line := formatKnownHostLine(addr, key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return store.AtomicWrite(path, append(base, []byte(line+"\n")...))
}

func verifySSHHostKey(knownHostsPath, addr string, key ssh.PublicKey, trustUnknown, resetHostKey bool, expectedFP string, spec sshTargetSpec, state *sshHostKeyState) error {
	sshKnownHostsMu.Lock()
	defer sshKnownHostsMu.Unlock()

	fp := ssh.FingerprintSHA256(key)
	state.fingerprint = fp
	expected := strings.TrimSpace(expectedFP)
	retestErr := fmt.Errorf("重新信任主机指纹前，请先执行「%s」确认新的 SSH 主机指纹", spec.retestButtonLabel)

	if knownHostsPath == "" {
		if resetHostKey {
			if expected == "" {
				state.mismatch = true
				return retestErr
			}
			if fp != expected {
				state.mismatch = true
				return &sshHostKeyMismatchError{label: spec.label, Fingerprint: fp, ExpectedMismatch: true}
			}
			return nil
		}
		if trustUnknown {
			return nil
		}
		return spec.hostKeyUntrusted
	}

	err := checkKnownHost(knownHostsPath, addr, sshAddr(addr), key)
	if err == nil {
		if resetHostKey && expected != "" && fp != expected {
			state.mismatch = true
			state.oldFingerprint = fp
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: fp, OldFingerprint: fp, ExpectedMismatch: true}
		}
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		return fmt.Errorf("读取 %s known_hosts 失败", spec.label)
	}
	if len(keyErr.Want) > 0 {
		oldFP := ssh.FingerprintSHA256(keyErr.Want[0].Key)
		state.oldFingerprint = oldFP
		if !resetHostKey {
			state.mismatch = true
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: fp, OldFingerprint: oldFP}
		}
		if expected == "" {
			state.mismatch = true
			return retestErr
		}
		if fp != expected {
			state.mismatch = true
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: fp, OldFingerprint: oldFP, ExpectedMismatch: true}
		}
		state.pendingKey = key
		state.pendingReplace = true
		return nil
	}

	// Unknown host (TOFU)
	if resetHostKey {
		if expected == "" {
			state.mismatch = true
			return retestErr
		}
		if fp != expected {
			state.mismatch = true
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: fp, ExpectedMismatch: true}
		}
		state.pendingKey = key
		state.pendingReplace = true
		return nil
	}
	if !trustUnknown {
		return spec.hostKeyUntrusted
	}
	state.pendingKey = key
	state.pendingReplace = false
	return nil
}

func commitSSHHostKey(knownHostsPath, addr, expectedFP string, spec sshTargetSpec, state *sshHostKeyState) error {
	if state.pendingKey == nil || knownHostsPath == "" {
		return nil
	}
	sshKnownHostsMu.Lock()
	defer sshKnownHostsMu.Unlock()

	if !state.pendingReplace {
		// 并发 TOFU 二次校验，防止在握手间隙已登记其他指纹
		err := checkKnownHost(knownHostsPath, addr, sshAddr(addr), state.pendingKey)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return fmt.Errorf("读取 %s known_hosts 失败", spec.label)
		}
		if len(keyErr.Want) > 0 {
			state.mismatch = true
			state.oldFingerprint = ssh.FingerprintSHA256(keyErr.Want[0].Key)
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: state.fingerprint, OldFingerprint: state.oldFingerprint}
		}
	} else {
		// 显式重信任必须再次确认提交的指纹与期望一致
		if expected := strings.TrimSpace(expectedFP); expected == "" || ssh.FingerprintSHA256(state.pendingKey) != expected {
			state.mismatch = true
			return &sshHostKeyMismatchError{label: spec.label, Fingerprint: state.fingerprint, OldFingerprint: state.oldFingerprint, ExpectedMismatch: true}
		}
	}
	if err := writeKnownHostLocked(knownHostsPath, addr, state.pendingKey, state.pendingReplace); err != nil {
		return err
	}
	state.saved = true
	return nil
}

func sanitizeSSHText(s, password, privateKey string) string {
	redactSecret := func(v string) string {
		v = sshPEMRE.ReplaceAllString(v, "***")
		var pairs []string
		addPair := func(sec string) {
			if len(sec) < 4 {
				return
			}
			pairs = append(pairs,
				sec, "***",
				url.QueryEscape(sec), "***",
				url.PathEscape(sec), "***",
				strings.ReplaceAll(url.QueryEscape(sec), "+", "%20"), "***",
			)
		}
		if password != "" {
			addPair(password)
		}
		if key := strings.TrimSpace(privateKey); key != "" {
			addPair(key)
			for _, line := range strings.Split(key, "\n") {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(line, "-----") && len(line) >= 16 {
					addPair(line)
				}
			}
		}
		if len(pairs) == 0 {
			return v
		}
		return strings.NewReplacer(pairs...).Replace(v)
	}
	s = redactSecret(s)
	s = strings.Map(func(c rune) rune {
		if unicode.IsSpace(c) {
			return ' '
		}
		if unicode.IsControl(c) {
			return -1
		}
		return c
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return redactSecret(s)
}

func sanitizeSSHName(raw, password, privateKey string) string {
	v := sanitizeSSHText(raw, password, privateKey)
	switch strings.ToLower(v) {
	case "", "*", "-", "?", "(none)":
		return ""
	default:
		return v
	}
}

func normalizeSSHMAC(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", ":")
	hw, err := net.ParseMAC(s)
	if err != nil || len(hw) != 6 {
		return ""
	}
	canon := strings.ToLower(hw.String())
	if canon == "00:00:00:00:00:00" || canon == "ff:ff:ff:ff:ff:ff" {
		return ""
	}
	return canon
}

func normalizeSSHIP(raw string) string {
	s := clean(raw)
	if s == "" {
		return ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return ""
	}
	return addr.WithZone("").String()
}

func buildSSHAuthMethods(cfg sshRouterConfig, spec sshTargetSpec) ([]ssh.AuthMethod, error) {
	if effectiveSSHAuthMode(cfg.authMode, cfg.password, cfg.privateKey, cfg.keyPath, cfg.keySource) == sshAuthModePassword {
		if cfg.password == "" {
			return nil, fmt.Errorf("%s SSH 密码未配置", spec.label)
		}
		pw := cfg.password
		return []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
				if len(questions) == 0 {
					return nil, nil
				}
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}),
		}, nil
	}

	rawKey := cfg.privateKey
	if rawKey == "" {
		switch effectiveSSHKeySource(cfg.keySource, cfg.keyPath) {
		case sshKeySourceManaged:
			var err error
			rawKey, err = loadManagedSSHKey(cfg.secretsDir)
			if err != nil {
				return nil, err
			}
		case sshKeySourcePath:
			var err error
			rawKey, _, _, err = readAndValidateSSHKeyPath(cfg.keyPath)
			if err != nil {
				return nil, err
			}
		}
	}
	signer, _, err := ValidatePrivateKey(rawKey)
	if err != nil {
		return nil, err
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
}

func dialRouterSafe(ctx context.Context, host string, port int, dialTimeout time.Duration, spec sshTargetSpec, lookupFn func(context.Context, string, string) ([]netip.Addr, error), dialFn func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	h := strings.TrimSpace(host)
	portStr := strconv.Itoa(port)
	var ips []netip.Addr

	if ip, err := netip.ParseAddr(h); err == nil {
		if err := validateRouterIP(ip, spec.disallowedTarget); err != nil {
			return nil, err
		}
		ips = []netip.Addr{ip.Unmap()}
	} else {
		lower := strings.ToLower(strings.TrimSuffix(h, "."))
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
			return nil, fmt.Errorf("%w（禁止回环主机名 localhost）", spec.disallowedTarget)
		}
		if lookupFn == nil {
			lookupFn = net.DefaultResolver.LookupNetIP
		}
		resolved, err := lookupFn(ctx, "ip", h)
		if err != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("无法解析 %s SSH 主机地址", spec.label)
		}
		for _, ip := range resolved {
			if err := validateRouterIP(ip, spec.disallowedTarget); err != nil {
				return nil, err
			}
			ips = append(ips, ip.Unmap())
		}
	}

	if dialFn == nil {
		dialFn = (&net.Dialer{Timeout: dialTimeout}).DialContext
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialFn(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("无法连接 %s SSH（连接超时或端口未开放，请检查地址与端口）", spec.label)
}

func execRouterSSHCollect(ctx context.Context, params sshExecParams) ([]byte, sshHostKeyState, error) {
	var hkState sshHostKeyState
	cfg := params.cfg
	spec := params.spec
	if cfg.host == "" {
		return nil, hkState, fmt.Errorf("%s SSH 主机地址未配置", spec.label)
	}
	authMethods, err := buildSSHAuthMethods(cfg, spec)
	if err != nil {
		return nil, hkState, err
	}

	totalTimeout := sshTotalTimeout
	if params.timeout > 0 && params.timeout < totalTimeout {
		totalTimeout = params.timeout
	}
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	dialTimeout := sshDialTimeout
	if totalTimeout < dialTimeout {
		dialTimeout = totalTimeout
	}

	port := effectiveSSHPort(cfg.port, spec.defaultPort)
	user := effectiveSSHUsername(cfg.username, spec.defaultUser)
	addr := net.JoinHostPort(cfg.host, strconv.Itoa(port))

	var conn net.Conn
	if params.dialContext != nil {
		conn, err = params.dialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialRouterSafe(ctx, cfg.host, port, dialTimeout, spec, params.lookupNetIP, params.dialIP)
	}
	if err != nil {
		if errors.Is(err, spec.disallowedTarget) {
			return nil, hkState, err
		}
		return nil, hkState, fmt.Errorf("无法连接 %s SSH（连接超时或端口未开放，请检查地址与端口）", spec.label)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	sshCfg := &ssh.ClientConfig{
		User:              user,
		Auth:              authMethods,
		Timeout:           totalTimeout,
		HostKeyAlgorithms: sshHostAlgorithms(cfg.knownHostsPath, addr),
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return verifySSHHostKey(cfg.knownHostsPath, addr, key, params.trustUnknown, params.resetHostKey, params.expectedFP, spec, &hkState)
		},
	}

	cc, ch, rq, err := ssh.NewClientConn(conn, addr, sshCfg)
	if err != nil {
		var mismatchErr *sshHostKeyMismatchError
		if errors.As(err, &mismatchErr) {
			return nil, hkState, mismatchErr
		}
		if errors.Is(err, spec.hostKeyUntrusted) {
			return nil, hkState, spec.hostKeyUntrusted
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, fmt.Errorf("%s SSH 握手超时，请检查路由器负载或网络连通性", spec.label)
		}
		if strings.Contains(strings.ToLower(err.Error()), "unable to authenticate") {
			if effectiveSSHAuthMode(cfg.authMode, cfg.password, cfg.privateKey, cfg.keyPath, cfg.keySource) == sshAuthModeKey {
				return nil, hkState, errors.New(spec.keyAuthHint)
			}
			return nil, hkState, fmt.Errorf("%s SSH 用户名或密码错误", spec.label)
		}
		return nil, hkState, fmt.Errorf("%s SSH 握手或认证失败：%s", spec.label, sanitizeSSHText(err.Error(), cfg.password, cfg.privateKey))
	}
	client := ssh.NewClient(cc, ch, rq)
	defer client.Close()

	if err := commitSSHHostKey(cfg.knownHostsPath, addr, params.expectedFP, spec, &hkState); err != nil {
		return nil, hkState, err
	}

	sess, err := client.NewSession()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, fmt.Errorf("%s SSH 采样超时，请检查路由器负载或网络连通性", spec.label)
		}
		return nil, hkState, fmt.Errorf("创建 %s SSH 会话失败", spec.label)
	}
	defer sess.Close()

	out := &sshLimitedBuffer{limit: sshMaxOutputBytes, err: spec.outputLimit}
	sess.Stdout = out
	if err := sess.Run(params.collectCmd); err != nil {
		if errors.Is(err, spec.outputLimit) {
			return nil, hkState, spec.outputLimit
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, fmt.Errorf("%s SSH 采样超时，请检查路由器负载或网络连通性", spec.label)
		}
		return nil, hkState, fmt.Errorf("%s SSH 只读采样命令执行失败", spec.label)
	}
	return out.buf.Bytes(), hkState, nil
}
