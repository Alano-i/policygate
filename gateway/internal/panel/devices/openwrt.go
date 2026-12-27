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
	"sort"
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
	OpenWrtAuthModeKey      = "key"
	OpenWrtAuthModePassword = "password"

	OpenWrtKeySourcePasted  = "pasted"
	OpenWrtKeySourceManaged = "managed"
	OpenWrtKeySourcePath    = "path"

	DefaultOpenWrtPort = 22
	DefaultOpenWrtUser = "root"

	openwrtMaxKeyBytes    = 64 << 10
	openwrtMaxOutputBytes = 4 << 20
	openwrtTotalTimeout   = 8 * time.Second
	openwrtDialTimeout    = 4 * time.Second

	owrtMarkBegin   = "__PG_OWRT_BEGIN__"
	owrtMarkLeases  = "__PG_OWRT_LEASES__"
	owrtMarkARP     = "__PG_OWRT_ARP__"
	owrtMarkUCIDHCP = "__PG_OWRT_UCI_DHCP__"
	owrtMarkPresent = "__PG_OWRT_PRESENT__"
	owrtMarkEnd     = "__PG_OWRT_END__"
)

// openwrtCollectCmd 为编译期只读采集常量，严禁拼接任何用户输入。
const openwrtCollectCmd = "printf '__PG_OWRT_BEGIN__\\n__PG_OWRT_LEASES__\\n'\n" +
	"if [ -r /tmp/dhcp.leases ]; then printf '__PG_OWRT_PRESENT__\\n'; cat /tmp/dhcp.leases 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_OWRT_ARP__\\n'\n" +
	"if [ -r /proc/net/arp ]; then printf '__PG_OWRT_PRESENT__\\n'; cat /proc/net/arp 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_OWRT_UCI_DHCP__\\n'\n" +
	"if [ -r /etc/config/dhcp ]; then printf '__PG_OWRT_PRESENT__\\n'; cat /etc/config/dhcp 2>/dev/null || true; printf '\\n'; fi\n" +
	"printf '__PG_OWRT_END__\\n'"

var (
	openwrtKnownHostsMu        sync.Mutex
	openwrtUserRE              = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
	openwrtHostRE              = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	openwrtPEMRE               = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
	openwrtIPv4LinkLocalPrefix = netip.MustParsePrefix("169.254.0.0/16")
	openwrtAWSIPv6MetadataAddr = netip.MustParseAddr("fd00:ec2::254")
	errOpenWrtDisallowedTarget = errors.New("不允许将 OpenWrt SSH 目标设置为受限地址")
)

// NormalizeOpenWrtAuthMode 归一化 OpenWrt SSH 认证模式，仅接受 key / password。
func NormalizeOpenWrtAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case OpenWrtAuthModeKey:
		return OpenWrtAuthModeKey
	case OpenWrtAuthModePassword:
		return OpenWrtAuthModePassword
	default:
		return ""
	}
}

// NormalizeOpenWrtKeySource 归一化 SSH 私钥来源，仅接受 pasted / managed / path。
func NormalizeOpenWrtKeySource(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case OpenWrtKeySourcePasted:
		return OpenWrtKeySourcePasted
	case OpenWrtKeySourceManaged:
		return OpenWrtKeySourceManaged
	case OpenWrtKeySourcePath:
		return OpenWrtKeySourcePath
	default:
		return ""
	}
}

// OpenWrt 封装 OpenWrt / ImmortalWrt / iStoreOS 纯 Go SSH 只读设备同步配置。
type OpenWrt struct {
	Host           string
	Port           int
	Username       string
	AuthMode       string
	KeySource      string
	KeyPath        string
	PrivateKey     string `json:"-"`
	Password       string `json:"-"`
	SecretsDir     string `json:"-"`
	KnownHostsPath string `json:"-"`

	// DialContext 仅用于测试注入本机 mock SSH 拨号器；生产路径恒为 nil 并走安全拨号校验。
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error) `json:"-"`
	lookupNetIP func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dialIP      func(ctx context.Context, network, addr string) (net.Conn, error)
	timeout     time.Duration // 仅测试按需收窄超时；运行时封顶 8s
}

// OpenWrtProbeOptions 控制单次 SSH 探测的主机指纹信任策略。
type OpenWrtProbeOptions struct {
	TrustUnknown               bool
	ResetHostKey               bool
	ExpectedHostKeyFingerprint string
}

// OpenWrtProbeResult 汇总单次只读 SSH 采集结果与示例预览。
type OpenWrtProbeResult struct {
	Clients               map[string]M
	NamedCount            int
	SourcesPresent        M
	SampleDevices         []M
	HostKeySaved          bool
	HostKeyMismatch       bool
	HostKeyFingerprint    string
	OldHostKeyFingerprint string
}

type openwrtHostKeyMismatchError struct {
	Fingerprint      string
	OldFingerprint   string
	ExpectedMismatch bool
}

func (e *openwrtHostKeyMismatchError) Error() string {
	if e.ExpectedMismatch {
		if e.Fingerprint != "" && e.OldFingerprint != "" {
			return fmt.Sprintf("OpenWrt SSH 主机指纹与已确认的新指纹不一致（当前实际指纹 %s，原登记指纹 %s），已保留原信任记录，请重新核对后确认", e.Fingerprint, e.OldFingerprint)
		}
		if e.Fingerprint != "" {
			return fmt.Sprintf("OpenWrt SSH 主机指纹与已确认的新指纹不一致（当前实际指纹 %s），已保留原信任记录，请重新核对后确认", e.Fingerprint)
		}
		return "OpenWrt SSH 主机指纹与已确认的新指纹不一致，已保留原信任记录，请重新核对后确认"
	}
	if e.Fingerprint != "" && e.OldFingerprint != "" {
		return fmt.Sprintf("OpenWrt SSH 主机指纹已变更（新指纹 %s，原指纹 %s），若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试", e.Fingerprint, e.OldFingerprint)
	}
	if e.Fingerprint != "" {
		return fmt.Sprintf("OpenWrt SSH 主机指纹已变更（新指纹 %s），若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试", e.Fingerprint)
	}
	return "OpenWrt SSH 主机指纹已变更，若确认路由器已重刷固件，请勾选「重新信任主机指纹」后重试"
}

var errOpenWrtHostKeyUntrusted = errors.New("OpenWrt SSH 主机指纹尚未登记信任")
var errOpenWrtOutputLimit = errors.New("OpenWrt SSH 采集输出超过 4 MiB 上限")

type openwrtAddr string

func (a openwrtAddr) Network() string { return "tcp" }
func (a openwrtAddr) String() string  { return string(a) }

// EffectivePort 返回归一化端口（默认 22）。
func (u OpenWrt) EffectivePort() int {
	if u.Port >= 1 && u.Port <= 65535 {
		return u.Port
	}
	return DefaultOpenWrtPort
}

// EffectiveUsername 返回归一化 SSH 用户名（默认 root）。
func (u OpenWrt) EffectiveUsername() string {
	if u.Username != "" {
		return u.Username
	}
	return DefaultOpenWrtUser
}

// EffectiveAuthMode 返回实际生效的认证模式（默认推荐 key）。
func (u OpenWrt) EffectiveAuthMode() string {
	if m := NormalizeOpenWrtAuthMode(u.AuthMode); m != "" {
		return m
	}
	if u.Password != "" && u.PrivateKey == "" && u.KeyPath == "" && NormalizeOpenWrtKeySource(u.KeySource) == "" {
		return OpenWrtAuthModePassword
	}
	return OpenWrtAuthModeKey
}

// EffectiveKeySource 返回实际生效的私钥来源。
func (u OpenWrt) EffectiveKeySource() string {
	if s := NormalizeOpenWrtKeySource(u.KeySource); s != "" {
		return s
	}
	if strings.TrimSpace(u.KeyPath) != "" {
		return OpenWrtKeySourcePath
	}
	return OpenWrtKeySourcePasted
}

// Addr 返回 host:port 形式的拨号地址。
func (u OpenWrt) Addr() string {
	if u.Host == "" {
		return ""
	}
	return net.JoinHostPort(u.Host, strconv.Itoa(u.EffectivePort()))
}

// SameConfig 比较两份 OpenWrt 同步配置是否完全等价（用于并发同步竞态防护）。
func (u OpenWrt) SameConfig(other OpenWrt) bool {
	return u.Host == other.Host &&
		u.EffectivePort() == other.EffectivePort() &&
		u.EffectiveUsername() == other.EffectiveUsername() &&
		u.EffectiveAuthMode() == other.EffectiveAuthMode() &&
		u.EffectiveKeySource() == other.EffectiveKeySource() &&
		u.KeyPath == other.KeyPath &&
		u.PrivateKey == other.PrivateKey &&
		u.Password == other.Password
}

// validateOpenwrtIP 校验出站 SSH 目标 IP，拦截回环、未指定、组播、链路本地与云元数据地址。
func validateOpenwrtIP(ip netip.Addr) error {
	if !ip.IsValid() {
		return fmt.Errorf("%w（无效 IP 地址）", errOpenWrtDisallowedTarget)
	}
	if ip.Zone() != "" {
		return fmt.Errorf("%w（禁止带作用域的链路本地地址）", errOpenWrtDisallowedTarget)
	}
	ip = ip.Unmap()
	switch {
	case ip.IsLoopback():
		return fmt.Errorf("%w（禁止回环地址 127.0.0.0/8 或 ::1）", errOpenWrtDisallowedTarget)
	case ip.IsUnspecified():
		return fmt.Errorf("%w（禁止未指定地址 0.0.0.0 或 ::）", errOpenWrtDisallowedTarget)
	case ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsLinkLocalMulticast():
		return fmt.Errorf("%w（禁止组播地址）", errOpenWrtDisallowedTarget)
	case ip.IsLinkLocalUnicast() || openwrtIPv4LinkLocalPrefix.Contains(ip) || ip == openwrtAWSIPv6MetadataAddr:
		return fmt.Errorf("%w（禁止链路本地或云元数据地址）", errOpenWrtDisallowedTarget)
	}
	return nil
}

// ParseOpenWrtEndpoint 归一化并严格校验 OpenWrt SSH 目标地址、端口与用户名。
// 兼容 192.168.1.1、router.lan、[fd00::1]、192.168.1.1:2222、root@192.168.1.1:2222。
func ParseOpenWrtEndpoint(rawHost string, rawPort int, rawUser string) (string, int, string, error) {
	if rawPort < 0 || rawPort > 65535 {
		return "", 0, "", errors.New("SSH 端口必须在 1 到 65535 之间")
	}
	h := strings.TrimSpace(rawHost)
	u := strings.TrimSpace(rawUser)
	if h == "" {
		return "", 0, "", errors.New("OpenWrt 主机地址不能为空")
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/?# \t\r\n") || strings.IndexFunc(h, unicode.IsControl) >= 0 {
		return "", 0, "", errors.New("OpenWrt 主机地址格式无效（请填写 IP 或主机名，勿包含协议前缀或路径）")
	}
	if strings.IndexFunc(u, unicode.IsControl) >= 0 || strings.ContainsAny(u, " \t\r\n") {
		return "", 0, "", errors.New("OpenWrt SSH 用户名包含非法字符")
	}

	embeddedUser := ""
	if strings.Contains(h, "@") {
		parts := strings.Split(h, "@")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return "", 0, "", errors.New("OpenWrt 主机地址中的用户名格式无效")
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
				return "", 0, "", errors.New("OpenWrt IPv6 主机地址格式无效")
			}
			hostPart = addr.String()
		} else {
			hp, pp, err := net.SplitHostPort(h)
			if err != nil {
				return "", 0, "", errors.New("OpenWrt 主机或端口格式无效")
			}
			addr, err := netip.ParseAddr(hp)
			if err != nil || !addr.Is6() {
				return "", 0, "", errors.New("OpenWrt IPv6 主机地址格式无效")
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
			return "", 0, "", errors.New("OpenWrt IPv6 主机地址格式无效")
		}
		hostPart = addr.String()
	case strings.Contains(h, ":"):
		hp, pp, err := net.SplitHostPort(h)
		if err != nil {
			return "", 0, "", errors.New("OpenWrt 主机或端口格式无效")
		}
		p, err := strconv.Atoi(pp)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, "", errors.New("SSH 端口必须在 1 到 65535 之间")
		}
		hostPart = hp
		embeddedPort = p
	}

	if ip, err := netip.ParseAddr(hostPart); err == nil {
		if err := validateOpenwrtIP(ip); err != nil {
			return "", 0, "", err
		}
		hostPart = ip.Unmap().String()
	} else {
		hostPart = strings.TrimSuffix(hostPart, ".")
		if len(hostPart) == 0 || len(hostPart) > 253 || !openwrtHostRE.MatchString(hostPart) {
			return "", 0, "", errors.New("OpenWrt 主机地址必须为合法 IP 或主机名")
		}
		lower := strings.ToLower(hostPart)
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
			return "", 0, "", fmt.Errorf("%w（禁止回环主机名 localhost）", errOpenWrtDisallowedTarget)
		}
	}

	port := rawPort
	if embeddedPort > 0 {
		if rawPort > 0 && rawPort != DefaultOpenWrtPort && rawPort != embeddedPort {
			return "", 0, "", errors.New("SSH 端口参数与主机地址中的端口不一致")
		}
		port = embeddedPort
	}
	if port == 0 {
		port = DefaultOpenWrtPort
	}

	user := u
	if embeddedUser != "" {
		if u != "" && u != DefaultOpenWrtUser && u != embeddedUser {
			return "", 0, "", errors.New("SSH 用户名参数与主机地址中的用户名不一致")
		}
		user = embeddedUser
	}
	if user == "" {
		user = DefaultOpenWrtUser
	}
	if !openwrtUserRE.MatchString(user) {
		return "", 0, "", errors.New("OpenWrt SSH 用户名格式无效")
	}
	return hostPart, port, user, nil
}

// ValidatePrivateKey 严格校验 PEM/OpenSSH 无口令私钥，并返回签名器与 SHA256 公钥指纹。
func ValidatePrivateKey(raw string) (ssh.Signer, string, error) {
	if len(raw) > openwrtMaxKeyBytes {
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

// ValidOpenWrtKeyPath 校验私钥路径是否为无控制字符的规范绝对路径。
func ValidOpenWrtKeyPath(p string) bool {
	return p != "" && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\r\n\x00") && strings.IndexFunc(p, unicode.IsControl) < 0
}

func resolveOpenWrtComparePath(p string) string {
	cleaned := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved
	}
	if dirResolved, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		return filepath.Join(dirResolved, filepath.Base(cleaned))
	}
	return cleaned
}

// IsReservedOpenWrtKeyPath 判断给定私钥路径是否等价于系统托管粘贴密钥路径 SECRETS_DIR/openwrt_id。
func IsReservedOpenWrtKeyPath(keyPath, secretsDir string) bool {
	if strings.TrimSpace(keyPath) == "" || strings.TrimSpace(secretsDir) == "" {
		return false
	}
	cleanKey := filepath.Clean(strings.TrimSpace(keyPath))
	reserved := filepath.Clean(filepath.Join(secretsDir, "openwrt_id"))
	if cleanKey == reserved {
		return true
	}
	if resolveOpenWrtComparePath(cleanKey) == resolveOpenWrtComparePath(reserved) {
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
	raw, err := io.ReadAll(io.LimitReader(f, openwrtMaxKeyBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > openwrtMaxKeyBytes {
		return "", errors.New("SSH 私钥文件过大（超过 64 KiB）")
	}
	return string(raw), nil
}

// LoadManagedOpenWrtKey 读取面板托管 SSH 私钥（SECRETS_DIR/ssh/id_ed25519）。
func LoadManagedOpenWrtKey(secretsDir string) (string, error) {
	raw, err := readStoreKeyLimited(secretsDir, "ssh/id_ed25519")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("尚未生成面板托管 SSH 密钥，请先在面板中一键生成托管 SSH 密钥")
		}
		return "", errors.New("无法读取面板托管 SSH 密钥")
	}
	return raw, nil
}

// ReadAndValidateOpenWrtKeyPath 拒绝符号链接与非常规文件并读取校验指定路径私钥。
func ReadAndValidateOpenWrtKeyPath(p string) (string, ssh.Signer, string, error) {
	if !ValidOpenWrtKeyPath(p) {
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

// LoadOpenWrt 从 openwrt.env（或无文件时从 OPENWRT_* 环境变量回退）加载 OpenWrt 同步配置。
func LoadOpenWrt(envPath, secretsDir string) OpenWrt {
	e := config.ReadEnv(envPath)
	envFallback := false
	// Never pair an inherited password/key with a different destination.
	if _, err := os.Lstat(envPath); len(e) == 0 && os.IsNotExist(err) {
		envFallback = true
		for _, k := range []string{
			"OPENWRT_HOST", "OPENWRT_PORT", "OPENWRT_USERNAME", "OPENWRT_AUTH_MODE",
			"OPENWRT_PASSWORD", "OPENWRT_KEY_SOURCE", "OPENWRT_KEY_PATH", "OPENWRT_PRIVATE_KEY",
		} {
			e[k] = strings.TrimSpace(os.Getenv(k))
		}
	}

	keyDir := secretsDir
	if keyDir == "" && envPath != "" {
		keyDir = filepath.Dir(envPath)
	}
	knownHosts := ""
	if keyDir != "" {
		knownHosts = filepath.Join(keyDir, "openwrt_known_hosts")
	}

	rawPort := 0
	portValid := true
	if ps := strings.TrimSpace(e["OPENWRT_PORT"]); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n >= 1 && n <= 65535 {
			rawPort = n
		} else {
			portValid = false
		}
	}

	host, port, user := "", DefaultOpenWrtPort, DefaultOpenWrtUser
	if rawHost := strings.TrimSpace(e["OPENWRT_HOST"]); rawHost != "" && portValid {
		if h, p, usr, err := ParseOpenWrtEndpoint(rawHost, rawPort, e["OPENWRT_USERNAME"]); err == nil {
			host, port, user = h, p, usr
		}
	} else {
		if rawPort > 0 {
			port = rawPort
		}
		if usr := strings.TrimSpace(e["OPENWRT_USERNAME"]); usr != "" && openwrtUserRE.MatchString(usr) {
			user = usr
		}
	}

	mode := NormalizeOpenWrtAuthMode(e["OPENWRT_AUTH_MODE"])
	keySource := NormalizeOpenWrtKeySource(e["OPENWRT_KEY_SOURCE"])
	keyPath := strings.TrimSpace(e["OPENWRT_KEY_PATH"])
	password := e["OPENWRT_PASSWORD"]

	ow := OpenWrt{
		Host:           host,
		Port:           port,
		Username:       user,
		AuthMode:       mode,
		KeySource:      keySource,
		KeyPath:        keyPath,
		Password:       password,
		SecretsDir:     keyDir,
		KnownHostsPath: knownHosts,
	}

	if ow.EffectiveAuthMode() == OpenWrtAuthModeKey {
		switch ow.EffectiveKeySource() {
		case OpenWrtKeySourcePasted:
			if envFallback {
				if envKey := os.Getenv("OPENWRT_PRIVATE_KEY"); strings.TrimSpace(envKey) != "" {
					ow.PrivateKey = envKey
				}
			} else if raw, err := readStoreKeyLimited(keyDir, "openwrt_id"); err == nil {
				ow.PrivateKey = raw
			}
		case OpenWrtKeySourceManaged:
			if raw, err := readStoreKeyLimited(keyDir, "ssh/id_ed25519"); err == nil {
				ow.PrivateKey = raw
			}
		case OpenWrtKeySourcePath:
			if raw, _, _, err := ReadAndValidateOpenWrtKeyPath(keyPath); err == nil {
				ow.PrivateKey = raw
			}
		}
	}

	return ow
}

// Configured 返回当前 OpenWrt 配置是否完整且可用于 SSH 只读同步。
func (u OpenWrt) Configured() bool {
	if u.Host == "" || u.EffectivePort() < 1 || u.EffectivePort() > 65535 || !openwrtUserRE.MatchString(u.EffectiveUsername()) {
		return false
	}
	if u.EffectiveAuthMode() == OpenWrtAuthModePassword {
		return u.Password != ""
	}
	if u.EffectiveKeySource() == OpenWrtKeySourcePath {
		if !ValidOpenWrtKeyPath(u.KeyPath) {
			return false
		}
		if u.PrivateKey != "" {
			_, _, err := ValidatePrivateKey(u.PrivateKey)
			return err == nil
		}
		_, _, _, err := ReadAndValidateOpenWrtKeyPath(u.KeyPath)
		return err == nil
	}
	if strings.TrimSpace(u.PrivateKey) == "" {
		return false
	}
	_, _, err := ValidatePrivateKey(u.PrivateKey)
	return err == nil
}

// KeyFingerprint 返回当前有效私钥的公钥 SHA256 指纹（脱敏展示）。
func (u OpenWrt) KeyFingerprint() string {
	if u.EffectiveAuthMode() != OpenWrtAuthModeKey || strings.TrimSpace(u.PrivateKey) == "" {
		return ""
	}
	_, fp, err := ValidatePrivateKey(u.PrivateKey)
	if err != nil {
		return ""
	}
	return fp
}

// HostKeyStatus 查询 openwrt_known_hosts 中当前主机的信任状态与指纹。
func (u OpenWrt) HostKeyStatus() (bool, string) {
	addr := u.Addr()
	if addr == "" || u.KnownHostsPath == "" {
		return false, ""
	}
	openwrtKnownHostsMu.Lock()
	defer openwrtKnownHostsMu.Unlock()
	placeholder, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		return false, ""
	}
	var mismatch *knownhosts.KeyError
	err = checkOpenWrtKnownHost(u.KnownHostsPath, addr, openwrtAddr(addr), placeholder)
	if err == nil {
		return true, ssh.FingerprintSHA256(placeholder)
	}
	if errors.As(err, &mismatch) && len(mismatch.Want) > 0 {
		return true, ssh.FingerprintSHA256(mismatch.Want[0].Key)
	}
	return false, ""
}

// encodeOpenWrtKnownHostAddr 统一编码 openwrt_known_hosts 的主机字段。
// x/crypto/ssh/knownhosts.New 对 '[' 开头的条目强制要求 ':port'，因此 IPv6 即使使用默认 22 端口
// 也必须显式写出 [IPv6]:22，避免 knownhosts.Line 写出裸 [IPv6] 导致整库解析失败。
func encodeOpenWrtKnownHostAddr(address string) string {
	s := strings.TrimSpace(address)
	if s == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
		port = strconv.Itoa(DefaultOpenWrtPort)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]:" + port
	}
	if port != strconv.Itoa(DefaultOpenWrtPort) {
		return "[" + host + "]:" + port
	}
	return host
}

func formatOpenWrtKnownHostLine(addr string, key ssh.PublicKey) string {
	return encodeOpenWrtKnownHostAddr(addr) + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// repairOpenWrtKnownHosts 仅修复历史遗留的裸 [IPv6]（无端口方括号 IPv6）条目为 [IPv6]:22，
// 严格保留所有其他已知主机记录与注释，绝不清空信任库。
func repairOpenWrtKnownHosts(raw []byte) ([]byte, bool) {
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

// RemoveOpenWrtKnownHost 从 openwrt_known_hosts 中移除指定目标地址的旧指纹记录。
func RemoveOpenWrtKnownHost(knownHostsPath, addr string) error {
	if knownHostsPath == "" || addr == "" {
		return nil
	}
	openwrtKnownHostsMu.Lock()
	defer openwrtKnownHostsMu.Unlock()
	raw, err := store.ReadFile(filepath.Dir(knownHostsPath), filepath.Base(knownHostsPath))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	kept := filterOpenWrtKnownHosts(raw, addr)
	if len(kept) == 0 {
		if err := os.Remove(knownHostsPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return store.AtomicWrite(knownHostsPath, kept)
}

func checkOpenWrtKnownHost(path, addr string, remote net.Addr, key ssh.PublicKey) error {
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
	if repaired, changed := repairOpenWrtKnownHosts(raw); changed {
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

func (u OpenWrt) hostAlgorithms(addr string) []string {
	if u.KnownHostsPath == "" {
		return nil
	}
	openwrtKnownHostsMu.Lock()
	defer openwrtKnownHostsMu.Unlock()
	placeholder, err := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	if err != nil {
		return nil
	}
	var mismatch *knownhosts.KeyError
	if !errors.As(checkOpenWrtKnownHost(u.KnownHostsPath, addr, openwrtAddr(addr), placeholder), &mismatch) || len(mismatch.Want) == 0 {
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

func filterOpenWrtKnownHosts(raw []byte, addr string) []byte {
	repaired, _ := repairOpenWrtKnownHosts(raw)
	targetCanon := encodeOpenWrtKnownHostAddr(addr)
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
				canon := encodeOpenWrtKnownHostAddr(h)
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

// writeOpenWrtKnownHostLocked 统一收口 openwrt_known_hosts 的首次追加与原子替换写入（调用方须持有 openwrtKnownHostsMu）。
func writeOpenWrtKnownHostLocked(path, addr string, key ssh.PublicKey, replace bool) error {
	raw, rerr := store.ReadFile(filepath.Dir(path), filepath.Base(path))
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return rerr
	}
	var base []byte
	if replace {
		base = filterOpenWrtKnownHosts(raw, addr)
	} else {
		base, _ = repairOpenWrtKnownHosts(raw)
		if len(base) > 0 && base[len(base)-1] != '\n' {
			base = append(base, '\n')
		}
	}
	line := formatOpenWrtKnownHostLine(addr, key)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return store.AtomicWrite(path, append(base, []byte(line+"\n")...))
}

type openwrtHostKeyState struct {
	saved          bool
	mismatch       bool
	fingerprint    string
	oldFingerprint string
	pendingKey     ssh.PublicKey
	pendingReplace bool
}

func (u OpenWrt) verifyHostKey(addr string, key ssh.PublicKey, opts OpenWrtProbeOptions, state *openwrtHostKeyState) error {
	openwrtKnownHostsMu.Lock()
	defer openwrtKnownHostsMu.Unlock()

	fp := ssh.FingerprintSHA256(key)
	state.fingerprint = fp
	expected := strings.TrimSpace(opts.ExpectedHostKeyFingerprint)

	if u.KnownHostsPath == "" {
		if opts.ResetHostKey {
			if expected == "" {
				state.mismatch = true
				return errors.New("重新信任主机指纹前，请先执行「测试 OpenWrt」确认新的 SSH 主机指纹")
			}
			if fp != expected {
				state.mismatch = true
				return &openwrtHostKeyMismatchError{Fingerprint: fp, ExpectedMismatch: true}
			}
			return nil
		}
		if opts.TrustUnknown {
			return nil
		}
		return errOpenWrtHostKeyUntrusted
	}

	err := checkOpenWrtKnownHost(u.KnownHostsPath, addr, openwrtAddr(addr), key)
	if err == nil {
		if opts.ResetHostKey && expected != "" && fp != expected {
			state.mismatch = true
			state.oldFingerprint = fp
			return &openwrtHostKeyMismatchError{Fingerprint: fp, OldFingerprint: fp, ExpectedMismatch: true}
		}
		return nil
	}
	var keyErr *knownhosts.KeyError
	if !errors.As(err, &keyErr) {
		return fmt.Errorf("读取 OpenWrt known_hosts 失败")
	}
	if len(keyErr.Want) > 0 {
		oldFP := ssh.FingerprintSHA256(keyErr.Want[0].Key)
		state.oldFingerprint = oldFP
		if !opts.ResetHostKey {
			state.mismatch = true
			return &openwrtHostKeyMismatchError{Fingerprint: fp, OldFingerprint: oldFP}
		}
		if expected == "" {
			state.mismatch = true
			return errors.New("重新信任主机指纹前，请先执行「测试 OpenWrt」确认新的 SSH 主机指纹")
		}
		if fp != expected {
			state.mismatch = true
			return &openwrtHostKeyMismatchError{Fingerprint: fp, OldFingerprint: oldFP, ExpectedMismatch: true}
		}
		state.pendingKey = key
		state.pendingReplace = true
		return nil
	}

	// Unknown host (TOFU)
	if opts.ResetHostKey {
		if expected == "" {
			state.mismatch = true
			return errors.New("重新信任主机指纹前，请先执行「测试 OpenWrt」确认新的 SSH 主机指纹")
		}
		if fp != expected {
			state.mismatch = true
			return &openwrtHostKeyMismatchError{Fingerprint: fp, ExpectedMismatch: true}
		}
		state.pendingKey = key
		state.pendingReplace = true
		return nil
	}
	if !opts.TrustUnknown {
		return errOpenWrtHostKeyUntrusted
	}
	state.pendingKey = key
	state.pendingReplace = false
	return nil
}

func (u OpenWrt) commitHostKey(addr string, opts OpenWrtProbeOptions, state *openwrtHostKeyState) error {
	if state.pendingKey == nil || u.KnownHostsPath == "" {
		return nil
	}
	openwrtKnownHostsMu.Lock()
	defer openwrtKnownHostsMu.Unlock()

	if !state.pendingReplace {
		// 并发 TOFU 二次校验，防止在握手间隙已登记其他指纹
		err := checkOpenWrtKnownHost(u.KnownHostsPath, addr, openwrtAddr(addr), state.pendingKey)
		if err == nil {
			return nil
		}
		var keyErr *knownhosts.KeyError
		if !errors.As(err, &keyErr) {
			return fmt.Errorf("读取 OpenWrt known_hosts 失败")
		}
		if len(keyErr.Want) > 0 {
			state.mismatch = true
			state.oldFingerprint = ssh.FingerprintSHA256(keyErr.Want[0].Key)
			return &openwrtHostKeyMismatchError{Fingerprint: state.fingerprint, OldFingerprint: state.oldFingerprint}
		}
	} else {
		// 显式重信任必须再次确认提交的指纹与期望一致
		if expected := strings.TrimSpace(opts.ExpectedHostKeyFingerprint); expected == "" || ssh.FingerprintSHA256(state.pendingKey) != expected {
			state.mismatch = true
			return &openwrtHostKeyMismatchError{Fingerprint: state.fingerprint, OldFingerprint: state.oldFingerprint, ExpectedMismatch: true}
		}
	}
	if err := writeOpenWrtKnownHostLocked(u.KnownHostsPath, addr, state.pendingKey, state.pendingReplace); err != nil {
		return err
	}
	state.saved = true
	return nil
}

func (u OpenWrt) text(s string) string {
	redactSecret := func(v string) string {
		v = openwrtPEMRE.ReplaceAllString(v, "***")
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
		if u.Password != "" {
			addPair(u.Password)
		}
		if key := strings.TrimSpace(u.PrivateKey); key != "" {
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

func (u OpenWrt) sanitizeName(raw string) string {
	v := u.text(raw)
	switch strings.ToLower(v) {
	case "", "*", "-", "?", "(none)":
		return ""
	default:
		return v
	}
}

func normalizeOpenWrtMAC(raw string) string {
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

func normalizeOpenWrtIP(raw string) string {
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

type openwrtLimitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *openwrtLimitedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.limit {
		return 0, errOpenWrtOutputLimit
	}
	return b.buf.Write(p)
}

func (u OpenWrt) effectiveTimeout() time.Duration {
	if u.timeout > 0 && u.timeout < openwrtTotalTimeout {
		return u.timeout
	}
	return openwrtTotalTimeout
}

func (u OpenWrt) buildAuthMethods() ([]ssh.AuthMethod, error) {
	if u.EffectiveAuthMode() == OpenWrtAuthModePassword {
		if u.Password == "" {
			return nil, errors.New("OpenWrt SSH 密码未配置")
		}
		pw := u.Password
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

	rawKey := u.PrivateKey
	if rawKey == "" {
		switch u.EffectiveKeySource() {
		case OpenWrtKeySourceManaged:
			var err error
			rawKey, err = LoadManagedOpenWrtKey(u.SecretsDir)
			if err != nil {
				return nil, err
			}
		case OpenWrtKeySourcePath:
			var err error
			rawKey, _, _, err = ReadAndValidateOpenWrtKeyPath(u.KeyPath)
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

func (u OpenWrt) dialSafe(ctx context.Context, dialTimeout time.Duration) (net.Conn, error) {
	host := strings.TrimSpace(u.Host)
	portStr := strconv.Itoa(u.EffectivePort())
	var ips []netip.Addr

	if ip, err := netip.ParseAddr(host); err == nil {
		if err := validateOpenwrtIP(ip); err != nil {
			return nil, err
		}
		ips = []netip.Addr{ip.Unmap()}
	} else {
		lower := strings.ToLower(strings.TrimSuffix(host, "."))
		if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
			return nil, fmt.Errorf("%w（禁止回环主机名 localhost）", errOpenWrtDisallowedTarget)
		}
		lookup := u.lookupNetIP
		if lookup == nil {
			lookup = net.DefaultResolver.LookupNetIP
		}
		resolved, err := lookup(ctx, "ip", host)
		if err != nil || len(resolved) == 0 {
			return nil, errors.New("无法解析 OpenWrt SSH 主机地址")
		}
		for _, ip := range resolved {
			if err := validateOpenwrtIP(ip); err != nil {
				return nil, err
			}
			ips = append(ips, ip.Unmap())
		}
	}

	dialFn := u.dialIP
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
	return nil, errors.New("无法连接 OpenWrt SSH（连接超时或端口未开放，请检查地址与端口）")
}

func (u OpenWrt) execCollect(ctx context.Context, opts OpenWrtProbeOptions) ([]byte, openwrtHostKeyState, error) {
	var hkState openwrtHostKeyState
	if u.Host == "" {
		return nil, hkState, errors.New("OpenWrt SSH 主机地址未配置")
	}
	authMethods, err := u.buildAuthMethods()
	if err != nil {
		return nil, hkState, err
	}

	totalTimeout := u.effectiveTimeout()
	ctx, cancel := context.WithTimeout(ctx, totalTimeout)
	defer cancel()

	dialTimeout := openwrtDialTimeout
	if totalTimeout < dialTimeout {
		dialTimeout = totalTimeout
	}

	addr := u.Addr()
	var conn net.Conn
	if u.DialContext != nil {
		conn, err = u.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = u.dialSafe(ctx, dialTimeout)
	}
	if err != nil {
		if errors.Is(err, errOpenWrtDisallowedTarget) {
			return nil, hkState, err
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, errors.New("无法连接 OpenWrt SSH（连接超时或端口未开放，请检查地址与端口）")
		}
		return nil, hkState, errors.New("无法连接 OpenWrt SSH（连接超时或端口未开放，请检查地址与端口）")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	cfg := &ssh.ClientConfig{
		User:              u.EffectiveUsername(),
		Auth:              authMethods,
		Timeout:           totalTimeout,
		HostKeyAlgorithms: u.hostAlgorithms(addr),
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return u.verifyHostKey(addr, key, opts, &hkState)
		},
	}

	cc, ch, rq, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		var mismatchErr *openwrtHostKeyMismatchError
		if errors.As(err, &mismatchErr) {
			return nil, hkState, mismatchErr
		}
		if errors.Is(err, errOpenWrtHostKeyUntrusted) {
			return nil, hkState, errOpenWrtHostKeyUntrusted
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, errors.New("OpenWrt SSH 握手超时，请检查路由器负载或网络连通性")
		}
		if strings.Contains(strings.ToLower(err.Error()), "unable to authenticate") {
			if u.EffectiveAuthMode() == OpenWrtAuthModeKey {
				return nil, hkState, errors.New("OpenWrt SSH 私钥认证失败，请确认公钥已写入 /etc/dropbear/authorized_keys 或 ~/.ssh/authorized_keys")
			}
			return nil, hkState, errors.New("OpenWrt SSH 用户名或密码错误")
		}
		return nil, hkState, errors.New("OpenWrt SSH 握手或认证失败：" + u.text(err.Error()))
	}
	client := ssh.NewClient(cc, ch, rq)
	defer client.Close()

	if err := u.commitHostKey(addr, opts, &hkState); err != nil {
		return nil, hkState, err
	}

	sess, err := client.NewSession()
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, errors.New("OpenWrt SSH 采样超时，请检查路由器负载或网络连通性")
		}
		return nil, hkState, errors.New("创建 OpenWrt SSH 会话失败")
	}
	defer sess.Close()

	out := &openwrtLimitedBuffer{limit: openwrtMaxOutputBytes}
	sess.Stdout = out
	if err := sess.Run(openwrtCollectCmd); err != nil {
		if errors.Is(err, errOpenWrtOutputLimit) {
			return nil, hkState, errOpenWrtOutputLimit
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, hkState, errors.New("OpenWrt SSH 采样超时，请检查路由器负载或网络连通性")
		}
		return nil, hkState, errors.New("OpenWrt SSH 只读采样命令执行失败")
	}
	return out.buf.Bytes(), hkState, nil
}

// Probe 执行单次只读 SSH 采集并返回设备映射、源命中统计及最多 5 条示例预览。
func (u OpenWrt) Probe(ctx context.Context, opts OpenWrtProbeOptions) (OpenWrtProbeResult, error) {
	raw, hkState, err := u.execCollect(ctx, opts)
	res := OpenWrtProbeResult{
		Clients:               map[string]M{},
		SourcesPresent:        M{"dhcp_leases": false, "arp": false, "uci_dhcp": false},
		SampleDevices:         []M{},
		HostKeySaved:          hkState.saved,
		HostKeyMismatch:       hkState.mismatch,
		HostKeyFingerprint:    hkState.fingerprint,
		OldHostKeyFingerprint: hkState.oldFingerprint,
	}
	if err != nil {
		return res, err
	}
	clients, sources, err := u.parseCollectOutput(string(raw))
	if err != nil {
		return res, err
	}
	res.Clients = clients
	res.SourcesPresent = sources
	res.NamedCount, res.SampleDevices = summarizeOpenWrtClients(clients)
	return res, nil
}

// Clients 供定时同步与手动刷新调用：允许首次 TOFU 登记，但严禁自动覆写已变更的主机指纹。
func (u OpenWrt) Clients(ctx context.Context) (map[string]M, error) {
	res, err := u.Probe(ctx, OpenWrtProbeOptions{TrustUnknown: true})
	if err != nil {
		return nil, err
	}
	return res.Clients, nil
}

func splitOpenWrtSection(body string) (leasesRaw, arpRaw, uciRaw string, hasLeases, hasARP, hasUCI bool, err error) {
	normalized := strings.ReplaceAll(body, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	findMarker := func(start int, mark string) int {
		for i := start; i < len(lines); i++ {
			if lines[i] == mark {
				return i
			}
		}
		return -1
	}

	iBegin := findMarker(0, owrtMarkBegin)
	if iBegin < 0 {
		return "", "", "", false, false, false, errors.New("OpenWrt SSH 采样输出不完整（缺少起始标记）")
	}
	iLeases := findMarker(iBegin+1, owrtMarkLeases)
	if iLeases < 0 {
		return "", "", "", false, false, false, errors.New("OpenWrt SSH 采样输出不完整（缺少租约段标记）")
	}
	iARP := findMarker(iLeases+1, owrtMarkARP)
	if iARP < 0 {
		return "", "", "", false, false, false, errors.New("OpenWrt SSH 采样输出不完整（缺少 ARP 段标记）")
	}
	iUCI := findMarker(iARP+1, owrtMarkUCIDHCP)
	if iUCI < 0 {
		return "", "", "", false, false, false, errors.New("OpenWrt SSH 采样输出不完整（缺少 UCI 段标记）")
	}
	iEnd := findMarker(iUCI+1, owrtMarkEnd)
	if iEnd < 0 {
		return "", "", "", false, false, false, errors.New("OpenWrt SSH 采样输出不完整（连接可能被截断）")
	}

	extract := func(sec []string) (string, bool) {
		if len(sec) == 0 || sec[0] != owrtMarkPresent {
			return "", false
		}
		return strings.Join(sec[1:], "\n"), true
	}

	leasesRaw, hasLeases = extract(lines[iLeases+1 : iARP])
	arpRaw, hasARP = extract(lines[iARP+1 : iUCI])
	uciRaw, hasUCI = extract(lines[iUCI+1 : iEnd])
	return leasesRaw, arpRaw, uciRaw, hasLeases, hasARP, hasUCI, nil
}

func (u OpenWrt) parseCollectOutput(raw string) (map[string]M, M, error) {
	leasesRaw, arpRaw, uciRaw, hasLeases, hasARP, hasUCI, err := splitOpenWrtSection(raw)
	if err != nil {
		return nil, nil, err
	}
	sources := M{
		"dhcp_leases": hasLeases,
		"arp":         hasARP,
		"uci_dhcp":    hasUCI,
	}
	if !hasLeases && !hasARP && !hasUCI {
		return nil, sources, errors.New("OpenWrt 未找到可读的设备数据源（/tmp/dhcp.leases、/proc/net/arp、/etc/config/dhcp 均不可读）")
	}

	staticByMAC := map[string]string{}
	staticByIP := map[string]uciHostEntry{}
	if hasUCI {
		staticByMAC, staticByIP = u.parseUCIDHCP(uciRaw)
	}

	clients := map[string]M{}

	// 1. /tmp/dhcp.leases 动态租约
	if hasLeases {
		for _, line := range strings.Split(leasesRaw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			exp, err := strconv.ParseInt(fields[0], 10, 64)
			if err != nil || exp < 0 {
				continue
			}
			mac := normalizeOpenWrtMAC(fields[1])
			ip := normalizeOpenWrtIP(fields[2])
			if ip == "" {
				continue
			}
			hostname := u.sanitizeName(fields[3])
			name := hostname
			if mac != "" {
				if sn := staticByMAC[mac]; sn != "" {
					name = sn
				}
			}
			if name == "" && hostname == "" && mac == "" {
				continue
			}
			entry := clients[ip]
			if entry == nil {
				entry = M{
					"source":   "openwrt-dhcp-lease",
					"name":     name,
					"hostname": hostname,
					"mac":      mac,
					"online":   false,
				}
				clients[ip] = entry
			} else {
				entry["mac"] = api.Or(api.S(entry, "mac"), mac)
				entry["hostname"] = api.Or(api.S(entry, "hostname"), hostname)
				if m := api.S(entry, "mac"); m != "" && staticByMAC[m] != "" {
					entry["name"] = staticByMAC[m]
				} else {
					entry["name"] = api.Or(api.S(entry, "name"), name)
				}
			}
		}
	}

	// 2. /proc/net/arp 内核 ARP 表（补齐静态 IP、接口与在线标记）
	if hasARP {
		for _, line := range strings.Split(arpRaw, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(strings.ToLower(line), "ip address") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			ip := normalizeOpenWrtIP(fields[0])
			if ip == "" {
				continue
			}
			flags, err := strconv.ParseUint(fields[2], 0, 32)
			if err != nil || (flags&0x2) == 0 {
				continue
			}
			mac := normalizeOpenWrtMAC(fields[3])
			if mac == "" {
				continue
			}
			iface := u.sanitizeName(fields[5])
			entry := clients[ip]
			if entry != nil {
				entry["mac"] = api.Or(api.S(entry, "mac"), mac)
				if iface != "" {
					entry["network"] = api.Or(api.S(entry, "network"), iface)
				}
				entry["online"] = true
				if m := api.S(entry, "mac"); m != "" && staticByMAC[m] != "" {
					entry["name"] = staticByMAC[m]
				}
			} else {
				entry = M{
					"source":   "openwrt-arp",
					"name":     staticByMAC[mac],
					"hostname": "",
					"mac":      mac,
					"online":   true,
				}
				if iface != "" {
					entry["network"] = iface
				}
				clients[ip] = entry
			}
		}
	}

	// 3. /etc/config/dhcp UCI config host 静态主机名（最高优先级）
	for ip, sh := range staticByIP {
		if sh.name == "" && sh.mac == "" {
			continue
		}
		entry := clients[ip]
		if entry != nil {
			if sh.name != "" {
				entry["name"] = sh.name
				if api.S(entry, "hostname") == "" {
					entry["hostname"] = sh.name
				}
			}
			if sh.mac != "" {
				entry["mac"] = api.Or(api.S(entry, "mac"), sh.mac)
			}
		} else {
			clients[ip] = M{
				"source":   "openwrt-uci-host",
				"name":     sh.name,
				"hostname": sh.name,
				"mac":      sh.mac,
				"online":   false,
			}
		}
	}

	return clients, sources, nil
}

type uciHostEntry struct {
	name string
	mac  string
}

func tokenizeUCILine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	hasToken := false

	flush := func() {
		if hasToken {
			tokens = append(tokens, cur.String())
			cur.Reset()
			hasToken = false
		}
	}

	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < len(line) {
				next := line[i+1]
				if next == '"' || next == '\\' {
					cur.WriteByte(next)
					i++
					continue
				}
			}
			if c == '"' {
				inDouble = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '#':
			flush()
			return tokens
		case ' ', '\t', '\r':
			flush()
		case '\'':
			inSingle = true
			hasToken = true
		case '"':
			inDouble = true
			hasToken = true
		default:
			cur.WriteByte(c)
			hasToken = true
		}
	}
	flush()
	return tokens
}

func (u OpenWrt) parseUCIDHCP(raw string) (map[string]string, map[string]uciHostEntry) {
	byMAC := map[string]string{}
	byIP := map[string]uciHostEntry{}

	inHost := false
	var curName, curIP string
	var curMACs []string

	flush := func() {
		if !inHost {
			return
		}
		if curName != "" {
			for _, m := range curMACs {
				byMAC[m] = curName
			}
		}
		if curIP != "" {
			firstMAC := ""
			if len(curMACs) > 0 {
				firstMAC = curMACs[0]
			}
			if curName != "" || firstMAC != "" {
				prev := byIP[curIP]
				if curName != "" {
					prev.name = curName
				}
				if firstMAC != "" && prev.mac == "" {
					prev.mac = firstMAC
				}
				byIP[curIP] = prev
			}
		}
	}

	for _, line := range strings.Split(raw, "\n") {
		toks := tokenizeUCILine(line)
		if len(toks) < 2 {
			continue
		}
		switch toks[0] {
		case "config":
			flush()
			inHost = toks[1] == "host"
			curName = ""
			curIP = ""
			curMACs = nil
		case "option", "list":
			if !inHost || len(toks) < 3 {
				continue
			}
			switch toks[1] {
			case "name":
				if v := u.sanitizeName(toks[2]); v != "" {
					curName = v
				}
			case "ip":
				if ip := normalizeOpenWrtIP(toks[2]); ip != "" {
					curIP = ip
				}
			case "mac":
				joined := strings.Join(toks[2:], " ")
				for _, part := range strings.FieldsFunc(joined, func(r rune) bool {
					return unicode.IsSpace(r) || r == ','
				}) {
					if m := normalizeOpenWrtMAC(part); m != "" && !slices.Contains(curMACs, m) {
						curMACs = append(curMACs, m)
					}
				}
			}
		}
	}
	flush()
	return byMAC, byIP
}

func summarizeOpenWrtClients(clients map[string]M) (int, []M) {
	type item struct {
		ip     string
		name   string
		mac    string
		online bool
		source string
		rank   int
	}
	list := make([]item, 0, len(clients))
	namedCount := 0
	for ip, c := range clients {
		name := api.Or(api.S(c, "name"), api.S(c, "hostname"))
		online := c["online"] == true
		if name != "" {
			namedCount++
		}
		rank := 3
		switch {
		case name != "" && online:
			rank = 0
		case name != "" && !online:
			rank = 1
		case name == "" && online:
			rank = 2
		}
		list = append(list, item{
			ip:     ip,
			name:   name,
			mac:    api.S(c, "mac"),
			online: online,
			source: api.S(c, "source"),
			rank:   rank,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].rank != list[j].rank {
			return list[i].rank < list[j].rank
		}
		return list[i].ip < list[j].ip
	})
	limit := min(5, len(list))
	samples := make([]M, 0, limit)
	for _, it := range list[:limit] {
		samples = append(samples, M{
			"ip":     it.ip,
			"name":   it.name,
			"mac":    it.mac,
			"online": it.online,
			"source": it.source,
		})
	}
	return namedCount, samples
}
