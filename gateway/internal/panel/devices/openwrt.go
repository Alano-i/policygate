package devices

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
)

const (
	OpenWrtAuthModeKey      = sshAuthModeKey
	OpenWrtAuthModePassword = sshAuthModePassword

	OpenWrtKeySourcePasted  = sshKeySourcePasted
	OpenWrtKeySourceManaged = sshKeySourceManaged
	OpenWrtKeySourcePath    = sshKeySourcePath

	DefaultOpenWrtPort = 22
	DefaultOpenWrtUser = "root"

	openwrtMaxKeyBytes    = sshMaxKeyBytes
	openwrtMaxOutputBytes = sshMaxOutputBytes
	openwrtTotalTimeout   = sshTotalTimeout
	openwrtDialTimeout    = sshDialTimeout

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
	errOpenWrtDisallowedTarget = errors.New("不允许将 OpenWrt SSH 目标设置为受限地址")
	errOpenWrtHostKeyUntrusted = errors.New("OpenWrt SSH 主机指纹尚未登记信任")
	errOpenWrtOutputLimit      = errors.New("OpenWrt SSH 采集输出超过 4 MiB 上限")

	openwrtSpec = sshTargetSpec{
		label:             "OpenWrt",
		defaultPort:       DefaultOpenWrtPort,
		defaultUser:       DefaultOpenWrtUser,
		envPrefix:         "OPENWRT",
		reservedKeyFile:   "openwrt_id",
		knownHostsFile:    "openwrt_known_hosts",
		retestButtonLabel: "测试 OpenWrt",
		keyAuthHint:       "OpenWrt SSH 私钥认证失败，请确认公钥已写入 /etc/dropbear/authorized_keys 或 ~/.ssh/authorized_keys",
		disallowedTarget:  errOpenWrtDisallowedTarget,
		hostKeyUntrusted:  errOpenWrtHostKeyUntrusted,
		outputLimit:       errOpenWrtOutputLimit,
	}
)

// NormalizeOpenWrtAuthMode 归一化 OpenWrt SSH 认证模式，仅接受 key / password。
func NormalizeOpenWrtAuthMode(raw string) string {
	return normalizeSSHAuthMode(raw)
}

// NormalizeOpenWrtKeySource 归一化 SSH 私钥来源，仅接受 pasted / managed / path。
func NormalizeOpenWrtKeySource(raw string) string {
	return normalizeSSHKeySource(raw)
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

type openwrtHostKeyMismatchError = sshHostKeyMismatchError
type openwrtAddr = sshAddr

func (u OpenWrt) sshConfig() sshRouterConfig {
	return sshRouterConfig{
		host:           u.Host,
		port:           u.Port,
		username:       u.Username,
		authMode:       u.AuthMode,
		keySource:      u.KeySource,
		keyPath:        u.KeyPath,
		privateKey:     u.PrivateKey,
		password:       u.Password,
		secretsDir:     u.SecretsDir,
		knownHostsPath: u.KnownHostsPath,
	}
}

// EffectivePort 返回归一化端口（默认 22）。
func (u OpenWrt) EffectivePort() int {
	return effectiveSSHPort(u.Port, DefaultOpenWrtPort)
}

// EffectiveUsername 返回归一化 SSH 用户名（默认 root）。
func (u OpenWrt) EffectiveUsername() string {
	return effectiveSSHUsername(u.Username, DefaultOpenWrtUser)
}

// EffectiveAuthMode 返回实际生效的认证模式（默认推荐 key）。
func (u OpenWrt) EffectiveAuthMode() string {
	return effectiveSSHAuthMode(u.AuthMode, u.Password, u.PrivateKey, u.KeyPath, u.KeySource)
}

// EffectiveKeySource 返回实际生效的私钥来源。
func (u OpenWrt) EffectiveKeySource() string {
	return effectiveSSHKeySource(u.KeySource, u.KeyPath)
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

func validateOpenwrtIP(ip netip.Addr) error {
	return validateRouterIP(ip, errOpenWrtDisallowedTarget)
}

// ParseOpenWrtEndpoint 归一化并严格校验 OpenWrt SSH 目标地址、端口与用户名。
// 兼容 192.168.1.1、router.lan、[fd00::1]、192.168.1.1:2222、root@192.168.1.1:2222。
func ParseOpenWrtEndpoint(rawHost string, rawPort int, rawUser string) (string, int, string, error) {
	return parseRouterEndpoint(rawHost, rawPort, rawUser, openwrtSpec)
}

// ValidOpenWrtKeyPath 校验私钥路径是否为无控制字符的规范绝对路径。
func ValidOpenWrtKeyPath(p string) bool {
	return validSSHKeyPath(p)
}

// IsReservedOpenWrtKeyPath 判断给定私钥路径是否等价于系统托管粘贴密钥路径 SECRETS_DIR/openwrt_id。
func IsReservedOpenWrtKeyPath(keyPath, secretsDir string) bool {
	return isReservedSSHKeyPath(keyPath, secretsDir, "openwrt_id")
}

// LoadManagedOpenWrtKey 读取面板托管 SSH 私钥（SECRETS_DIR/ssh/id_ed25519）。
func LoadManagedOpenWrtKey(secretsDir string) (string, error) {
	return loadManagedSSHKey(secretsDir)
}

// ReadAndValidateOpenWrtKeyPath 拒绝符号链接与非常规文件并读取校验指定路径私钥。
func ReadAndValidateOpenWrtKeyPath(p string) (string, ssh.Signer, string, error) {
	return readAndValidateSSHKeyPath(p)
}

// LoadOpenWrt 从 openwrt.env（或无文件时从 OPENWRT_* 环境变量回退）加载 OpenWrt 同步配置。
func LoadOpenWrt(envPath, secretsDir string) OpenWrt {
	cfg := loadRouterSSHConfig(envPath, secretsDir, openwrtSpec)
	return OpenWrt{
		Host:           cfg.host,
		Port:           cfg.port,
		Username:       cfg.username,
		AuthMode:       cfg.authMode,
		KeySource:      cfg.keySource,
		KeyPath:        cfg.keyPath,
		PrivateKey:     cfg.privateKey,
		Password:       cfg.password,
		SecretsDir:     cfg.secretsDir,
		KnownHostsPath: cfg.knownHostsPath,
	}
}

// Configured 返回当前 OpenWrt 配置是否完整且可用于 SSH 只读同步。
func (u OpenWrt) Configured() bool {
	return routerSSHConfigured(u.sshConfig(), openwrtSpec)
}

// KeyFingerprint 返回当前有效私钥的公钥 SHA256 指纹（脱敏展示）。
func (u OpenWrt) KeyFingerprint() string {
	return routerSSHKeyFingerprint(u.sshConfig())
}

// HostKeyStatus 查询 openwrt_known_hosts 中当前主机的信任状态与指纹。
func (u OpenWrt) HostKeyStatus() (bool, string) {
	return sshHostKeyStatus(u.KnownHostsPath, u.Addr())
}

func encodeOpenWrtKnownHostAddr(address string) string {
	return encodeKnownHostAddr(address)
}

func formatOpenWrtKnownHostLine(addr string, key ssh.PublicKey) string {
	return formatKnownHostLine(addr, key)
}

func repairOpenWrtKnownHosts(raw []byte) ([]byte, bool) {
	return repairKnownHosts(raw)
}

// RemoveOpenWrtKnownHost 从 openwrt_known_hosts 中移除指定目标地址的旧指纹记录。
func RemoveOpenWrtKnownHost(knownHostsPath, addr string) error {
	return removeSSHKnownHost(knownHostsPath, addr)
}

func checkOpenWrtKnownHost(path, addr string, remote net.Addr, key ssh.PublicKey) error {
	return checkKnownHost(path, addr, remote, key)
}

func filterOpenWrtKnownHosts(raw []byte, addr string) []byte {
	return filterKnownHosts(raw, addr)
}

func (u OpenWrt) text(s string) string {
	return sanitizeSSHText(s, u.Password, u.PrivateKey)
}

func (u OpenWrt) sanitizeName(raw string) string {
	return sanitizeSSHName(raw, u.Password, u.PrivateKey)
}

func normalizeOpenWrtMAC(raw string) string {
	return normalizeSSHMAC(raw)
}

func normalizeOpenWrtIP(raw string) string {
	return normalizeSSHIP(raw)
}

func (u OpenWrt) execCollect(ctx context.Context, opts OpenWrtProbeOptions) ([]byte, sshHostKeyState, error) {
	return execRouterSSHCollect(ctx, sshExecParams{
		cfg:          u.sshConfig(),
		spec:         openwrtSpec,
		collectCmd:   openwrtCollectCmd,
		trustUnknown: opts.TrustUnknown,
		resetHostKey: opts.ResetHostKey,
		expectedFP:   opts.ExpectedHostKeyFingerprint,
		dialContext:  u.DialContext,
		lookupNetIP:  u.lookupNetIP,
		dialIP:       u.dialIP,
		timeout:      u.timeout,
	})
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
