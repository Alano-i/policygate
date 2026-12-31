package devices

import (
	"regexp"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/api"
)

// maxInferNameRunes bounds the work done for one reported device name.
const maxInferNameRunes = 128

// iconName is a lower-cased device name without separators, plus the boundary
// strength at every byte offset, so "MacBook-Pro", "macbook pro" and
// "MacBookPro" all compare equal to the phrase "macbook pro".
type iconName struct {
	text  string
	bound []uint8 // len(text)+1
	words []string
}

func parseIconName(raw string) iconName {
	rs := []rune(raw)
	if len(rs) > maxInferNameRunes {
		rs = rs[:maxInferNameRunes]
	}
	var n iconName
	var b strings.Builder
	wordStart := 0
	endWord := func() {
		if b.Len() > wordStart {
			n.words = append(n.words, b.String()[wordStart:])
			wordStart = b.Len()
		}
	}
	gap := true
	for i, r := range rs {
		if !isNameRune(r) {
			endWord()
			gap = true
			continue
		}
		strength := uint8(boundaryNone)
		if gap {
			strength = boundaryHard
		} else if softBoundaryBefore(rs, i) {
			strength = boundarySoft
		}
		gap = false
		b.WriteRune(unicode.ToLower(r))
		n.bound = append(n.bound, strength)
		for len(n.bound) < b.Len() {
			n.bound = append(n.bound, boundaryNone)
		}
	}
	endWord()
	n.text = b.String()
	n.bound = append(n.bound, boundaryHard)
	return n
}

// contains reports whether phrase occurs on whole-token boundaries. Separators
// inside the match are accepted only where the phrase has a space, so "IP-AD"
// is not an iPad and "machine" is not a Mac.
func (n iconName) contains(phrase iconName) bool {
	for from := 0; from < len(n.text); {
		i := strings.Index(n.text[from:], phrase.text)
		if i < 0 {
			return false
		}
		i += from
		if n.bound[i] != boundaryNone && n.bound[i+len(phrase.text)] != boundaryNone && n.gapsFit(i, phrase) {
			return true
		}
		from = i + 1
	}
	return false
}

func (n iconName) gapsFit(at int, phrase iconName) bool {
	for j := 1; j < len(phrase.text); j++ {
		if n.bound[at+j] == boundaryHard && phrase.bound[j] != boundaryHard {
			return false
		}
	}
	return true
}

func (n iconName) containsAny(phrases []iconName) bool {
	for _, p := range phrases {
		if n.contains(p) {
			return true
		}
	}
	return false
}

// iconRule maps a well-known device family to a bundled default icon. A name
// matches when it contains one of any (or a word matching model), one of with
// (when set) and none of without.
type iconRule struct {
	icon    string
	any     []iconName
	model   *regexp.Regexp
	with    []iconName
	without []iconName
}

func (r iconRule) matches(n iconName) bool {
	hit := n.containsAny(r.any)
	if !hit && r.model != nil {
		for _, w := range n.words {
			if r.model.MatchString(w) {
				hit = true
				break
			}
		}
	}
	return hit && (len(r.with) == 0 || n.containsAny(r.with)) && !n.containsAny(r.without)
}

func phrases(list string) []iconName {
	var out []iconName
	for _, s := range strings.Split(list, "|") {
		out = append(out, parseIconName(s))
	}
	return out
}

func rule(icon, any string) iconRule { return iconRule{icon: icon, any: phrases(any)} }

func (r iconRule) and(list string) iconRule { r.with = phrases(list); return r }
func (r iconRule) not(list string) iconRule { r.without = phrases(list); return r }

// synologyModel accepts DiskStation models: one or two bay digits followed by a
// model year from 09 to 29. It rejects look-alikes such as camera recorders
// ("DS-7608") and clock chips ("DS1307").
var synologyModel = regexp.MustCompile(`^ds([1-9]|1[0-9]|2[0-4]|3[0-6])(09|1[0-9]|2[0-9])(j|play|xs|slim|se|air)?$`)

const printerWords = "printer|mfp|打印机"

// iconRules is ordered: the first match wins, so specific products come before
// their family. Generic words (switch, mac, mi, nas, server, pc) and brands that
// span unrelated products are deliberately not matched on their own. Families
// with several looks use the brand logo.
var iconRules = []iconRule{
	// Apple
	rule("/api/devices/icon/4456", "homepod mini"),
	rule("/api/devices/icon/299", "homepod"),
	rule("/api/devices/icon/4405", "apple tv|苹果电视"),
	rule("/api/devices/icon/5667", "apple watch|苹果手表"),
	rule("/api/devices/icon/6127", "macbook air"),
	rule("/api/devices/icon/5525", "macbook pro"),
	rule("/api/devices/icon/4684", "macbook|苹果笔记本"),
	rule("/api/devices/icon/5419", "mac mini"),
	rule("/api/devices/icon/4731", "mac studio"),
	rule("/api/devices/icon/5048", "mac pro"),
	rule("/api/devices/icon/5187", "imac|applemac"),
	rule("/api/devices/icon/5808", "ipad|苹果平板"),
	rule("/api/devices/icon/5665", "iphone|苹果手机"),

	// Routers, hypervisors, OS and home platforms
	rule("/api/devices/icon/app/proxmox-backup-server", "proxmox backup|pbs"),
	rule("/api/devices/icon/app/proxmox", "proxmox|pve"),
	rule("/api/devices/icon/app/ikuai", "ikuai|爱快").not("可爱快|爱快乐"),
	rule("/api/devices/icon/app/openwrt", "openwrt|immortalwrt|istoreos"),
	rule("/api/devices/icon/app/vmware-esxi", "esxi"),
	rule("/api/devices/icon/app/vmware", "vmware"),
	rule("/api/devices/icon/app/unraid", "unraid"),
	rule("/api/devices/icon/app/truenas", "truenas"),
	rule("/api/devices/icon/app/home-assistant", "home assistant|homeassistant"),
	rule("/api/devices/icon/app/adguard-home", "adguard home|adguard"),
	rule("/api/devices/icon/app/debian-linux", "debian"),
	rule("/api/devices/icon/app/ubuntu-linux", "ubuntu"),

	// NAS
	rule("/api/devices/icon/app/synology-dsm", "synology dsm|群晖dsm").not("router|路由"),
	{icon: "/api/devices/icon/2295", any: phrases("synology|diskstation|群晖"), model: synologyModel, without: phrases("router|路由")},
	rule("/api/devices/icon/5135", "qnap|威联通").not("switch|交换机"),
	rule("/api/devices/icon/6267", "ugreen|绿联"),
	rule("/api/devices/icon/app/fnos", "fnos|飞牛"),

	// Game consoles
	rule("/api/devices/icon/4454", "playstation 5|ps5"),
	rule("/api/devices/icon/24", "playstation 4|ps4"),
	rule("/api/devices/icon/app/playstation", "playstation"),
	rule("/api/devices/icon/2308", "wii u"),
	rule("/api/devices/icon/2278", "nintendo wii"),
	rule("/api/devices/icon/2296", "nintendo 3ds"),
	rule("/api/devices/icon/2363", "nintendo|任天堂"),
	rule("/api/devices/icon/app/xbox", "xbox"),

	// Audio, home automation and makers
	rule("/api/devices/icon/4338", "sonos arc|sonos beam|sonos ray"),
	rule("/api/devices/icon/293", "sonos"),
	rule("/api/devices/icon/5223", "roborock|石头扫地|石头洗地|石头科技|石头机器人"),
	rule("/api/devices/icon/5236", "bambu|bambulab|拓竹"),
	rule("/api/devices/icon/4133", "raspberry pi|raspberry|raspi|rpi|树莓派"),
	rule("/api/devices/icon/3578", "hue sync|hue play"),
	rule("/api/devices/icon/2014", "philips hue|hue bridge"),
	rule("/api/devices/icon/4543", "aqara g2h|camera hub g2h|g2h智能摄像头|g2h摄像头"),
	rule("/api/devices/icon/3545", "aqara|绿米"),
	rule("/api/devices/icon/4801", "yeelight|yeelink|易来"),
	rule("/api/devices/icon/4788", "格力空调|格力中央空调|格力智能家居|gree air").not("ugreen"),

	// Phones, tablets and multi-product brands
	rule("/api/devices/icon/5009", "galaxy watch"),
	rule("/api/devices/icon/5812", "galaxy tab"),
	rule("/api/devices/icon/5581", "samsung galaxy|galaxy s|galaxy a|galaxy m|galaxy z|galaxy note|galaxy fold|galaxy flip|三星手机").not("buds|book|tv"),
	rule("/api/devices/icon/17", "samsung tv|samsung smart tv|三星电视"),
	rule("/api/devices/icon/5346", "google pixel|pixel 3|pixel 4|pixel 5|pixel 6|pixel 7|pixel 8|pixel 9|pixel 10").not("watch|tablet|buds"),
	rule("/api/devices/icon/3282", "mi box|mi tv box|xiaomi tv box|小米盒子"),
	rule("/api/devices/icon/1105", "xiaomi router|mi router|小米路由"),
	rule("/api/devices/icon/app/xiaomi-global", "xiaomi|redmi|mijia|mi tv|小米|红米|米家"),
	rule("/api/devices/icon/app/huawei", "huawei|华为"),
	rule("/api/devices/icon/1471", "oppo"),

	// Printers need an explicit printer word next to the brand.
	rule("/api/devices/icon/2199", "laserjet|officejet|deskjet"),
	rule("/api/devices/icon/2199", "hp|惠普").and(printerWords),
	rule("/api/devices/icon/2188", "epson|爱普生").and(printerWords + "|ecotank|workforce"),
	rule("/api/devices/icon/1616", "canon|佳能").and(printerWords + "|pixma"),
	rule("/api/devices/icon/1607", "brother|兄弟").and(printerWords),
	rule("/api/devices/icon/app/printer", "printer|打印机").not("3d|三维|server"),
}

// vendorFallbackRules 仅对高专属性厂商/虚拟化平台 OUI 提供保底图标，避免通用网卡芯片厂（如 Intel、Realtek、Broadlink、AzureWave）误判。
var vendorFallbackRules = []iconRule{
	rule("/api/devices/icon/app/home-assistant", "home assistant|homeassistant"),
	rule("/api/devices/icon/app/proxmox", "proxmox"),
	rule("/api/devices/icon/app/vmware", "vmware"),
	rule("/api/devices/icon/3545", "aqara|lumiunited"),
	rule("/api/devices/icon/2295", "synology"),
	rule("/api/devices/icon/5135", "qnap"),
	rule("/api/devices/icon/6267", "ugreen"),
	rule("/api/devices/icon/4133", "raspberry"),
	rule("/api/devices/icon/app/xiaomi-global", "xiaomi"),
	rule("/api/devices/icon/app/huawei", "huawei"),
	rule("/api/devices/icon/1471", "oppo"),
	rule("/api/devices/icon/app/apple", "apple"),
}

// inferIconURL returns the default icon for a recognizable device name, or "".
func inferIconURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	n := parseIconName(raw)
	for _, r := range iconRules {
		if r.matches(n) {
			return r.icon
		}
	}
	return ""
}

func inferVendorIconURL(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	n := parseIconName(raw)
	for _, r := range vendorFallbackRules {
		if r.matches(n) {
			return r.icon
		}
	}
	return ""
}

func (s Snapshot) matchNameOrCatalog(raw string) string {
	if s.catalog != nil {
		if icon := s.catalog.ExactUniFiModelIcon(raw); icon != "" {
			return icon
		}
	}
	if icon := inferIconURL(raw); icon != "" {
		return icon
	}
	if s.catalog != nil {
		return s.catalog.ExactAppIcon(raw, false)
	}
	return ""
}

func (s Snapshot) aliasSynthesisModels(c, ik, ow, as M) []string {
	var present []M
	for _, rec := range []M{c, ik, ow, as} {
		if len(rec) > 0 {
			present = append(present, rec)
		}
	}
	// 存在多个采集器记录同一 IP 时，必须全部携带相同非空 MAC 才允许将手动 alias 与底层 model 合成，防止陈旧缓存串台。
	if len(present) > 1 {
		refMAC := strings.ToLower(strings.TrimSpace(api.S(present[0], "mac")))
		if refMAC == "" {
			return nil
		}
		for _, rec := range present[1:] {
			if strings.ToLower(strings.TrimSpace(api.S(rec, "mac"))) != refMAC {
				return nil
			}
		}
	}
	var out []string
	if m := strings.TrimSpace(api.S(c, "model_name")); m != "" {
		out = append(out, m)
	}
	if m := strings.TrimSpace(api.S(ik, "model")); m != "" {
		out = append(out, m)
	}
	if m := strings.TrimSpace(api.S(as, "model")); m != "" {
		out = append(out, m)
	}
	return out
}

// inferredIconURL 按分层优先级推断默认图标（不发起任何网络请求，且从不标记为自定义图标）：
// 1) 按信号源优先级检查别名与同步名称/主机名（优先精确匹配 UniFi 具体硬件型号如 iPhone_18_pro，其次内置家族规则与应用图库精确匹配；若单名称未命中，仅与同源或 MAC 一致的底层 model 合成匹配具体代数，防止跨设备串台或被低优先级 dhcp_hostname=iPhone 截胡）；
// 2) 路由器底层被动识别出的纯具体终端型号（如 UniFi model_name、爱快 client_model、华硕型号）；
// 3) 底层专有厂商或虚拟化平台 OUI 保底（如无名 HomeAssistant、Proxmox、VMware、Apple 设备）。
func (s Snapshot) inferredIconURL(ip string) string {
	ip = clean(ip)
	c, ik, ow, as := s.clients[ip], s.ikuaiClients[ip], s.openwrtClients[ip], s.asusClients[ip]
	type scopedName struct {
		name   string
		models []string
	}
	cModels := []string{api.S(c, "model_name")}
	ikModels := []string{api.S(ik, "model")}
	asModels := []string{api.S(as, "model")}
	candidates := []scopedName{
		{api.S(s.aliases[ip], "alias"), s.aliasSynthesisModels(c, ik, ow, as)},
		{api.S(c, "name"), cModels},
		{api.S(c, "hostname"), cModels},
		{api.S(ik, "name"), ikModels},
		{api.S(ik, "hostname"), ikModels},
		{api.S(ik, "dhcp_hostname"), ikModels},
		{api.S(ow, "name"), nil},
		{api.S(ow, "hostname"), nil},
		{api.S(as, "name"), asModels},
		{api.S(as, "hostname"), asModels},
	}
	for _, cand := range candidates {
		if strings.TrimSpace(cand.name) == "" {
			continue
		}
		if icon := s.matchNameOrCatalog(cand.name); icon != "" {
			return icon
		}
		if s.catalog != nil {
			for _, model := range cand.models {
				if strings.TrimSpace(model) == "" {
					continue
				}
				if icon := s.catalog.ExactUniFiModelIcon(model + " " + cand.name); icon != "" {
					return icon
				}
			}
		}
	}
	for _, model := range []string{
		api.S(c, "model_name"),
		api.S(ik, "model"),
		api.S(as, "model"),
	} {
		if icon := s.matchNameOrCatalog(model); icon != "" {
			return icon
		}
	}
	for _, vendor := range []string{
		api.S(c, "vendor"), api.S(c, "oui"),
		api.S(ik, "vendor"),
		api.S(as, "vendor"),
	} {
		if icon := inferVendorIconURL(vendor); icon != "" {
			return icon
		}
	}
	return ""
}
