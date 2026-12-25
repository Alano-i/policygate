package devices

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

// Ikuai 封装爱快（iKuai 3.x / 4.x）只读终端设备同步配置。
type Ikuai struct {
	Host, Username string
	Password       string `json:"-"`
	Verify         bool
}

func LoadIkuai(path string) Ikuai {
	e := config.ReadEnv(path)
	// Never pair an inherited password with a different destination.
	if _, err := os.Lstat(path); len(e) == 0 && os.IsNotExist(err) {
		for _, k := range []string{"IKUAI_HOST", "IKUAI_URL", "IKUAI_USERNAME", "IKUAI_PASSWORD", "IKUAI_VERIFY_SSL"} {
			e[k] = strings.TrimSpace(os.Getenv(k))
		}
	}
	h := strings.TrimRight(api.Or(e["IKUAI_HOST"], e["IKUAI_URL"]), "/")
	if h != "" && !strings.Contains(h, "://") {
		h = "http://" + h
	}
	if !gwdriver.ValidURL(h) {
		h = ""
	}
	return Ikuai{
		Host:     h,
		Username: e["IKUAI_USERNAME"],
		Password: e["IKUAI_PASSWORD"],
		Verify:   slices.Contains([]string{"1", "true", "yes"}, strings.ToLower(e["IKUAI_VERIFY_SSL"])),
	}
}

func (u Ikuai) Configured() bool { return u.Host != "" && u.Username != "" && u.Password != "" }

func unescapeIkuai(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			switch strings.ToUpper(s[i+1 : i+3]) {
			case "20":
				b.WriteByte(' ')
				i += 3
				continue
			case "25":
				b.WriteByte('%')
				i += 3
				continue
			case "22":
				b.WriteByte('"')
				i += 3
				continue
			case "60":
				b.WriteByte('`')
				i += 3
				continue
			case "24":
				b.WriteByte('$')
				i += 3
				continue
			case "26":
				b.WriteByte('&')
				i += 3
				continue
			case "3B":
				b.WriteByte(';')
				i += 3
				continue
			case "5C":
				b.WriteByte('\\')
				i += 3
				continue
			case "7C":
				b.WriteByte('|')
				i += 3
				continue
			case "27":
				b.WriteByte('\'')
				i += 3
				continue
			case "2F":
				b.WriteByte('/')
				i += 3
				continue
			case "21":
				b.WriteByte('!')
				i += 3
				continue
			case "28":
				b.WriteByte('(')
				i += 3
				continue
			case "29":
				b.WriteByte(')')
				i += 3
				continue
			case "2A":
				b.WriteByte('*')
				i += 3
				continue
			case "5E":
				b.WriteByte('^')
				i += 3
				continue
			case "3C":
				b.WriteByte('<')
				i += 3
				continue
			case "3E":
				b.WriteByte('>')
				i += 3
				continue
			case "5B":
				b.WriteByte('[')
				i += 3
				continue
			case "5D":
				b.WriteByte(']')
				i += 3
				continue
			case "23":
				b.WriteByte('#')
				i += 3
				continue
			case "0A", "0D":
				b.WriteByte(' ')
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func (u Ikuai) text(s string) string {
	redactPass := func(v string) string {
		if u.Password == "" {
			return v
		}
		redact := strings.NewReplacer(
			u.Password, "***",
			url.QueryEscape(u.Password), "***",
			url.PathEscape(u.Password), "***",
			strings.ReplaceAll(url.QueryEscape(u.Password), "+", "%20"), "***",
		)
		return redact.Replace(v)
	}
	s = redactPass(s)
	s = html.UnescapeString(unescapeIkuai(s))
	s = redactPass(s)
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
	return redactPass(s)
}

func (u Ikuai) newHTTPClient() (*http.Client, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, errors.New("初始化爱快客户端失败")
	}
	c := gwdriver.Client(8 * time.Second)
	c.Jar = jar
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: !u.Verify}
	// 禁止默认自动跟随重定向，避免 POST 在 301/302 时降级为 GET 或将凭据发往其他主机。
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return c, nil
}

func (u Ikuai) postJSON(ctx context.Context, c *http.Client, endpoint string, body M, maxBytes int64) (int, http.Header, M, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("isAjax", "1")
	req.Header.Set("Currt-Language", "zh-CN")
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	var parsed M
	if len(bytes.TrimSpace(data)) > 0 {
		_ = json.Unmarshal(data, &parsed)
	}
	return resp.StatusCode, resp.Header, parsed, nil
}

func defaultPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// sameHostRedirectOrigin 仅在目标 Location 同主机名、禁止协议降级且端口安全（同端口或 HTTP:80→HTTPS:443 升级）时返回新 origin。
func sameHostRedirectOrigin(currentBase, loc string) (string, bool) {
	cur, err := url.Parse(currentBase)
	if err != nil || cur.Hostname() == "" || strings.TrimSpace(loc) == "" {
		return "", false
	}
	next, err := cur.Parse(loc)
	if err != nil || (next.Scheme != "http" && next.Scheme != "https") {
		return "", false
	}
	// 禁止 HTTPS 降级到 HTTP 传输凭据。
	if strings.EqualFold(cur.Scheme, "https") && !strings.EqualFold(next.Scheme, "https") {
		return "", false
	}
	if !strings.EqualFold(cur.Hostname(), next.Hostname()) {
		return "", false
	}
	curPort := defaultPort(cur)
	nextPort := defaultPort(next)
	samePort := curPort == nextPort
	standardHTTPSUpgrade := strings.EqualFold(cur.Scheme, "http") && strings.EqualFold(next.Scheme, "https") && curPort == "80" && nextPort == "443"
	if !samePort && !standardHTTPSUpgrade {
		return "", false
	}
	origin := next.Scheme + "://" + next.Host
	if strings.EqualFold(origin, strings.TrimRight(currentBase, "/")) {
		return "", false
	}
	return origin, true
}

func (u Ikuai) login(ctx context.Context, c *http.Client) (string, error) {
	if !u.Configured() {
		return "", errors.New("爱快连接配置不完整")
	}
	sum := md5.Sum([]byte(u.Password))
	payload := M{
		"username":   u.Username,
		"passwd":     hex.EncodeToString(sum[:]),
		"pass":       base64.StdEncoding.EncodeToString([]byte("salt_11" + u.Password)),
		"mod-passwd": 1,
	}
	base := strings.TrimRight(u.Host, "/")
	for attempt := 0; attempt < 2; attempt++ {
		status, hdr, res, err := u.postJSON(ctx, c, base+"/Action/login", payload, 2<<20)
		if err != nil {
			return "", errors.New("无法连接爱快路由器")
		}
		if status >= 300 && status < 400 && attempt == 0 {
			if nextBase, ok := sameHostRedirectOrigin(base, hdr.Get("Location")); ok {
				base = nextBase
				continue
			}
			return "", errors.New("爱快登录发生非预期重定向")
		}
		if status < 200 || status >= 300 || res == nil {
			return "", fmt.Errorf("爱快登录返回异常状态码 %d", status)
		}
		// 爱快 4.x 返回 {"code": 0, ...}；爱快 3.x 返回 {"Result": 10000, ...}
		if _, hasCode := res["code"]; hasCode {
			if api.Int(res["code"]) == 0 {
				return base, nil
			}
			msg := u.text(api.Or(api.S(res, "message"), api.S(res, "errors")))
			if msg != "" {
				return "", errors.New("爱快登录失败：" + msg)
			}
			return "", errors.New("爱快账号或密码错误")
		}
		if _, hasResult := res["Result"]; hasResult {
			if api.Int(res["Result"]) == 10000 {
				return base, nil
			}
			msg := u.text(api.S(res, "ErrMsg"))
			if msg != "" {
				return "", errors.New("爱快登录失败：" + msg)
			}
			return "", errors.New("爱快账号或密码错误")
		}
		return "", errors.New("爱快登录响应格式无法识别")
	}
	return "", errors.New("无法连接爱快路由器")
}

func (u Ikuai) call(ctx context.Context, c *http.Client, base, funcName string, param M) (M, error) {
	status, _, res, err := u.postJSON(ctx, c, base+"/Action/call", M{
		"func_name": funcName,
		"action":    "show",
		"param":     param,
	}, 8<<20)
	if err != nil || status < 200 || status >= 300 || res == nil {
		return nil, errors.New("爱快接口请求失败")
	}
	if _, hasCode := res["code"]; hasCode {
		if api.Int(res["code"]) != 0 {
			return nil, errors.New("爱快接口返回失败")
		}
		if data := api.Obj(res["results"]); data != nil {
			return data, nil
		}
		return M{}, nil
	}
	if _, hasResult := res["Result"]; hasResult {
		if api.Int(res["Result"]) != 30000 {
			return nil, errors.New("爱快接口返回失败")
		}
		if data := api.Obj(res["Data"]); data != nil {
			return data, nil
		}
		return M{}, nil
	}
	return nil, errors.New("爱快接口响应格式无法识别")
}

func ikuaiIP(v M) string {
	for _, k := range []string{"ip_addr", "ip"} {
		if ip := clean(api.S(v, k)); ip != "" {
			if addr, err := netip.ParseAddr(ip); err == nil {
				return addr.String()
			}
		}
	}
	if raw, ok := v["ip_addr_int"]; ok {
		var n uint64
		switch x := raw.(type) {
		case float64:
			if x > 0 && x <= 0xffffffff && math.Trunc(x) == x {
				n = uint64(x)
			}
		case string:
			if parsed, err := strconv.ParseUint(strings.TrimSpace(x), 10, 32); err == nil && parsed > 0 {
				n = parsed
			}
		}
		if n > 0 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(n))
			return netip.AddrFrom4(b).String()
		}
	}
	return ""
}

func ikuaiMAC(raw string) string {
	mac := strings.ToLower(strings.TrimSpace(raw))
	mac = strings.ReplaceAll(mac, "-", ":")
	return mac
}

func ikuaiWireless(v M) (bool, bool) {
	if api.S(v, "ssid") != "" || api.S(v, "apname") != "" {
		return true, true
	}
	if w, ok := v["wireless"]; ok {
		s := strings.ToLower(strings.TrimSpace(api.Str(w)))
		if s != "" && s != "0" && s != "false" && s != "no" {
			return true, true
		}
	}
	return false, false
}

func ikuaiDisabled(v M) bool {
	for _, k := range []string{"enabled", "enable"} {
		raw, ok := v[k]
		if !ok || raw == nil {
			continue
		}
		switch x := raw.(type) {
		case bool:
			if !x {
				return true
			}
		case float64:
			if x == 0 {
				return true
			}
		default:
			s := strings.ToLower(strings.TrimSpace(api.Str(raw)))
			if s == "no" || s == "false" || s == "0" || s == "off" {
				return true
			}
		}
	}
	return false
}

// Clients 登录爱快只读拉取终端名称管理、在线/离线终端监控、DHCP 静态分配与动态租约。
func (u Ikuai) Clients(ctx context.Context) (map[string]M, error) {
	c, err := u.newHTTPClient()
	if err != nil {
		return nil, err
	}
	base, err := u.login(ctx, c)
	if err != nil {
		return nil, err
	}

	const maxPaginationRows = 20000
	const pageSize = 200
	var truncatedErr error
	fetchRows := func(funcName, typeParam, dataKey, totalKey string) ([]any, bool) {
		var all []any
		ok := false
		for offset := 0; ; {
			res, err := u.call(ctx, c, base, funcName, M{
				"TYPE":  typeParam,
				"LIMIT": fmt.Sprintf("%d,%d", offset, pageSize),
			})
			if err != nil {
				break
			}
			ok = true
			rows := api.Arr(res[dataKey])
			if rows == nil && dataKey != "data" {
				rows = api.Arr(res["data"])
			}
			total := api.Int(res[totalKey])
			if total == 0 && totalKey != "total" {
				total = api.Int(res["total"])
			}
			if len(rows) == 0 {
				break
			}
			all = append(all, rows...)
			offset += len(rows)
			if len(rows) < pageSize || (total > 0 && offset >= total) {
				break
			}
			if offset >= maxPaginationRows {
				truncatedErr = fmt.Errorf("爱快 %s 返回条目数超过上限 %d", funcName, maxPaginationRows)
				break
			}
		}
		return all, ok
	}

	// 1) 终端名称管理（按 MAC 映射的自定义备注名，优先级最高）
	macComments := map[string]string{}
	if rows, ok := fetchRows("mac_comment", "total,data", "data", "total"); ok {
		for _, raw := range rows {
			v := api.Obj(raw)
			mac := ikuaiMAC(u.text(api.S(v, "mac")))
			name := u.text(api.Or(api.S(v, "comment"), api.S(v, "name"), api.S(v, "termname")))
			if mac != "" && name != "" {
				macComments[mac] = name
			}
		}
	}

	clients := map[string]M{}
	anyOK := false
	collect := func(funcName, typeParam, dataKey, totalKey, source string, markOnline bool) {
		rows, ok := fetchRows(funcName, typeParam, dataKey, totalKey)
		if !ok {
			return
		}
		anyOK = true
		for _, raw := range rows {
			v := api.Obj(raw)
			if source == "ikuai-dhcp-static" && ikuaiDisabled(v) {
				continue
			}
			ip := ikuaiIP(v)
			if ip == "" {
				continue
			}
			mac := ikuaiMAC(u.text(api.S(v, "mac")))
			comment := u.text(api.S(v, "comment"))
			termname := u.text(api.S(v, "termname"))
			hostname := u.text(api.Or(api.S(v, "hostname"), termname, api.S(v, "client_device")))
			name := api.Or(macComments[mac], comment, termname, u.text(api.S(v, "ac_name")), u.text(api.S(v, "name")), hostname)
			if name == "" && hostname == "" && mac == "" {
				continue
			}
			entry := clients[ip]
			if entry == nil {
				entry = M{"source": source}
				clients[ip] = entry
			}
			// 终端名称管理（mac_comment）始终优先作为展示名，其次按数据源顺序回填。
			if mc := macComments[mac]; mc != "" {
				entry["name"] = mc
			} else {
				entry["name"] = api.Or(api.S(entry, "name"), name)
			}
			entry["hostname"] = api.Or(api.S(entry, "hostname"), hostname)
			entry["mac"] = api.Or(api.S(entry, "mac"), mac)
			entry["vendor"] = api.Or(api.S(entry, "vendor"), u.text(api.Or(api.S(v, "vendor"), api.S(v, "oui"), api.S(v, "manufacturer"))))
			entry["network"] = api.Or(api.S(entry, "network"), u.text(api.Or(api.S(v, "ssid"), api.S(v, "apname"), api.S(v, "interface"))))
			if entry["vlan"] == nil {
				if n := api.Int(api.Default(v["vlan"], v["vlan_id"])); n > 0 {
					entry["vlan"] = n
				}
			}
			if markOnline {
				entry["online"] = true
			} else if entry["online"] == nil {
				entry["online"] = false
			}
			if entry["wired"] == nil {
				if wireless, known := ikuaiWireless(v); known {
					entry["wired"] = !wireless
				}
			}
		}
	}

	// 按优先级依次拉取：在线终端 > 静态分配 > DHCP 租约 > 离线终端
	collect("monitor_lanip", "data,total", "data", "total", "ikuai-lanip", true)
	collect("dhcp_static", "static_total,static_data", "static_data", "static_total", "ikuai-dhcp-static", false)
	collect("dhcp_lease", "total,data", "data", "total", "ikuai-dhcp-lease", false)
	collect("monitor_lanip", "offline,offline_total", "offline", "offline_total", "ikuai-offline", false)

	if truncatedErr != nil {
		return nil, truncatedErr
	}
	if !anyOK {
		return nil, errors.New("爱快终端列表拉取失败")
	}
	return clients, nil
}
