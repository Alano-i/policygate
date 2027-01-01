package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func setupJoinToken(path string) string {
	if os.MkdirAll(filepath.Dir(path), 0700) != nil {
		return ""
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ""
	}
	var raw [32]byte
	rand.Read(raw[:])
	token := hex.EncodeToString(raw[:])
	_, err = f.WriteString(token + "\n")
	if f.Close() != nil || err != nil {
		os.Remove(path)
		return ""
	}
	return token
}
func joinAddress(iface string) string {
	var addrs []net.Addr
	if iface != "" && iface != "auto" {
		if i, e := net.InterfaceByName(iface); e == nil {
			addrs, _ = i.Addrs()
		}
	} else {
		addrs, _ = net.InterfaceAddrs()
	}
	for _, a := range addrs {
		if ip, _, _ := net.ParseCIDR(a.String()); ip.To4() != nil && ip.IsPrivate() {
			return ip.String()
		}
	}
	return ""
}
func joinURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && u.Hostname() != "" && u.RawQuery == "" && u.Fragment == ""
}

// JoinCLI never echoes flags, response bodies or transport errors. All three
// can contain credentials, including errors from an untrusted remote host.
func JoinCLI(args []string, in io.Reader, out, stderr io.Writer) int {
	flags := flag.NewFlagSet("gateway join", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	panel := flags.String("panel", "", "")
	token := flags.String("token", os.Getenv("POLICYGATE_JOIN_TOKEN"), "")
	stdin := flags.Bool("token-stdin", false, "")
	ctl := flags.String("ctl-url", "", "")
	clash := flags.String("api-url", os.Getenv("GATEWAY_API_URL"), "")
	name := flags.String("name", "", "")
	setup := flags.Bool("setup", false, "")
	asJSON := flags.Bool("json", false, "")
	fail := func(msg string) int { fmt.Fprintln(stderr, msg); return 1 }
	if flags.Parse(args) != nil || flags.NArg() != 0 || !joinURL(*panel) {
		return fail("请检查 gateway join 参数与 --panel 地址")
	}
	if *stdin {
		b, e := io.ReadAll(io.LimitReader(in, 4096))
		if e != nil {
			return fail("读取邀请令牌失败")
		}
		*token = strings.TrimSpace(string(b))
	}
	if !strings.HasPrefix(*token, "pgj_") {
		return fail("请提供有效的邀请令牌")
	}
	c := LoadConfig()
	if c.Token == "" && *setup {
		c.Token = setupJoinToken(c.TokenFile)
	}
	if c.Token == "" {
		return fail("缺少控制令牌，请检查令牌文件或使用 --setup 初始化")
	}
	if *ctl == "" {
		host, port, _ := net.SplitHostPort(c.HTTPListen)
		if host == "" || net.ParseIP(host).IsUnspecified() {
			host = joinAddress(c.LANIface)
		}
		if host == "" {
			return fail("未发现内网地址，请指定 --ctl-url")
		}
		if port == "" {
			port = "9096"
		}
		*ctl = "http://" + net.JoinHostPort(host, port)
	}
	if !joinURL(*ctl) {
		return fail("请检查 --ctl-url")
	}
	u, _ := url.Parse(*ctl)
	var cfg struct {
		Experimental struct {
			Clash struct {
				External string `json:"external_controller"`
				Secret   string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	for _, path := range []string{c.ConfigPath, c.BootstrapConfig} {
		if b, e := os.ReadFile(path); e == nil && json.Unmarshal(b, &cfg) == nil {
			break
		}
	}
	if *clash == "" {
		_, port, _ := net.SplitHostPort(cfg.Experimental.Clash.External)
		if port == "" {
			port = "9095"
		}
		*clash = "http://" + net.JoinHostPort(u.Hostname(), port)
	}
	if !joinURL(*clash) {
		return fail("请检查 --api-url")
	}
	secret := os.Getenv("GATEWAY_API_SECRET")
	if secret == "" {
		secret = cfg.Experimental.Clash.Secret
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var info map[string]any
	req, e := http.NewRequest("GET", strings.TrimRight(*ctl, "/")+"/v1/info", nil)
	if e == nil {
		req.Header.Set("Authorization", "Bearer "+c.Token)
		if resp, err := client.Do(req); err == nil {
			if resp.StatusCode == 200 {
				_ = json.NewDecoder(io.LimitReader(resp.Body, 48<<10)).Decode(&info)
			}
			resp.Body.Close()
		}
	}
	body, _ := json.Marshal(map[string]any{"join_token": *token, "name": *name, "ctl_url": *ctl, "ctl_token": c.Token, "api_url": *clash, "api_secret": secret, "info": info})
	client.Timeout = 65 * time.Second
	resp, e := client.Post(strings.TrimRight(*panel, "/")+"/api/gateways/enroll", "application/json", bytes.NewReader(body))
	if e != nil {
		return fail("无法连接面板，请检查地址后重新邀请")
	}
	defer resp.Body.Close()
	var result struct {
		OK     bool   `json:"ok"`
		ID     string `json:"gateway_id"`
		Config bool   `json:"initial_config_synced"`
		DNS    bool   `json:"initial_dns_synced"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&result) != nil || !result.OK {
		return fail("加入失败，请检查控制端连接和邀请令牌后重新邀请")
	}
	if !strings.HasPrefix(result.ID, "gw-") || strings.Trim(result.ID, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "" {
		result.ID = ""
	}
	for _, v := range []string{c.Token, secret, *token} {
		if v != "" && strings.Contains(result.ID, v) {
			result.ID = ""
		}
	}
	if *asJSON {
		json.NewEncoder(out).Encode(result)
	} else {
		fmt.Fprintln(out, "已加入备用网关", result.ID)
		if !result.Config || !result.DNS {
			fmt.Fprintln(out, "初始同步未完成，请在面板补发配置或同步 DNS")
		}
	}
	return 0
}
