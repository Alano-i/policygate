package settings

import (
	"context"

	"net/http"

	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
)

func (s *Service) ssh(r *http.Request, b api.M) (api.M, *api.Failure) {
	gen := s.Settings.Generation()
	saved := s.Runtime()
	d := &gwdriver.LegacySSHDriver{Runtime: saved, Root: s.SecretsDir}
	switch r.URL.Path {
	case "/api/settings/ssh/generate":
		if d.Generate(b["rotate"] == true) != nil {
			return api.Fail(500, "SSH 密钥生成失败")
		}
	case "/api/settings/ssh/test":
		d.Runtime.RouterSSH = api.Or(api.S(b, "router_ssh"), d.Runtime.RouterSSH)
		if _, addr := gwdriver.Target(d.Runtime.RouterSSH); addr == "" || config.Unsafe(b) {
			return api.Bad("网关 SSH 地址无效")
		}
		result := d.Probe(r.Context(), b["scan_host_key"] != false)
		if saved.GatewayDriver == "legacy_ssh" && saved.RouterSSH == d.Runtime.RouterSSH && result["ok"] == true {
			s.Kernel.RecordInfo(gen, api.M{"singbox": api.M{"version": result["singbox_semver"], "tags": result["singbox_tags"], "tags_known": result["tags_known"]}}, "legacy_ssh")
		}
		return result, nil
	}
	return d.Status(), nil
}

func (s *Service) test(r *http.Request, b api.M) (api.M, *api.Failure) {
	if config.Unsafe(b) {
		return api.Bad("参数包含非法控制字符")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	gen := s.Settings.Generation()
	rt := s.Runtime()
	detect := strings.HasSuffix(r.URL.Path, "/detect")
	driver := api.S(b, "gateway_driver")
	if !slices.Contains(choices["gateway_driver"], driver) {
		return api.Fail(422, "驱动无效")
	}
	raw := strings.TrimRight(api.S(b, "url"), "/")
	if driver == "" {
		driver = rt.GatewayDriver
		if raw != "" || detect && api.S(b, "router_ssh") != "" {
			driver = "legacy_ssh"
		}
	}
	target := api.Or(raw, rt.GatewayAPIURL)
	secret := api.S(b, "secret")
	if target != "" && !gwdriver.ValidURL(target) {
		return api.Bad("网关 Clash API 地址无效")
	}
	if secret == "" && b["use_saved_secret"] != false {
		if target != rt.GatewayAPIURL && rt.GatewayAPISecret != "" {
			return api.Bad("探测新 Clash API 地址需显式输入密钥")
		}
		secret = rt.GatewayAPISecret
	}
	clash := func() api.M {
		out := api.M{"ok": false, "driver": "legacy_ssh", "version": nil, "status_code": nil, "error": "无法连接网关 Clash API"}
		req, e := http.NewRequestWithContext(ctx, "GET", target+"/version", nil)
		if e != nil {
			return out
		}
		req.Header = gwdriver.Bearer(secret)
		resp, e := gwdriver.Client(5 * time.Second).Do(req)
		if resp != nil {
			out["status_code"] = resp.StatusCode
		}
		var data api.M
		if gwdriver.Read(resp, e, &data) == nil {
			ver := api.Or(api.S(data, "version"), "在线")
			out["ok"] = true
			out["version"] = api.Redact(ver, secret)
			out["error"] = nil
			if target == rt.GatewayAPIURL {
				s.Kernel.RecordClash(gen, ver)
			}
		}
		out["latency_ms"] = time.Since(start).Milliseconds()
		return out
	}
	if driver == "legacy_ssh" && !detect {
		if target == "" {
			return api.Bad("网关 Clash API 地址不能为空")
		}
		return clash(), nil
	}
	v := rt
	v.GatewayDriver = driver
	path := "/v1/info"
	if driver == "legacy_ssh" {
		v.RouterSSH = api.Or(api.S(b, "router_ssh"), rt.RouterSSH)
		if v.RouterSSH == "" {
			return api.M{"ok": false, "error": "请先配置网关 SSH 地址"}, nil
		}
		if _, addr := gwdriver.Target(v.RouterSSH); addr == "" {
			return api.Bad("网关 SSH 地址无效")
		}
		path = "/overlay"
	} else {
		if b["gateway_ctl_url"] != nil {
			v.GatewayCtlURL = strings.TrimRight(api.S(b, "gateway_ctl_url"), "/")
			if v.GatewayCtlURL != "" {
				v.GatewayCtlSocket = ""
			}
		}
		if b["gateway_ctl_socket"] != nil {
			v.GatewayCtlSocket = api.S(b, "gateway_ctl_socket")
		}
		if !validSocket(v.GatewayCtlSocket) || v.GatewayCtlURL != "" && !gwdriver.ValidURL(v.GatewayCtlURL) || v.GatewayCtlSocket == "" && v.GatewayCtlURL == "" && s.Local == nil {
			return api.Bad("跨机 HTTP 模式需要控制口地址")
		}
		v.GatewayCtlToken = api.S(b, "gateway_ctl_token")
		if v.GatewayCtlToken == "" {
			if v.GatewayCtlSocket != rt.GatewayCtlSocket || v.GatewayCtlURL != rt.GatewayCtlURL {
				return api.Bad("探测新控制口需显式输入密钥")
			}
			if b["use_saved_ctl_token"] != false {
				v.GatewayCtlToken = rt.GatewayCtlToken
				if v.GatewayCtlSocket != "" && (s.Local == nil || v.GatewayCtlURL != "") {
					v.GatewayCtlToken = s.Settings.EffectiveGatewayCtlToken(rt)
				}
			}
		}
	}
	d := s.For(v)
	info, e := d.Call(ctx, "GET", path, nil)
	active := api.Obj(info["active_config"])
	kernel := api.Obj(info["singbox"])
	out := api.M{
		"ok":              e == nil,
		"driver":          driver,
		"endpoint":        d.Metadata()["control_endpoint"],
		"latency_ms":      time.Since(start).Milliseconds(),
		"status_code":     nil,
		"version":         nil,
		"error":           nil,
		"network_mode":    info["network_mode"],
		"proxy_engine":    info["proxy_engine"],
		"lkg_available":   active["lkg_available"] == true,
		"singbox_version": kernel["version"],
		"singbox_tags":    api.Strings(kernel["tags"]),
		"capabilities":    api.Default(kernel["capabilities"], api.M{}),
		"health":          nil,
		"clash_api_ok":    nil,
	}
	if e != nil {
		out["error"] = "无法连接网关控制口"
		return out, nil
	}
	if driver == "native_agent" {
		health, _ := d.Call(ctx, "GET", "/v1/healthz", nil)
		out["health"] = api.Copy(health, "ok", "status", "dataplane_ready", "singbox", "last_apply", "error")
		if driver == rt.GatewayDriver && v.GatewayCtlSocket == rt.GatewayCtlSocket && v.GatewayCtlURL == rt.GatewayCtlURL {
			s.Kernel.RecordInfo(gen, info, driver)
		}
	}
	out["status_code"] = 200
	out["version"] = "sing-box " + api.Or(api.S(kernel, "version"), "在线")
	if detect {
		ov := api.Obj(active["overlay"])
		out["config_path"] = api.Or(api.S(active, "path"), "/var/lib/policygate-gateway/config.json")
		out["preset"] = "native_gateway"
		out["agent_version"] = info["agent_version"]
		out["arch"] = info["arch"]
		out["commit_sha"] = api.S(active, "commit_sha")
		for key, def := range map[string]int{"tproxy_port": 7895, "dns_port": 1053, "mixed_port": 7890} {
			n := api.Int(ov[key])
			if n < 1 || n > 65535 {
				n = def
			}
			out[key] = n
		}
		cache := api.S(ov, "cache_file_path")
		out["cache_file_path"] = api.Or(cache, defaultCache)
		if driver == "legacy_ssh" {
			out["cache_file_path"] = ov["cache_file_path"]
			paths := strings.ToLower(api.S(active, "path") + "\n" + cache)
			switch {
			case strings.Contains(paths, "/policygate-gateway"):
				out["preset"] = "native_gateway"
			case strings.Contains(paths, "/momo/"):
				out["preset"] = "openwrt_momo"
			case strings.Contains(paths, "/var/lib/sing-box"), strings.Contains(paths, "/etc/sing-box"):
				out["preset"] = "linux_singbox"
			default:
				out["preset"] = "custom"
			}
		}
		out["clash_api_listen"] = api.Or(api.S(ov, "clash_api_listen"), defaultListen)
		out["clash_api_secret_set"] = ov["clash_api_secret_set"] == true
	} else if target != "" {
		out["clash_api_ok"] = clash()["ok"]
	}
	return out, nil
}

func (s *Service) unifi(r *http.Request, b api.M) (api.M, *api.Failure) {
	path := s.Config.UnifiEnvPath
	if r.Method != "POST" {
		s.ConfigWrite.Lock()
		defer s.ConfigWrite.Unlock()
	}
	if r.Method == "GET" {
		return s.Devices.View(), nil
	}
	if r.Method == "DELETE" {
		e := os.Remove(path)
		if e != nil && !os.IsNotExist(e) {
			return api.Fail(500, "删除失败")
		}
		s.Devices.Clear()
		out := s.Devices.View()
		out["ok"] = true
		out["deleted"] = e == nil
		return out, nil
	}
	if config.Unsafe(b) {
		return api.Bad("参数包含非法控制字符")
	}
	saved := devices.Load(path)
	old := saved.Host
	host := strings.TrimRight(api.S(b, "url"), "/")
	key := api.S(b, "api_key")
	site := api.S(b, "site")
	verify := b["verify_ssl"] == true
	if r.Method == "POST" {
		host = api.Or(host, old)
		site = api.Or(site, saved.Site)
		if b["verify_ssl"] == nil {
			verify = saved.Verify
		}
	} else if host == "" {
		return api.Fail(422, "请填写 UniFi 地址")
	}
	site = api.Or(site, "default")
	if !gwdriver.ValidURL(host) || strings.ContainsAny(site, " /") || site == "." || site == ".." {
		return api.Bad("UniFi 地址或站点无效")
	}
	if b["clear_api_key"] == true {
		key = ""
	} else if key == "" && b["use_saved_key"] != false && saved.Key != "" {
		if host != old {
			return api.Bad("探测新 UniFi 地址需显式输入密钥")
		}
		key = saved.Key
	}
	if r.Method == "PUT" {
		if config.WriteEnv(path, "UNIFI_HOST="+host, "UNIFI_API_KEY="+key, "UNIFI_SITE="+site, "UNIFI_VERIFY_SSL="+strconv.FormatBool(verify)) != nil {
			return api.Fail(500, "写入失败")
		}
		if old != host || saved.Site != site || key == "" {
			s.Devices.Clear()
		}
		return s.Devices.View(), nil
	}
	if key == "" {
		return api.Bad("请先填写 UniFi API Key")
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	clients, err := (devices.UniFi{Host: host, Site: site, Key: key, Verify: verify}).Clients(ctx)
	out := api.M{"ok": err == nil, "device_count": len(clients), "latency_ms": time.Since(start).Milliseconds(), "error": nil}
	if err != nil {
		out["error"] = "无法连接 UniFi 控制器"
	}
	return out, nil
}

func (s *Service) ikuai(r *http.Request, b api.M) (api.M, *api.Failure) {
	path := s.Config.IkuaiEnvPath
	if path == "" && s.SecretsDir != "" {
		path = filepath.Join(s.SecretsDir, "ikuai.env")
	}
	if r.Method != "POST" {
		s.ConfigWrite.Lock()
		defer s.ConfigWrite.Unlock()
	}
	if r.Method == "GET" {
		return s.Devices.IkuaiView(), nil
	}
	if r.Method == "DELETE" {
		existed := false
		if _, stErr := os.Stat(path); stErr == nil {
			existed = true
		}
		e := os.Remove(path)
		if e != nil && !os.IsNotExist(e) {
			return api.Fail(500, "删除失败")
		}
		// 若删除文件后环境变量 IKUAI_* 仍会触发自动生效，写入空配置屏蔽文件以真正停用同步。
		if path != "" && devices.LoadIkuai(path).Configured() {
			if config.WriteEnv(path,
				"IKUAI_AUTH_MODE=",
				"IKUAI_HOST=",
				"IKUAI_API_TOKEN=",
				"IKUAI_TOKEN=",
				"IKUAI_USERNAME=",
				"IKUAI_PASSWORD=",
				"IKUAI_VERIFY_SSL=false",
			) != nil {
				return api.Fail(500, "清除环境变量回退失败")
			}
			existed = true
		}
		s.Devices.ClearIkuai()
		out := s.Devices.IkuaiView()
		out["ok"] = true
		out["deleted"] = existed
		return out, nil
	}
	if config.Unsafe(b) {
		return api.Bad("参数包含非法控制字符")
	}
	saved := devices.LoadIkuai(path)
	old := saved.Host
	oldMode := saved.EffectiveAuthMode()

	rawMode := strings.TrimSpace(api.S(b, "auth_mode"))
	mode := devices.NormalizeIkuaiAuthMode(rawMode)
	if rawMode != "" && mode == "" {
		return api.Bad("不支持的爱快认证模式")
	}
	token := strings.TrimSpace(api.Or(api.S(b, "api_token"), api.S(b, "token")))
	username := api.S(b, "username")
	password := api.S(b, "password")
	if mode == "" {
		switch {
		case token != "" || b["use_saved_token"] == true || b["clear_token"] == true:
			mode = devices.IkuaiAuthModeToken
		case username != "" || password != "" || b["use_saved_password"] == true || b["clear_password"] == true:
			mode = devices.IkuaiAuthModePassword
		case saved.Configured():
			mode = oldMode
		default:
			mode = devices.IkuaiAuthModePassword
		}
	}

	host := strings.TrimRight(api.S(b, "url"), "/")
	if host != "" && !strings.Contains(host, "://") {
		if mode == devices.IkuaiAuthModeToken {
			host = "https://" + host
		} else {
			host = "http://" + host
		}
	}
	verify := b["verify_ssl"] == true
	if r.Method == "POST" {
		host = api.Or(host, old)
		if mode == devices.IkuaiAuthModePassword {
			username = api.Or(username, saved.Username)
		}
		if b["verify_ssl"] == nil {
			verify = saved.Verify
		}
	} else if host == "" {
		return api.Fail(422, "请填写爱快管理地址")
	}
	if !gwdriver.ValidURL(host) {
		return api.Bad("爱快管理地址无效")
	}

	if mode == devices.IkuaiAuthModeToken {
		if b["clear_token"] == true {
			token = ""
		} else if token == "" && b["use_saved_token"] != false && saved.Token != "" {
			if host != old || oldMode != devices.IkuaiAuthModeToken {
				return api.Bad("更换爱快地址时需重新输入 API 令牌")
			}
			token = saved.Token
		}
		if r.Method == "PUT" {
			if token == "" {
				return api.Fail(422, "请填写爱快个人 API 令牌")
			}
			if config.WriteEnv(path,
				"IKUAI_AUTH_MODE="+devices.IkuaiAuthModeToken,
				"IKUAI_HOST="+host,
				"IKUAI_API_TOKEN="+token,
				"IKUAI_VERIFY_SSL="+strconv.FormatBool(verify),
			) != nil {
				return api.Fail(500, "写入失败")
			}
			if old != host || oldMode != devices.IkuaiAuthModeToken {
				s.Devices.ClearIkuai()
			}
			return s.Devices.IkuaiView(), nil
		}
		if token == "" {
			return api.Bad("请先填写爱快个人 API 令牌")
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		clients, err := (devices.Ikuai{
			Host:     host,
			AuthMode: devices.IkuaiAuthModeToken,
			Token:    token,
			Verify:   verify,
		}).Clients(ctx)
		out := api.M{
			"ok":           err == nil,
			"auth_mode":    devices.IkuaiAuthModeToken,
			"device_count": len(clients),
			"latency_ms":   time.Since(start).Milliseconds(),
			"error":        nil,
		}
		if err != nil {
			out["error"] = err.Error()
		}
		return out, nil
	}

	if r.Method == "PUT" && username == "" {
		return api.Fail(422, "请填写爱快账号")
	}
	if b["clear_password"] == true {
		password = ""
	} else if password == "" && b["use_saved_password"] != false && saved.Password != "" {
		if host != old || username != saved.Username || oldMode != devices.IkuaiAuthModePassword {
			return api.Bad("更换爱快地址或账号时需显式输入密码")
		}
		password = saved.Password
	}
	if r.Method == "PUT" {
		if password == "" && b["clear_password"] != true {
			return api.Fail(422, "请填写爱快登录密码")
		}
		if config.WriteEnv(path,
			"IKUAI_AUTH_MODE="+devices.IkuaiAuthModePassword,
			"IKUAI_HOST="+host,
			"IKUAI_USERNAME="+username,
			"IKUAI_PASSWORD="+password,
			"IKUAI_VERIFY_SSL="+strconv.FormatBool(verify),
		) != nil {
			return api.Fail(500, "写入失败")
		}
		if old != host || oldMode != devices.IkuaiAuthModePassword || saved.Username != username || password == "" {
			s.Devices.ClearIkuai()
		}
		return s.Devices.IkuaiView(), nil
	}
	if username == "" || password == "" {
		return api.Bad("请先填写爱快账号和密码")
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	clients, err := (devices.Ikuai{
		Host:     host,
		AuthMode: devices.IkuaiAuthModePassword,
		Username: username,
		Password: password,
		Verify:   verify,
	}).Clients(ctx)
	out := api.M{
		"ok":           err == nil,
		"auth_mode":    devices.IkuaiAuthModePassword,
		"device_count": len(clients),
		"latency_ms":   time.Since(start).Milliseconds(),
		"error":        nil,
	}
	if err != nil {
		out["error"] = err.Error()
	}
	return out, nil
}
