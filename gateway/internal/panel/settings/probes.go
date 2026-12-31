package settings

import (
	"context"
	"io/fs"
	"maps"
	"math"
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
	"policygate/gateway/internal/panel/store"
)

func (s *Service) ssh(r *http.Request, b api.M) (api.M, *api.Failure) {
	gen := s.Settings.Generation()
	epoch := s.Kernel.ProbeEpoch()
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
			s.Kernel.RecordInfoAt(gen, epoch, api.M{"singbox": api.M{"version": result["singbox_semver"], "tags": result["singbox_tags"], "tags_known": result["tags_known"]}}, "legacy_ssh")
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
	epoch := s.Kernel.ProbeEpoch()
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
				s.Kernel.RecordClashAt(gen, epoch, ver)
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
			s.Kernel.RecordInfoAt(gen, epoch, info, driver)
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

func parseOpenWrtPort(raw any) (int, bool) {
	if raw == nil {
		return 0, true
	}
	switch v := raw.(type) {
	case float64:
		if math.Trunc(v) != v || v < 1 || v > 65535 {
			return 0, false
		}
		return int(v), true
	case int:
		if v < 1 || v > 65535 {
			return 0, false
		}
		return v, true
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, true
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func buildOpenWrtTestResponse(authMode string, start time.Time, probeRes devices.OpenWrtProbeResult, probeErr error) api.M {
	out := api.M{
		"ok":                       probeErr == nil,
		"auth_mode":                authMode,
		"device_count":             len(probeRes.Clients),
		"named_count":              probeRes.NamedCount,
		"latency_ms":               time.Since(start).Milliseconds(),
		"host_key_saved":           probeRes.HostKeySaved,
		"host_key_mismatch":        probeRes.HostKeyMismatch,
		"host_key_fingerprint":     probeRes.HostKeyFingerprint,
		"old_host_key_fingerprint": probeRes.OldHostKeyFingerprint,
		"sources_present":          probeRes.SourcesPresent,
		"sample_devices":           probeRes.SampleDevices,
		"error":                    nil,
	}
	if probeErr != nil {
		out["error"] = probeErr.Error()
	}
	return out
}

func saveOpenWrtFiles(envPath, keyFile string, envLines []string, pastedKey string, writePastedKey bool) *api.Failure {
	var prevKey []byte
	prevKeyExisted := false
	if keyFile != "" {
		if st, err := os.Lstat(keyFile); err == nil {
			if !st.Mode().IsRegular() {
				return &api.Failure{Status: 500, Detail: "现有 SSH 私钥路径非常规文件"}
			}
			raw, rerr := store.ReadFile(filepath.Dir(keyFile), filepath.Base(keyFile))
			if rerr != nil {
				return &api.Failure{Status: 500, Detail: "读取原 SSH 私钥失败"}
			}
			prevKey = raw
			prevKeyExisted = true
		} else if !os.IsNotExist(err) {
			return &api.Failure{Status: 500, Detail: "检查原 SSH 私钥失败"}
		}
	}

	rollbackKey := func() {
		if keyFile == "" {
			return
		}
		if prevKeyExisted {
			_ = store.AtomicWriteMode(keyFile, prevKey, 0600)
		} else {
			_ = os.Remove(keyFile)
		}
	}

	if writePastedKey {
		if keyFile != "" {
			if err := os.MkdirAll(filepath.Dir(keyFile), 0700); err != nil {
				return &api.Failure{Status: 500, Detail: "创建密钥目录失败"}
			}
			if err := store.AtomicWriteMode(keyFile, []byte(strings.TrimSpace(pastedKey)+"\n"), 0600); err != nil {
				return &api.Failure{Status: 500, Detail: "写入 SSH 私钥失败"}
			}
		}
		if config.WriteEnv(envPath, envLines...) != nil {
			rollbackKey()
			return &api.Failure{Status: 500, Detail: "写入失败"}
		}
		return nil
	}

	var prevEnv []byte
	var prevEnvMode fs.FileMode = 0600
	prevEnvExisted := false
	if envPath != "" {
		if st, err := os.Lstat(envPath); err == nil && st.Mode().IsRegular() {
			if raw, rerr := os.ReadFile(envPath); rerr == nil {
				prevEnv = raw
				prevEnvExisted = true
				if m := st.Mode().Perm(); m != 0 {
					prevEnvMode = m
				}
			}
		}
	}
	// 先确保 openwrt.env 写入成功，再清理旧 openwrt_id，避免写失败丢失原密钥。
	if config.WriteEnv(envPath, envLines...) != nil {
		return &api.Failure{Status: 500, Detail: "写入失败"}
	}
	if keyFile != "" && prevKeyExisted {
		if err := os.Remove(keyFile); err != nil && !os.IsNotExist(err) {
			if prevEnvExisted {
				_ = store.AtomicWriteMode(envPath, prevEnv, prevEnvMode)
			} else {
				_ = os.Remove(envPath)
			}
			return &api.Failure{Status: 500, Detail: "清理旧 SSH 私钥失败"}
		}
	}
	return nil
}

func (s *Service) openwrt(r *http.Request, b api.M) (api.M, *api.Failure) {
	envPath := s.Config.OpenWrtEnvPath
	if envPath == "" && s.SecretsDir != "" {
		envPath = filepath.Join(s.SecretsDir, "openwrt.env")
	}
	keyDir := s.SecretsDir
	if keyDir == "" && envPath != "" {
		keyDir = filepath.Dir(envPath)
	}
	keyFile := ""
	knownHostsPath := ""
	if keyDir != "" {
		keyFile = filepath.Join(keyDir, "openwrt_id")
		knownHostsPath = filepath.Join(keyDir, "openwrt_known_hosts")
	}

	if r.Method != "POST" {
		s.ConfigWrite.Lock()
		defer s.ConfigWrite.Unlock()
	}
	if r.Method == "GET" {
		return s.Devices.OpenWrtView(), nil
	}
	if r.Method == "DELETE" {
		existed := false
		if envPath != "" {
			if _, stErr := os.Lstat(envPath); stErr == nil {
				existed = true
			}
			if e := os.Remove(envPath); e != nil && !os.IsNotExist(e) {
				return api.Fail(500, "删除失败")
			}
		}
		if keyFile != "" {
			if _, stErr := os.Lstat(keyFile); stErr == nil {
				existed = true
			}
			if e := os.Remove(keyFile); e != nil && !os.IsNotExist(e) {
				return api.Fail(500, "删除 SSH 私钥文件失败")
			}
		}
		// 若删除文件后环境变量 OPENWRT_* 仍会触发自动生效，写入 0600 空屏蔽文件防止复活。
		if envPath != "" && devices.LoadOpenWrt(envPath, s.SecretsDir).Configured() {
			if config.WriteEnv(envPath,
				"OPENWRT_AUTH_MODE=",
				"OPENWRT_HOST=",
				"OPENWRT_PORT=",
				"OPENWRT_USERNAME=",
				"OPENWRT_PASSWORD=",
				"OPENWRT_KEY_SOURCE=",
				"OPENWRT_KEY_PATH=",
			) != nil {
				return api.Fail(500, "清除环境变量回退失败")
			}
			existed = true
		}
		s.Devices.ClearOpenWrt()
		out := s.Devices.OpenWrtView()
		out["ok"] = true
		out["deleted"] = existed
		return out, nil
	}

	// private_key 为合法多行 PEM/OpenSSH，单独校验；其余字段严格走 config.Unsafe。
	checked := maps.Clone(b)
	delete(checked, "private_key")
	if config.Unsafe(checked) {
		return api.Bad("参数包含非法控制字符")
	}
	rawPrivateKey := ""
	if v, ok := b["private_key"]; ok && v != nil {
		str, ok := v.(string)
		if !ok {
			return api.Bad("SSH 私钥格式无效")
		}
		rawPrivateKey = str
	}

	resetHostKey := b["reset_host_key"] == true
	expectedHostKeyFP := strings.TrimSpace(api.S(b, "expected_host_key_fingerprint"))
	if resetHostKey && expectedHostKeyFP == "" {
		return api.Bad("重新信任主机指纹前，请先执行「测试 OpenWrt」确认新的 SSH 主机指纹")
	}

	saved := devices.LoadOpenWrt(envPath, s.SecretsDir)
	oldMode := saved.EffectiveAuthMode()

	rawMode := strings.TrimSpace(api.S(b, "auth_mode"))
	mode := devices.NormalizeOpenWrtAuthMode(rawMode)
	if rawMode != "" && mode == "" {
		return api.Bad("不支持的 OpenWrt SSH 认证模式")
	}
	if mode == "" {
		switch {
		case api.S(b, "password") != "" || b["use_saved_password"] == true || b["clear_password"] == true:
			mode = devices.OpenWrtAuthModePassword
		case strings.TrimSpace(rawPrivateKey) != "" || api.S(b, "key_source") != "" || api.S(b, "key_path") != "" || b["use_saved_private_key"] == true || b["clear_private_key"] == true:
			mode = devices.OpenWrtAuthModeKey
		case saved.Configured():
			mode = oldMode
		default:
			mode = devices.OpenWrtAuthModeKey
		}
	}

	rawPort, portOK := parseOpenWrtPort(b["port"])
	if !portOK {
		return api.Bad("SSH 端口必须在 1 到 65535 之间")
	}
	rawHost := strings.TrimSpace(api.S(b, "host"))
	rawUser := strings.TrimSpace(api.S(b, "username"))
	if r.Method == "POST" {
		if rawHost == "" {
			rawHost = saved.Host
		}
		if rawPort == 0 && rawHost == saved.Host && saved.Port > 0 {
			rawPort = saved.Port
		}
		if rawUser == "" {
			rawUser = saved.Username
		}
	} else if rawHost == "" {
		return api.Fail(422, "请填写 OpenWrt 路由器地址")
	}
	if rawHost == "" {
		return api.Fail(422, "请填写 OpenWrt 路由器地址")
	}

	host, port, username, err := devices.ParseOpenWrtEndpoint(rawHost, rawPort, rawUser)
	if err != nil {
		return api.Bad(err.Error())
	}

	sameTarget := saved.Host != "" &&
		host == saved.Host &&
		port == saved.EffectivePort() &&
		username == saved.EffectiveUsername() &&
		mode == oldMode

	verifyRetrust := func(candidate devices.OpenWrt) *api.Failure {
		probeRes, probeErr := candidate.Probe(r.Context(), devices.OpenWrtProbeOptions{
			TrustUnknown:               true,
			ResetHostKey:               true,
			ExpectedHostKeyFingerprint: expectedHostKeyFP,
		})
		if probeErr != nil {
			if probeRes.HostKeyMismatch {
				return &api.Failure{Status: 409, Detail: probeErr.Error()}
			}
			return &api.Failure{Status: 400, Detail: probeErr.Error()}
		}
		return nil
	}

	if mode == devices.OpenWrtAuthModeKey {
		rawKS := strings.TrimSpace(api.S(b, "key_source"))
		keySource := devices.NormalizeOpenWrtKeySource(rawKS)
		if rawKS != "" && keySource == "" {
			return api.Bad("不支持的 SSH 私钥来源")
		}
		if keySource == "" {
			switch {
			case api.S(b, "key_path") != "":
				keySource = devices.OpenWrtKeySourcePath
			case strings.TrimSpace(rawPrivateKey) != "":
				keySource = devices.OpenWrtKeySourcePasted
			case oldMode == devices.OpenWrtAuthModeKey && saved.EffectiveKeySource() != "":
				keySource = saved.EffectiveKeySource()
			default:
				keySource = devices.OpenWrtKeySourcePasted
			}
		}

		privKey := ""
		keyPath := ""
		clearKey := b["clear_private_key"] == true

		switch keySource {
		case devices.OpenWrtKeySourcePasted:
			savedPastedKey := ""
			if oldMode == devices.OpenWrtAuthModeKey && saved.EffectiveKeySource() == devices.OpenWrtKeySourcePasted {
				savedPastedKey = saved.PrivateKey
			}
			privKey = rawPrivateKey
			if clearKey {
				privKey = ""
			} else if strings.TrimSpace(privKey) == "" && b["use_saved_private_key"] != false && (savedPastedKey != "" || b["use_saved_private_key"] == true) {
				if !sameTarget {
					return api.Bad("更换 OpenWrt 主机、端口、用户名或认证模式时需重新输入 SSH 私钥")
				}
				if savedPastedKey == "" {
					if r.Method == "PUT" {
						return api.Fail(422, "请粘贴 OpenWrt SSH 私钥")
					}
					return api.Bad("请先粘贴 OpenWrt SSH 私钥")
				}
				privKey = savedPastedKey
			}
			if strings.TrimSpace(privKey) != "" {
				if _, _, err := devices.ValidatePrivateKey(privKey); err != nil {
					return api.Bad(err.Error())
				}
			}
		case devices.OpenWrtKeySourceManaged:
			k, err := devices.LoadManagedOpenWrtKey(keyDir)
			if err != nil {
				return api.Fail(422, err.Error())
			}
			if _, _, err := devices.ValidatePrivateKey(k); err != nil {
				return api.Bad(err.Error())
			}
			privKey = k
		case devices.OpenWrtKeySourcePath:
			keyPath = strings.TrimSpace(api.S(b, "key_path"))
			if keyPath == "" && r.Method == "POST" && sameTarget && saved.EffectiveKeySource() == devices.OpenWrtKeySourcePath {
				keyPath = saved.KeyPath
			}
			if keyPath == "" {
				return api.Fail(422, "请填写 OpenWrt SSH 私钥文件路径")
			}
			if devices.IsReservedOpenWrtKeyPath(keyPath, keyDir) {
				return api.Bad("该路径为系统托管粘贴密钥路径，请直接使用「粘贴私钥」模式，或选择其他独立私钥文件路径")
			}
			k, _, _, err := devices.ReadAndValidateOpenWrtKeyPath(keyPath)
			if err != nil {
				return api.Bad(err.Error())
			}
			privKey = k
		}

		candidate := devices.OpenWrt{
			Host:           host,
			Port:           port,
			Username:       username,
			AuthMode:       devices.OpenWrtAuthModeKey,
			KeySource:      keySource,
			KeyPath:        keyPath,
			PrivateKey:     privKey,
			SecretsDir:     keyDir,
			KnownHostsPath: knownHostsPath,
			DialContext:    s.openwrtDialContext,
		}

		if r.Method == "PUT" {
			if keySource == devices.OpenWrtKeySourcePasted && strings.TrimSpace(privKey) == "" && !clearKey {
				return api.Fail(422, "请粘贴 OpenWrt SSH 私钥")
			}
			if resetHostKey {
				if clearKey || strings.TrimSpace(privKey) == "" {
					return api.Bad("清空凭据时无法同时重新信任主机指纹")
				}
				if fail := verifyRetrust(candidate); fail != nil {
					return nil, fail
				}
			}
			envLines := []string{
				"OPENWRT_AUTH_MODE=" + devices.OpenWrtAuthModeKey,
				"OPENWRT_HOST=" + host,
				"OPENWRT_PORT=" + strconv.Itoa(port),
				"OPENWRT_USERNAME=" + username,
				"OPENWRT_KEY_SOURCE=" + keySource,
			}
			if keySource == devices.OpenWrtKeySourcePath {
				envLines = append(envLines, "OPENWRT_KEY_PATH="+keyPath)
			}
			writePasted := keySource == devices.OpenWrtKeySourcePasted && !clearKey
			if fail := saveOpenWrtFiles(envPath, keyFile, envLines, privKey, writePasted); fail != nil {
				return nil, fail
			}
			if !sameTarget || clearKey || saved.EffectiveKeySource() != keySource || saved.KeyPath != keyPath || saved.PrivateKey != privKey {
				s.Devices.ClearOpenWrt()
			}
			return s.Devices.OpenWrtView(), nil
		}

		if strings.TrimSpace(privKey) == "" {
			return api.Bad("请先提供有效的 SSH 私钥")
		}
		start := time.Now()
		probeRes, probeErr := candidate.Probe(r.Context(), devices.OpenWrtProbeOptions{
			TrustUnknown:               b["trust_host_key"] != false,
			ResetHostKey:               resetHostKey,
			ExpectedHostKeyFingerprint: expectedHostKeyFP,
		})
		return buildOpenWrtTestResponse(devices.OpenWrtAuthModeKey, start, probeRes, probeErr), nil
	}

	// password 模式
	password := api.S(b, "password")
	clearPassword := b["clear_password"] == true
	if clearPassword {
		password = ""
	} else if password == "" && b["use_saved_password"] != false && (saved.Password != "" || b["use_saved_password"] == true) {
		if !sameTarget {
			return api.Bad("更换 OpenWrt 主机、端口、用户名或认证模式时需显式输入 SSH 密码")
		}
		if saved.Password == "" {
			if r.Method == "PUT" {
				return api.Fail(422, "请填写 OpenWrt SSH 密码")
			}
			return api.Bad("请先填写 OpenWrt SSH 密码")
		}
		password = saved.Password
	}

	candidate := devices.OpenWrt{
		Host:           host,
		Port:           port,
		Username:       username,
		AuthMode:       devices.OpenWrtAuthModePassword,
		Password:       password,
		SecretsDir:     keyDir,
		KnownHostsPath: knownHostsPath,
		DialContext:    s.openwrtDialContext,
	}

	if r.Method == "PUT" {
		if password == "" && !clearPassword {
			return api.Fail(422, "请填写 OpenWrt SSH 密码")
		}
		if resetHostKey {
			if clearPassword || password == "" {
				return api.Bad("清空凭据时无法同时重新信任主机指纹")
			}
			if fail := verifyRetrust(candidate); fail != nil {
				return nil, fail
			}
		}
		envLines := []string{
			"OPENWRT_AUTH_MODE=" + devices.OpenWrtAuthModePassword,
			"OPENWRT_HOST=" + host,
			"OPENWRT_PORT=" + strconv.Itoa(port),
			"OPENWRT_USERNAME=" + username,
			"OPENWRT_PASSWORD=" + password,
		}
		if fail := saveOpenWrtFiles(envPath, keyFile, envLines, "", false); fail != nil {
			return nil, fail
		}
		if !sameTarget || clearPassword || password == "" || saved.Password != password {
			s.Devices.ClearOpenWrt()
		}
		return s.Devices.OpenWrtView(), nil
	}

	if password == "" {
		return api.Bad("请先填写 OpenWrt SSH 密码")
	}
	start := time.Now()
	probeRes, probeErr := candidate.Probe(r.Context(), devices.OpenWrtProbeOptions{
		TrustUnknown:               b["trust_host_key"] != false,
		ResetHostKey:               resetHostKey,
		ExpectedHostKeyFingerprint: expectedHostKeyFP,
	})
	return buildOpenWrtTestResponse(devices.OpenWrtAuthModePassword, start, probeRes, probeErr), nil
}

func buildASUSTestResponse(authMode string, start time.Time, probeRes devices.ASUSProbeResult, probeErr error) api.M {
	out := api.M{
		"ok":                       probeErr == nil,
		"auth_mode":                authMode,
		"device_count":             len(probeRes.Clients),
		"online_count":             probeRes.OnlineCount,
		"named_count":              probeRes.NamedCount,
		"router_model":             probeRes.RouterModel,
		"latency_ms":               time.Since(start).Milliseconds(),
		"host_key_saved":           probeRes.HostKeySaved,
		"host_key_mismatch":        probeRes.HostKeyMismatch,
		"host_key_fingerprint":     probeRes.HostKeyFingerprint,
		"old_host_key_fingerprint": probeRes.OldHostKeyFingerprint,
		"sources_present":          probeRes.SourcesPresent,
		"sample_devices":           probeRes.SampleDevices,
		"error":                    nil,
	}
	if probeErr != nil {
		out["error"] = probeErr.Error()
	}
	return out
}

func (s *Service) asus(r *http.Request, b api.M) (api.M, *api.Failure) {
	envPath := s.Config.ASUSEnvPath
	if envPath == "" && s.SecretsDir != "" {
		envPath = filepath.Join(s.SecretsDir, "asus.env")
	}
	keyDir := s.SecretsDir
	if keyDir == "" && envPath != "" {
		keyDir = filepath.Dir(envPath)
	}
	keyFile := ""
	knownHostsPath := ""
	if keyDir != "" {
		keyFile = filepath.Join(keyDir, "asus_id")
		knownHostsPath = filepath.Join(keyDir, "asus_known_hosts")
	}

	if r.Method != "POST" {
		s.ConfigWrite.Lock()
		defer s.ConfigWrite.Unlock()
	}
	if r.Method == "GET" {
		return s.Devices.ASUSView(), nil
	}
	if r.Method == "DELETE" {
		existed := false
		if envPath != "" {
			if _, stErr := os.Lstat(envPath); stErr == nil {
				existed = true
			}
			if e := os.Remove(envPath); e != nil && !os.IsNotExist(e) {
				return api.Fail(500, "删除失败")
			}
		}
		if keyFile != "" {
			if _, stErr := os.Lstat(keyFile); stErr == nil {
				existed = true
			}
			if e := os.Remove(keyFile); e != nil && !os.IsNotExist(e) {
				return api.Fail(500, "删除 SSH 私钥文件失败")
			}
		}
		// 若删除文件后环境变量 ASUS_* 仍会触发自动生效，写入 0600 空屏蔽文件防止复活。
		if envPath != "" && devices.LoadASUS(envPath, s.SecretsDir).Configured() {
			if config.WriteEnv(envPath,
				"ASUS_AUTH_MODE=",
				"ASUS_HOST=",
				"ASUS_PORT=",
				"ASUS_USERNAME=",
				"ASUS_PASSWORD=",
				"ASUS_KEY_SOURCE=",
				"ASUS_KEY_PATH=",
				"ASUS_VERIFY_SSL=",
			) != nil {
				return api.Fail(500, "清除环境变量回退失败")
			}
			existed = true
		}
		s.Devices.ClearASUS()
		out := s.Devices.ASUSView()
		out["ok"] = true
		out["deleted"] = existed
		return out, nil
	}

	// private_key 为合法多行 PEM/OpenSSH，单独校验；其余字段严格走 config.Unsafe。
	checked := maps.Clone(b)
	delete(checked, "private_key")
	if config.Unsafe(checked) {
		return api.Bad("参数包含非法控制字符")
	}
	rawPrivateKey := ""
	if v, ok := b["private_key"]; ok && v != nil {
		str, ok := v.(string)
		if !ok {
			return api.Bad("SSH 私钥格式无效")
		}
		rawPrivateKey = str
	}

	resetHostKey := b["reset_host_key"] == true
	expectedHostKeyFP := strings.TrimSpace(api.S(b, "expected_host_key_fingerprint"))

	saved := devices.LoadASUS(envPath, s.SecretsDir)
	oldMode := saved.EffectiveAuthMode()

	rawMode := strings.TrimSpace(api.S(b, "auth_mode"))
	mode := devices.NormalizeASUSAuthMode(rawMode)
	if rawMode != "" && mode == "" {
		return api.Bad("不支持的华硕路由器认证模式")
	}
	rawHostInput := strings.TrimSpace(api.S(b, "host"))
	rawHostLower := strings.ToLower(rawHostInput)
	if mode == "" {
		switch {
		case strings.HasPrefix(rawHostLower, "http://") || strings.HasPrefix(rawHostLower, "https://"):
			mode = devices.ASUSAuthModeHTTP
		case strings.TrimSpace(rawPrivateKey) != "" || api.S(b, "key_source") != "" || api.S(b, "key_path") != "" || b["use_saved_private_key"] == true || b["clear_private_key"] == true:
			mode = devices.ASUSAuthModeKey
		case b["verify_ssl"] != nil:
			mode = devices.ASUSAuthModeHTTP
		case api.S(b, "password") != "" || b["use_saved_password"] == true || b["clear_password"] == true:
			if saved.Configured() && oldMode == devices.ASUSAuthModeHTTP {
				mode = devices.ASUSAuthModeHTTP
			} else {
				mode = devices.ASUSAuthModePassword
			}
		case saved.Configured():
			mode = oldMode
		default:
			mode = devices.ASUSAuthModeKey
		}
	}

	if mode == devices.ASUSAuthModeHTTP {
		rawHost := rawHostInput
		rawUser := strings.TrimSpace(api.S(b, "username"))
		if r.Method == "POST" {
			if rawHost == "" && oldMode == devices.ASUSAuthModeHTTP {
				rawHost = saved.Host
			} else if rawHost == "" && saved.Host != "" {
				rawHost = saved.Host
			}
			if rawUser == "" {
				rawUser = saved.Username
			}
		}
		if rawHost == "" {
			return api.Fail(422, "请填写华硕路由器 WebUI 地址")
		}
		hostURL, username, err := devices.ParseASUSHTTPURL(rawHost, rawUser)
		if err != nil {
			return api.Bad(err.Error())
		}
		verifySSL := b["verify_ssl"] == true
		if r.Method == "POST" && b["verify_ssl"] == nil && oldMode == devices.ASUSAuthModeHTTP {
			verifySSL = saved.VerifySSL
		}
		sameTarget := saved.Host != "" &&
			hostURL == saved.Host &&
			username == saved.EffectiveUsername() &&
			oldMode == devices.ASUSAuthModeHTTP

		password := api.S(b, "password")
		clearPassword := b["clear_password"] == true
		if clearPassword {
			password = ""
		} else if password == "" && b["use_saved_password"] != false && (saved.Password != "" || b["use_saved_password"] == true) {
			if !sameTarget {
				return api.Bad("更换华硕路由器地址、用户名或认证模式时需显式输入 WebUI 密码")
			}
			if saved.Password == "" {
				if r.Method == "PUT" {
					return api.Fail(422, "请填写华硕路由器 WebUI 密码")
				}
				return api.Bad("请先填写华硕路由器 WebUI 密码")
			}
			password = saved.Password
		}

		candidate := devices.ASUS{
			Host:           hostURL,
			Port:           devices.DefaultASUSPort,
			Username:       username,
			AuthMode:       devices.ASUSAuthModeHTTP,
			Password:       password,
			VerifySSL:      verifySSL,
			SecretsDir:     keyDir,
			KnownHostsPath: knownHostsPath,
			DialContext:    s.asusDialContext,
		}

		if r.Method == "PUT" {
			if password == "" && !clearPassword {
				return api.Fail(422, "请填写华硕路由器 WebUI 密码")
			}
			envLines := []string{
				"ASUS_AUTH_MODE=" + devices.ASUSAuthModeHTTP,
				"ASUS_HOST=" + hostURL,
				"ASUS_USERNAME=" + username,
				"ASUS_PASSWORD=" + password,
				"ASUS_VERIFY_SSL=" + strconv.FormatBool(verifySSL),
			}
			if fail := saveOpenWrtFiles(envPath, keyFile, envLines, "", false); fail != nil {
				return nil, fail
			}
			if !sameTarget || clearPassword || password == "" || saved.Password != password || saved.VerifySSL != verifySSL {
				s.Devices.ClearASUS()
			}
			return s.Devices.ASUSView(), nil
		}

		if password == "" {
			return api.Bad("请先填写华硕路由器 WebUI 密码")
		}
		start := time.Now()
		probeRes, probeErr := candidate.Probe(r.Context(), devices.ASUSProbeOptions{})
		return buildASUSTestResponse(devices.ASUSAuthModeHTTP, start, probeRes, probeErr), nil
	}

	if resetHostKey && expectedHostKeyFP == "" {
		return api.Bad("重新信任主机指纹前，请先执行「测试华硕路由器」确认新的 SSH 主机指纹")
	}

	rawPort, portOK := parseOpenWrtPort(b["port"])
	if !portOK {
		return api.Bad("SSH 端口必须在 1 到 65535 之间")
	}
	rawHost := rawHostInput
	rawUser := strings.TrimSpace(api.S(b, "username"))
	if r.Method == "POST" {
		if rawHost == "" && oldMode != devices.ASUSAuthModeHTTP {
			rawHost = saved.Host
		}
		if rawPort == 0 && oldMode != devices.ASUSAuthModeHTTP && rawHost == saved.Host && saved.Port > 0 {
			rawPort = saved.Port
		}
		if rawUser == "" {
			rawUser = saved.Username
		}
	} else if rawHost == "" {
		return api.Fail(422, "请填写华硕路由器地址")
	}
	if rawHost == "" {
		return api.Fail(422, "请填写华硕路由器地址")
	}

	host, port, username, err := devices.ParseASUSEndpoint(rawHost, rawPort, rawUser)
	if err != nil {
		return api.Bad(err.Error())
	}

	sameTarget := saved.Host != "" &&
		host == saved.Host &&
		port == saved.EffectivePort() &&
		username == saved.EffectiveUsername() &&
		mode == oldMode

	verifyRetrust := func(candidate devices.ASUS) *api.Failure {
		probeRes, probeErr := candidate.Probe(r.Context(), devices.ASUSProbeOptions{
			TrustUnknown:               true,
			ResetHostKey:               true,
			ExpectedHostKeyFingerprint: expectedHostKeyFP,
		})
		if probeErr != nil {
			if probeRes.HostKeyMismatch {
				return &api.Failure{Status: 409, Detail: probeErr.Error()}
			}
			return &api.Failure{Status: 400, Detail: probeErr.Error()}
		}
		return nil
	}

	if mode == devices.ASUSAuthModeKey {
		rawKS := strings.TrimSpace(api.S(b, "key_source"))
		keySource := devices.NormalizeASUSKeySource(rawKS)
		if rawKS != "" && keySource == "" {
			return api.Bad("不支持的 SSH 私钥来源")
		}
		if keySource == "" {
			switch {
			case api.S(b, "key_path") != "":
				keySource = devices.ASUSKeySourcePath
			case strings.TrimSpace(rawPrivateKey) != "":
				keySource = devices.ASUSKeySourcePasted
			case oldMode == devices.ASUSAuthModeKey && saved.EffectiveKeySource() != "":
				keySource = saved.EffectiveKeySource()
			default:
				keySource = devices.ASUSKeySourcePasted
			}
		}

		privKey := ""
		keyPath := ""
		clearKey := b["clear_private_key"] == true

		switch keySource {
		case devices.ASUSKeySourcePasted:
			savedPastedKey := ""
			if oldMode == devices.ASUSAuthModeKey && saved.EffectiveKeySource() == devices.ASUSKeySourcePasted {
				savedPastedKey = saved.PrivateKey
			}
			privKey = rawPrivateKey
			if clearKey {
				privKey = ""
			} else if strings.TrimSpace(privKey) == "" && b["use_saved_private_key"] != false && (savedPastedKey != "" || b["use_saved_private_key"] == true) {
				if !sameTarget {
					return api.Bad("更换华硕路由器主机、端口、用户名或认证模式时需重新输入 SSH 私钥")
				}
				if savedPastedKey == "" {
					if r.Method == "PUT" {
						return api.Fail(422, "请粘贴华硕路由器 SSH 私钥")
					}
					return api.Bad("请先粘贴华硕路由器 SSH 私钥")
				}
				privKey = savedPastedKey
			}
			if strings.TrimSpace(privKey) != "" {
				if _, _, err := devices.ValidateASUSPrivateKey(privKey); err != nil {
					return api.Bad(err.Error())
				}
			}
		case devices.ASUSKeySourceManaged:
			k, err := devices.LoadManagedASUSKey(keyDir)
			if err != nil {
				return api.Fail(422, err.Error())
			}
			if _, _, err := devices.ValidateASUSPrivateKey(k); err != nil {
				return api.Bad(err.Error())
			}
			privKey = k
		case devices.ASUSKeySourcePath:
			keyPath = strings.TrimSpace(api.S(b, "key_path"))
			if keyPath == "" && r.Method == "POST" && sameTarget && saved.EffectiveKeySource() == devices.ASUSKeySourcePath {
				keyPath = saved.KeyPath
			}
			if keyPath == "" {
				return api.Fail(422, "请填写华硕路由器 SSH 私钥文件路径")
			}
			if devices.IsReservedASUSKeyPath(keyPath, keyDir) {
				return api.Bad("该路径为系统托管粘贴密钥路径，请直接使用「粘贴私钥」模式，或选择其他独立私钥文件路径")
			}
			k, _, _, err := devices.ReadAndValidateASUSKeyPath(keyPath)
			if err != nil {
				return api.Bad(err.Error())
			}
			privKey = k
		}

		candidate := devices.ASUS{
			Host:           host,
			Port:           port,
			Username:       username,
			AuthMode:       devices.ASUSAuthModeKey,
			KeySource:      keySource,
			KeyPath:        keyPath,
			PrivateKey:     privKey,
			SecretsDir:     keyDir,
			KnownHostsPath: knownHostsPath,
			DialContext:    s.asusDialContext,
		}

		if r.Method == "PUT" {
			if keySource == devices.ASUSKeySourcePasted && strings.TrimSpace(privKey) == "" && !clearKey {
				return api.Fail(422, "请粘贴华硕路由器 SSH 私钥")
			}
			if resetHostKey {
				if clearKey || strings.TrimSpace(privKey) == "" {
					return api.Bad("清空凭据时无法同时重新信任主机指纹")
				}
				if fail := verifyRetrust(candidate); fail != nil {
					return nil, fail
				}
			}
			envLines := []string{
				"ASUS_AUTH_MODE=" + devices.ASUSAuthModeKey,
				"ASUS_HOST=" + host,
				"ASUS_PORT=" + strconv.Itoa(port),
				"ASUS_USERNAME=" + username,
				"ASUS_KEY_SOURCE=" + keySource,
			}
			if keySource == devices.ASUSKeySourcePath {
				envLines = append(envLines, "ASUS_KEY_PATH="+keyPath)
			}
			writePasted := keySource == devices.ASUSKeySourcePasted && !clearKey
			if fail := saveOpenWrtFiles(envPath, keyFile, envLines, privKey, writePasted); fail != nil {
				return nil, fail
			}
			if !sameTarget || clearKey || saved.EffectiveKeySource() != keySource || saved.KeyPath != keyPath || saved.PrivateKey != privKey {
				s.Devices.ClearASUS()
			}
			return s.Devices.ASUSView(), nil
		}

		if strings.TrimSpace(privKey) == "" {
			return api.Bad("请先提供有效的 SSH 私钥")
		}
		start := time.Now()
		probeRes, probeErr := candidate.Probe(r.Context(), devices.ASUSProbeOptions{
			TrustUnknown:               b["trust_host_key"] != false,
			ResetHostKey:               resetHostKey,
			ExpectedHostKeyFingerprint: expectedHostKeyFP,
		})
		return buildASUSTestResponse(devices.ASUSAuthModeKey, start, probeRes, probeErr), nil
	}

	// password 模式
	password := api.S(b, "password")
	clearPassword := b["clear_password"] == true
	if clearPassword {
		password = ""
	} else if password == "" && b["use_saved_password"] != false && (saved.Password != "" || b["use_saved_password"] == true) {
		if !sameTarget {
			return api.Bad("更换华硕路由器主机、端口、用户名或认证模式时需显式输入 SSH 密码")
		}
		if saved.Password == "" {
			if r.Method == "PUT" {
				return api.Fail(422, "请填写华硕路由器 SSH 密码")
			}
			return api.Bad("请先填写华硕路由器 SSH 密码")
		}
		password = saved.Password
	}

	candidate := devices.ASUS{
		Host:           host,
		Port:           port,
		Username:       username,
		AuthMode:       devices.ASUSAuthModePassword,
		Password:       password,
		SecretsDir:     keyDir,
		KnownHostsPath: knownHostsPath,
		DialContext:    s.asusDialContext,
	}

	if r.Method == "PUT" {
		if password == "" && !clearPassword {
			return api.Fail(422, "请填写华硕路由器 SSH 密码")
		}
		if resetHostKey {
			if clearPassword || password == "" {
				return api.Bad("清空凭据时无法同时重新信任主机指纹")
			}
			if fail := verifyRetrust(candidate); fail != nil {
				return nil, fail
			}
		}
		envLines := []string{
			"ASUS_AUTH_MODE=" + devices.ASUSAuthModePassword,
			"ASUS_HOST=" + host,
			"ASUS_PORT=" + strconv.Itoa(port),
			"ASUS_USERNAME=" + username,
			"ASUS_PASSWORD=" + password,
		}
		if fail := saveOpenWrtFiles(envPath, keyFile, envLines, "", false); fail != nil {
			return nil, fail
		}
		if !sameTarget || clearPassword || password == "" || saved.Password != password {
			s.Devices.ClearASUS()
		}
		return s.Devices.ASUSView(), nil
	}

	if password == "" {
		return api.Bad("请先填写华硕路由器 SSH 密码")
	}
	start := time.Now()
	probeRes, probeErr := candidate.Probe(r.Context(), devices.ASUSProbeOptions{
		TrustUnknown:               b["trust_host_key"] != false,
		ResetHostKey:               resetHostKey,
		ExpectedHostKeyFingerprint: expectedHostKeyFP,
	})
	return buildASUSTestResponse(devices.ASUSAuthModePassword, start, probeRes, probeErr), nil
}
