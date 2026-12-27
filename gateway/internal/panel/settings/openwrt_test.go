package settings

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/devices"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/traffic"
)

func genSettingsTestKey(t *testing.T) (string, ssh.PublicKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "settings-test")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk)), sshPub, ssh.FingerprintSHA256(sshPub)
}

func startSettingsMockOpenWrtSSH(t *testing.T, pubKey ssh.PublicKey, pass string) (func(ctx context.Context, network, addr string) (net.Conn, error), func() string, string) {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	initialFP := ssh.FingerprintSHA256(hostSigner.PublicKey())
	var mu sync.Mutex
	curSigner := hostSigner

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	fixture := "__PG_OWRT_BEGIN__\n__PG_OWRT_LEASES__\n__PG_OWRT_PRESENT__\n" +
		"1735200000 aa:bb:cc:dd:ee:01 192.0.2.41 LivingRoom-TV *\n" +
		"__PG_OWRT_ARP__\n__PG_OWRT_PRESENT__\n" +
		"IP address HW type Flags HW address Mask Device\n" +
		"192.0.2.41 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n" +
		"__PG_OWRT_UCI_DHCP__\n__PG_OWRT_PRESENT__\n" +
		"config host\n option name '客厅电视'\n option ip '192.0.2.41'\n option mac 'aa:bb:cc:dd:ee:01'\n" +
		"__PG_OWRT_END__\n"

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				cfg := &ssh.ServerConfig{
					PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if meta.User() == "root" && pubKey != nil && bytes.Equal(key.Marshal(), pubKey.Marshal()) {
							return nil, nil
						}
						return nil, fmt.Errorf("bad key")
					},
					PasswordCallback: func(meta ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
						if meta.User() == "root" && pass != "" && string(p) == pass {
							return nil, nil
						}
						return nil, fmt.Errorf("bad password")
					},
				}
				mu.Lock()
				cfg.AddHostKey(curSigner)
				mu.Unlock()
				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					channel, creqs, err := ch.Accept()
					if err != nil {
						return
					}
					for req := range creqs {
						if req.Type != "exec" {
							_ = req.Reply(false, nil)
							continue
						}
						_ = req.Reply(true, nil)
						_, _ = io.WriteString(channel, fixture)
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						channel.Close()
						return
					}
				}
			}(conn)
		}
	}()

	listenAddr := ln.Addr().String()
	dialFn := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, listenAddr)
	}

	rotateHostKey := func() string {
		_, nextPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		nextSigner, err := ssh.NewSignerFromKey(nextPriv)
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		curSigner = nextSigner
		mu.Unlock()
		return ssh.FingerprintSHA256(nextSigner.PublicKey())
	}
	return dialFn, rotateHostKey, initialFP
}

func TestOpenWrtSettingsLifecycleSecurityAndSyncRoute(t *testing.T) {
	const secretPass = "OpenWrtSSHSecret!2026"
	const sshHost = "192.0.2.41"
	const sshPort = 22
	privPEM, pubKey, keyFP := genSettingsTestKey(t)
	dialFn, rotateHostKey, initialHostFP := startSettingsMockOpenWrtSSH(t, pubKey, secretPass)

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owEnvPath := filepath.Join(st.SecretsDir, "openwrt.env")
	owKeyPath := filepath.Join(st.SecretsDir, "openwrt_id")
	cfg := config.Settings{
		DataDir:        st.DataDir,
		SecretsDir:     st.SecretsDir,
		UnifiEnvPath:   filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath:   filepath.Join(st.SecretsDir, "ikuai.env"),
		OpenWrtEnvPath: owEnvPath,
		AGHEnvPath:     filepath.Join(st.SecretsDir, "agh.env"),
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	reg.OpenWrtDialContext = dialFn
	svc := &Service{Manager: &gwdriver.Manager{State: state}, Devices: reg, openwrtDialContext: dialFn}

	collector, err := traffic.New(state, reg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()

	mux := http.NewServeMux()
	svc.Register(mux)
	collector.Register(mux)

	doReq := func(method, path string, body any) (*httptest.ResponseRecorder, api.M) {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. 初始未配置默认推荐 key 模式
	rec, view := doReq("GET", "/api/settings/openwrt", nil)
	if rec.Code != 200 || view["configured"] != false || view["auth_mode"] != "key" || api.Int(view["port"]) != 22 || view["username"] != "root" || view["key_source"] != "pasted" {
		t.Fatalf("unexpected initial openwrt view: code=%d body=%+v", rec.Code, view)
	}

	// 2. 草稿直测（尚未保存）成功并返回示例预览与三源命中
	rec, testRes := doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":   "key",
		"host":        sshHost,
		"port":        sshPort,
		"username":    "root",
		"key_source":  "pasted",
		"private_key": privPEM,
	})
	if rec.Code != 200 || testRes["ok"] != true || api.Int(testRes["device_count"]) != 1 || api.Int(testRes["named_count"]) != 1 || testRes["host_key_saved"] != true {
		t.Fatalf("draft key test failed: code=%d body=%+v", rec.Code, testRes)
	}
	if len(api.Arr(testRes["sample_devices"])) != 1 {
		t.Fatalf("expected 1 sample device, got %+v", testRes["sample_devices"])
	}

	// 3. 保存私钥模式并验证 0600、无明文私钥回显、指纹与 CollectSecrets 脱敏
	rec, view = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":   "key",
		"host":        sshHost,
		"port":        sshPort,
		"username":    "root",
		"key_source":  "pasted",
		"private_key": privPEM,
	})
	if rec.Code != 200 || view["configured"] != true || view["has_private_key"] != true || view["key_fingerprint"] != keyFP || view["has_password"] != false {
		t.Fatalf("save key mode failed: code=%d body=%+v", rec.Code, view)
	}
	if strings.Contains(rec.Body.String(), "PRIVATE KEY") {
		t.Fatal("private key leaked in PUT response")
	}
	for _, p := range []string{owEnvPath, owKeyPath} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("expected 0600 for %s, err=%v mode=%v", p, err, fi.Mode())
		}
	}
	var pemLine string
	for _, l := range strings.Split(privPEM, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "-----") && len(l) >= 16 {
			pemLine = l
			break
		}
	}
	redact := cfg.CollectSecrets()
	if got := redact("leaked " + pemLine); strings.Contains(got, pemLine) {
		t.Fatalf("CollectSecrets failed to redact openwrt_id line: %q", got)
	}
	if svc.Features()["openwrt_configured"] != true {
		t.Fatalf("expected openwrt_configured=true in Features")
	}

	// 4. 留空保存不覆盖已保存私钥；复用已保存私钥测试同目标成功
	rec, view = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":  "key",
		"host":       sshHost,
		"port":       sshPort,
		"username":   "root",
		"key_source": "pasted",
	})
	if rec.Code != 200 || view["has_private_key"] != true {
		t.Fatalf("blank PUT should preserve private key: code=%d body=%+v", rec.Code, view)
	}
	rec, testRes = doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":             "key",
		"host":                  sshHost,
		"port":                  sshPort,
		"username":              "root",
		"key_source":            "pasted",
		"use_saved_private_key": true,
	})
	if rec.Code != 200 || testRes["ok"] != true {
		t.Fatalf("reuse saved private key test failed: code=%d body=%+v", rec.Code, testRes)
	}

	// 5. 防 SSRF：更换 host / port / username 试图复用已保存私钥必须返回 400
	for _, mutate := range []api.M{
		{"auth_mode": "key", "host": "198.51.100.99", "port": sshPort, "username": "root", "key_source": "pasted", "use_saved_private_key": true},
		{"auth_mode": "key", "host": sshHost, "port": sshPort + 1, "username": "root", "key_source": "pasted", "use_saved_private_key": true},
		{"auth_mode": "key", "host": sshHost, "port": sshPort, "username": "other", "key_source": "pasted", "use_saved_private_key": true},
	} {
		rec, _ = doReq("POST", "/api/settings/openwrt/test", mutate)
		if rec.Code != 400 {
			t.Fatalf("expected 400 SSRF guard for %+v, got %d (%s)", mutate, rec.Code, rec.Body.String())
		}
	}

	// 6. 切换至 password 模式：未给密码必须返回 422；给密码保存后物理删除 openwrt_id
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode": "password",
		"host":      sshHost,
		"port":      sshPort,
		"username":  "root",
	})
	if rec.Code != 422 {
		t.Fatalf("expected 422 switching to password without password, got %d", rec.Code)
	}
	rec, view = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode": "password",
		"host":      sshHost,
		"port":      sshPort,
		"username":  "root",
		"password":  secretPass,
	})
	if rec.Code != 200 || view["configured"] != true || view["auth_mode"] != "password" || view["has_password"] != true || view["has_private_key"] != false {
		t.Fatalf("switch to password mode failed: code=%d body=%+v", rec.Code, view)
	}
	if strings.Contains(rec.Body.String(), secretPass) {
		t.Fatal("password leaked in PUT response")
	}
	if _, err := os.Stat(owKeyPath); !os.IsNotExist(err) {
		t.Fatalf("expected openwrt_id to be physically deleted when switching to password mode")
	}
	if got := cfg.CollectSecrets()("pw=" + secretPass); strings.Contains(got, secretPass) {
		t.Fatalf("CollectSecrets failed to redact openwrt password: %q", got)
	}

	// 换 host/port/username 复用已保存密码返回 400
	for _, mutate := range []api.M{
		{"auth_mode": "password", "host": "198.51.100.88", "port": sshPort, "username": "root", "use_saved_password": true},
		{"auth_mode": "password", "host": sshHost, "port": sshPort + 1, "username": "root", "use_saved_password": true},
		{"auth_mode": "password", "host": sshHost, "port": sshPort, "username": "other", "use_saved_password": true},
	} {
		rec, _ = doReq("POST", "/api/settings/openwrt/test", mutate)
		if rec.Code != 400 {
			t.Fatalf("expected 400 SSRF guard for password %+v, got %d", mutate, rec.Code)
		}
	}

	// 7. POST /api/traffic/devices/sync-openwrt 正常同步，非 POST 返回 405
	rec, syncOut := doReq("POST", "/api/traffic/devices/sync-openwrt", nil)
	if rec.Code != 200 || syncOut["ok"] != true || api.Int(syncOut["synced_count"]) != 1 {
		t.Fatalf("POST sync-openwrt failed: code=%d body=%+v", rec.Code, syncOut)
	}
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		rec, _ = doReq(method, "/api/traffic/devices/sync-openwrt", nil)
		if rec.Code != 405 {
			t.Fatalf("expected 405 for %s /api/traffic/devices/sync-openwrt, got %d", method, rec.Code)
		}
	}

	// 8. 路由器主机指纹变更拦截 + 绑定预期指纹的重信任（POST 测试与 PUT 直接保存）
	newHostFP := rotateHostKey()
	rec, mismatch := doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":          "password",
		"host":               sshHost,
		"port":               sshPort,
		"username":           "root",
		"use_saved_password": true,
	})
	if rec.Code != 200 || mismatch["ok"] != false || mismatch["host_key_mismatch"] != true || mismatch["host_key_fingerprint"] != newHostFP || mismatch["old_host_key_fingerprint"] != initialHostFP {
		t.Fatalf("expected host_key_mismatch (%s vs old %s), got code=%d body=%+v", newHostFP, initialHostFP, rec.Code, mismatch)
	}

	// 8a. reset_host_key=true 缺少 expected_host_key_fingerprint -> 400 且保留旧指纹
	rec, _ = doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":          "password",
		"host":               sshHost,
		"port":               sshPort,
		"username":           "root",
		"use_saved_password": true,
		"reset_host_key":     true,
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 when reset_host_key=true without expected_host_key_fingerprint, got %d", rec.Code)
	}
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":      "password",
		"host":           sshHost,
		"port":           sshPort,
		"username":       "root",
		"reset_host_key": true,
	})
	if rec.Code != 400 {
		t.Fatalf("expected 400 on PUT reset_host_key=true without expected_host_key_fingerprint, got %d", rec.Code)
	}

	// 8b. 错误的 expected_host_key_fingerprint -> 拒绝且保留原 known_hosts 记录不动
	rec, wrongTest := doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":                    "password",
		"host":                         sshHost,
		"port":                         sshPort,
		"username":                     "root",
		"use_saved_password":           true,
		"reset_host_key":               true,
		"expected_host_key_fingerprint": "SHA256:WrongFingerprint",
	})
	if rec.Code != 200 || wrongTest["ok"] != false || wrongTest["host_key_mismatch"] != true || wrongTest["host_key_fingerprint"] != newHostFP || wrongTest["old_host_key_fingerprint"] != initialHostFP {
		t.Fatalf("expected mismatch on wrong expected fp in POST, got code=%d body=%+v", rec.Code, wrongTest)
	}
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":                    "password",
		"host":                         sshHost,
		"port":                         sshPort,
		"username":                     "root",
		"reset_host_key":               true,
		"expected_host_key_fingerprint": "SHA256:WrongFingerprint",
	})
	if rec.Code != 409 {
		t.Fatalf("expected 409 on PUT with mismatched expected_host_key_fingerprint, got %d (%s)", rec.Code, rec.Body.String())
	}
	rec, view = doReq("GET", "/api/settings/openwrt", nil)
	if view["host_key_fingerprint"] != initialHostFP {
		t.Fatalf("old known_hosts fingerprint was corrupted after failed PUT re-trust: got %+v want %s", view["host_key_fingerprint"], initialHostFP)
	}

	// 8c. PUT 直接保存携带匹配的 expected_host_key_fingerprint -> 验证并原子替换指纹
	rec, putRetrust := doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":                    "password",
		"host":                         sshHost,
		"port":                         sshPort,
		"username":                     "root",
		"reset_host_key":               true,
		"expected_host_key_fingerprint": newHostFP,
	})
	if rec.Code != 200 || putRetrust["host_key_trusted"] != true || putRetrust["host_key_fingerprint"] != newHostFP {
		t.Fatalf("PUT re-trust with matching expected fingerprint failed: code=%d body=%+v", rec.Code, putRetrust)
	}

	// 8d. 再次旋转密钥并通过 POST test + expected_host_key_fingerprint 重信任成功
	thirdHostFP := rotateHostKey()
	rec, retrust := doReq("POST", "/api/settings/openwrt/test", api.M{
		"auth_mode":                    "password",
		"host":                         sshHost,
		"port":                         sshPort,
		"username":                     "root",
		"use_saved_password":           true,
		"reset_host_key":               true,
		"expected_host_key_fingerprint": thirdHostFP,
	})
	if rec.Code != 200 || retrust["ok"] != true || retrust["host_key_saved"] != true {
		t.Fatalf("expected POST reset_host_key=true with matching fp to succeed, got code=%d body=%+v", rec.Code, retrust)
	}

	// 9. 显式 clear_password 清空密码
	rec, cleared := doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":      "password",
		"host":           sshHost,
		"port":           sshPort,
		"username":       "root",
		"clear_password": true,
	})
	if rec.Code != 200 || cleared["has_password"] != false || cleared["configured"] != false {
		t.Fatalf("clear_password failed: code=%d body=%+v", rec.Code, cleared)
	}

	// 10. DELETE 彻底删除并在 OPENWRT_* 环境变量存在时写 0600 空屏蔽文件防止复活
	t.Setenv("OPENWRT_AUTH_MODE", "password")
	t.Setenv("OPENWRT_HOST", sshHost)
	t.Setenv("OPENWRT_PORT", fmt.Sprintf("%d", sshPort))
	t.Setenv("OPENWRT_USERNAME", "root")
	t.Setenv("OPENWRT_PASSWORD", secretPass)
	rec, delRes := doReq("DELETE", "/api/settings/openwrt", nil)
	if rec.Code != 200 || delRes["ok"] != true || delRes["deleted"] != true || delRes["configured"] != false {
		t.Fatalf("DELETE failed: code=%d body=%+v", rec.Code, delRes)
	}
	fi, err := os.Stat(owEnvPath)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mask file after DELETE with env vars, err=%v mode=%v", err, fi.Mode())
	}
	rec, view = doReq("GET", "/api/settings/openwrt", nil)
	if rec.Code != 200 || view["configured"] != false {
		t.Fatalf("env-backed openwrt config resurrected after DELETE: %+v", view)
	}

	// 11. 出站目标安全校验：回环、未指定、组播、链路本地与云元数据在 HTTP 入口返回 400
	for _, badHost := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1", "fd00:ec2::254"} {
		for _, method := range []string{"POST", "PUT"} {
			path := "/api/settings/openwrt"
			if method == "POST" {
				path = "/api/settings/openwrt/test"
			}
			rec, _ = doReq(method, path, api.M{
				"auth_mode": "password",
				"host":      badHost,
				"port":      22,
				"username":  "root",
				"password":  secretPass,
			})
			if rec.Code != 400 {
				t.Fatalf("expected 400 for %s %s with restricted host %q, got %d (%s)", method, path, badHost, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestOpenWrtSettingsReservedPathAndWriteFailureRollback(t *testing.T) {
	privPEM1, _, fp1 := genSettingsTestKey(t)
	privPEM2, _, _ := genSettingsTestKey(t)

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owEnvPath := filepath.Join(st.SecretsDir, "openwrt.env")
	owKeyPath := filepath.Join(st.SecretsDir, "openwrt_id")
	cfg := config.Settings{
		DataDir:        st.DataDir,
		SecretsDir:     st.SecretsDir,
		UnifiEnvPath:   filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath:   filepath.Join(st.SecretsDir, "ikuai.env"),
		OpenWrtEnvPath: owEnvPath,
		AGHEnvPath:     filepath.Join(st.SecretsDir, "agh.env"),
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := devices.New(state)
	svc := &Service{Manager: &gwdriver.Manager{State: state}, Devices: reg}

	mux := http.NewServeMux()
	svc.Register(mux)

	doReq := func(method, path string, body any) (*httptest.ResponseRecorder, api.M) {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var out api.M
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}

	// 1. 先以 pasted 模式保存私钥 1
	rec, view := doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":   "key",
		"host":        "192.0.2.50",
		"port":        22,
		"username":    "root",
		"key_source":  "pasted",
		"private_key": privPEM1,
	})
	if rec.Code != 200 || view["configured"] != true || view["key_fingerprint"] != fp1 {
		t.Fatalf("initial pasted key save failed: code=%d body=%+v", rec.Code, view)
	}
	origKeyBytes, err := os.ReadFile(owKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	// 2. path 模式指向 SECRETS_DIR/openwrt_id（含归一化路径）必须返回 400 且绝不删除原文件
	for _, candidatePath := range []string{owKeyPath, filepath.Join(st.SecretsDir, ".", "openwrt_id")} {
		for _, tc := range []struct{ method, path string }{{"PUT", "/api/settings/openwrt"}, {"POST", "/api/settings/openwrt/test"}} {
			rec, _ = doReq(tc.method, tc.path, api.M{
				"auth_mode":  "key",
				"host":       "192.0.2.50",
				"port":       22,
				"username":   "root",
				"key_source": "path",
				"key_path":   candidatePath,
			})
			if rec.Code != 400 {
				t.Fatalf("expected 400 rejecting reserved openwrt_id path %q on %s %s, got %d (%s)", candidatePath, tc.method, tc.path, rec.Code, rec.Body.String())
			}
			gotBytes, err := os.ReadFile(owKeyPath)
			if err != nil || !bytes.Equal(gotBytes, origKeyBytes) {
				t.Fatalf("reserved openwrt_id file was deleted or modified: err=%v", err)
			}
		}
	}

	// 3. 模拟 openwrt.env 写入失败（将 OpenWrtEnvPath 替换为目录，使 os.Rename 稳定报错）
	failEnvDir := filepath.Join(t.TempDir(), "openwrt.env")
	if err := os.Mkdir(failEnvDir, 0700); err != nil {
		t.Fatal(err)
	}
	svc.Config.OpenWrtEnvPath = failEnvDir

	// 3a. 切换 password 模式写 env 失败 -> 原 openwrt_id 字节与 0600 权限完整保留
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode": "password",
		"host":      "192.0.2.50",
		"port":      22,
		"username":  "root",
		"password":  "NewPassword!123",
	})
	if rec.Code != 500 {
		t.Fatalf("expected 500 on env write failure (switch to password), got %d", rec.Code)
	}
	fi, err := os.Stat(owKeyPath)
	gotBytes, rerr := os.ReadFile(owKeyPath)
	if err != nil || rerr != nil || fi.Mode().Perm() != 0600 || !bytes.Equal(gotBytes, origKeyBytes) {
		t.Fatalf("openwrt_id was lost or altered after failed switch to password: statErr=%v readErr=%v mode=%v", err, rerr, fi.Mode())
	}

	// 3b. 覆盖 pasted 私钥 2 后写 env 失败 -> openwrt_id 回滚还原为原私钥 1 与 0600 权限
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":   "key",
		"host":        "192.0.2.50",
		"port":        22,
		"username":    "root",
		"key_source":  "pasted",
		"private_key": privPEM2,
	})
	if rec.Code != 500 {
		t.Fatalf("expected 500 on env write failure (update pasted key), got %d", rec.Code)
	}
	fi, err = os.Stat(owKeyPath)
	gotBytes, rerr = os.ReadFile(owKeyPath)
	if err != nil || rerr != nil || fi.Mode().Perm() != 0600 || !bytes.Equal(gotBytes, origKeyBytes) {
		t.Fatalf("openwrt_id was not rolled back to key 1 after env write failure: statErr=%v readErr=%v mode=%v", err, rerr, fi.Mode())
	}

	// 3c. 原无 openwrt_id 时写入新 pasted 私钥但 env 写失败 -> 新建的 openwrt_id 被清理回滚
	if err := os.Remove(owKeyPath); err != nil {
		t.Fatal(err)
	}
	rec, _ = doReq("PUT", "/api/settings/openwrt", api.M{
		"auth_mode":   "key",
		"host":        "192.0.2.50",
		"port":        22,
		"username":    "root",
		"key_source":  "pasted",
		"private_key": privPEM2,
	})
	if rec.Code != 500 {
		t.Fatalf("expected 500 on env write failure (new pasted key), got %d", rec.Code)
	}
	if _, err := os.Stat(owKeyPath); !os.IsNotExist(err) {
		t.Fatalf("newly written openwrt_id was not removed on rollback: err=%v", err)
	}
}
