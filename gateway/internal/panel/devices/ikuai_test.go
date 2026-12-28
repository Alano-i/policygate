package devices

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestIkuaiSyncV4AndPriority(t *testing.T) {
	const user = "readonly"
	const pass = "ikPass/Secret&1"
	sum := md5.Sum([]byte(pass))
	wantMD5 := hex.EncodeToString(sum[:])
	wantPass := base64.StdEncoding.EncodeToString([]byte("salt_11" + pass))
	var loginCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body M
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
			w.WriteHeader(400)
			return
		}
		if r.URL.Path == "/Action/login" {
			loginCalls.Add(1)
			if api.S(body, "username") != user || api.S(body, "passwd") != wantMD5 || api.S(body, "pass") != wantPass {
				t.Errorf("unexpected login payload: %+v", body)
				fmt.Fprint(w, `{"code":10001,"message":"bad credentials"}`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sess_key", Value: "sess-v4-ok", Path: "/"})
			fmt.Fprint(w, `{"code":0,"results":{}}`)
			return
		}
		if r.URL.Path == "/Action/call" {
			ck, err := r.Cookie("sess_key")
			if err != nil || ck.Value != "sess-v4-ok" {
				t.Errorf("missing session cookie")
				fmt.Fprint(w, `{"code":10014,"message":"expired"}`)
				return
			}
			fn := api.S(body, "func_name")
			param := api.Obj(body["param"])
			typ := api.S(param, "TYPE")
			switch {
			case fn == "mac_comment":
				fmt.Fprint(w, `{"code":0,"results":{"total":2,"data":[
					{"mac":"AA-BB-CC-DD-EE-01","comment":"客厅%20%26%20AppleTV"},
					{"mac":"AA:BB:CC:DD:EE:02","comment":"书房%20Mac%20Studio%20100%25"}
				]}}`)
			case fn == "monitor_lanip" && typ == "data,total":
				fmt.Fprintf(w, `{"code":0,"results":{"total":2,"data":[
					{"ip_addr":"192.0.2.10","mac":"aa:bb:cc:dd:ee:01","hostname":"Apple-TV","ssid":"HomeWiFi"},
					{"ip_addr":"192.0.2.11","mac":"aa:bb:cc:dd:ee:03","comment":"%s","hostname":"iPhone-16","interface":"lan1"}
				]}}`, pass)
			case fn == "dhcp_static":
				fmt.Fprint(w, `{"code":0,"results":{"static_total":3,"static_data":[
					{"ip_addr":"192.0.2.12","mac":"aa:bb:cc:dd:ee:02","hostname":"MacStudio-LAN","enable":1},
					{"ip_addr":"192.0.2.19","mac":"aa:bb:cc:dd:ee:19","comment":"已停用静态1","enabled":"no"},
					{"ip_addr":"192.0.2.20","mac":"aa:bb:cc:dd:ee:20","comment":"已停用静态2","enable":0}
				]}}`)
			case fn == "dhcp_lease":
				// 198.51.100.25 => 3325256729
				fmt.Fprint(w, `{"code":0,"results":{"total":1,"data":[
					{"ip_addr_int":3325256729,"mac":"aa:bb:cc:dd:ee:04","termname":"iPad-Mini"}
				]}}`)
			case fn == "monitor_lanip" && typ == "offline,offline_total":
				fmt.Fprint(w, `{"code":0,"results":{"offline_total":1,"offline":[
					{"ip_addr":"192.0.2.13","mac":"aa:bb:cc:dd:ee:05","hostname":"Old-Kindle"}
				]}}`)
			default:
				fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
			}
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ikPath := filepath.Join(st.SecretsDir, "ikuai.env")
	if err := config.WriteEnv(ikPath,
		"IKUAI_HOST="+srv.URL,
		"IKUAI_USERNAME="+user,
		"IKUAI_PASSWORD="+pass,
		"IKUAI_VERIFY_SSL=false",
	); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:      st.DataDir,
		SecretsDir:   st.SecretsDir,
		UnifiEnvPath: filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath: ikPath,
	}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	d := New(s)
	res := d.SyncIkuai(context.Background(), true)
	if res["ok"] != true || res["synced_count"] != 5 {
		t.Fatalf("sync ikuai failed: %+v", res)
	}

	// 重启后从磁盘缓存加载并命中 TTL
	d2 := New(s)
	res2 := d2.SyncIkuai(context.Background(), false)
	if res2["cached"] != true || loginCalls.Load() != 1 {
		t.Fatalf("expected disk cache hit, got %+v (logins=%d)", res2, loginCalls.Load())
	}

	snap := d2.Snapshot()
	if name, src := snap.Resolve("192.0.2.10"); name != "客厅 & AppleTV" || src != "ikuai" {
		t.Fatalf("mac_comment + html unescape mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("192.0.2.11"); name != "***" || src != "ikuai" {
		t.Fatalf("password redaction mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("192.0.2.12"); name != "书房 Mac Studio 100%" || src != "ikuai" {
		t.Fatalf("static lease + mac_comment priority mismatch: name=%q src=%q", name, src)
	}
	if got := unescapeIkuai("100%满速%20Mac%20mini%20%2520"); got != "100%满速 Mac mini %20" {
		t.Fatalf("unescapeIkuai single-pass edge case failed: %q", got)
	}
	if name, src := snap.Resolve("198.51.100.25"); name != "iPad-Mini" || src != "ikuai" {
		t.Fatalf("ip_addr_int + termname mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("192.0.2.13"); name != "Old-Kindle" || src != "ikuai" {
		t.Fatalf("offline terminal mismatch: name=%q src=%q", name, src)
	}

	// 手动别名优先级高于爱快
	if fail := d2.Set("192.0.2.10", "手动覆盖名", "", false); fail != nil {
		t.Fatalf("set alias: %+v", fail)
	}
	if name, src := d2.Snapshot().Resolve("192.0.2.10"); name != "手动覆盖名" || src != "manual" {
		t.Fatalf("manual alias priority failed: name=%q src=%q", name, src)
	}

	// 验证 List 响应与 DeviceCenter rows 完整包含爱快数据与无线标记
	listed := d2.List(nil, "")
	if listed["ikuai_configured"] != true || listed["ikuai_count"] != 5 {
		t.Fatalf("unexpected list meta: %+v", listed)
	}
	c := &Center{DeviceRegistry: d2}
	rows := c.rows(nil, nil, M{}, nil, time.Now())
	var tvRow, lanRow *row
	for _, r := range rows {
		if r.IP == "192.0.2.10" {
			tvRow = r
		}
		if r.IP == "192.0.2.11" {
			lanRow = r
		}
	}
	if tvRow == nil || !tvRow.Online || tvRow.Wired != false || tvRow.MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("unexpected tvRow: %+v", tvRow)
	}
	if lanRow == nil || !lanRow.Online || lanRow.Wired != nil {
		t.Fatalf("lan1 should not assume wired=true: %+v", lanRow)
	}
	if _, ok := d2.Snapshot().ikuaiClients["192.0.2.19"]; ok {
		t.Fatal("disabled dhcp_static (enabled=no) must be skipped")
	}
	if _, ok := d2.Snapshot().ikuaiClients["192.0.2.20"]; ok {
		t.Fatal("disabled dhcp_static (enable=0) must be skipped")
	}

	// 同步过期或上次失败后，设备中心不再将缓存条目长期标为在线
	assertOffline := func(rows []*row, label string) {
		t.Helper()
		found := false
		for _, r := range rows {
			if r.IP == "192.0.2.10" {
				found = true
				if r.Online {
					t.Fatalf("%s: expected 192.0.2.10 to be offline", label)
				}
			}
		}
		if !found {
			t.Fatalf("%s: expected 192.0.2.10 to remain present in rows", label)
		}
	}
	assertOffline(c.rows(nil, nil, M{}, nil, time.Now().Add(30*time.Minute)), "stale ikuai cache")
	d2.mu.Lock()
	d2.ikuaiLastErr = "network error"
	d2.mu.Unlock()
	assertOffline(c.rows(nil, nil, M{}, nil, time.Now()), "failed last sync")

	// 写入不含密码的新地址文件时，绝不复借环境变量中的密码
	t.Setenv("IKUAI_PASSWORD", "env-secret")
	if err := config.WriteEnv(ikPath, "IKUAI_HOST=https://other.example", "IKUAI_USERNAME=admin"); err != nil {
		t.Fatal(err)
	}
	if LoadIkuai(ikPath).Configured() {
		t.Fatal("inherited env password must not pair with file host")
	}
}

func TestIkuaiV3AndSameHostRedirect(t *testing.T) {
	// 1. 验证同主机重定向规则（仅放行同端口或 HTTP:80→HTTPS:443 升级，禁止降级、跨端口与跨主机）
	cases := []struct {
		cur, loc string
		want     string
		ok       bool
	}{
		{"http://192.0.2.1", "https://192.0.2.1:443/", "https://192.0.2.1:443", true},
		{"http://192.0.2.1:80", "https://192.0.2.1/login", "https://192.0.2.1", true},
		{"https://192.0.2.1", "http://192.0.2.1/", "", false},
		{"https://192.0.2.1:443", "http://192.0.2.1:80/", "", false},
		{"http://192.0.2.1", "https://192.0.2.1:9095/", "", false},
		{"http://192.0.2.1:8080", "https://192.0.2.1:9095/", "", false},
		{"http://192.0.2.1", "https://evil.example/", "", false},
	}
	for _, tc := range cases {
		got, ok := sameHostRedirectOrigin(tc.cur, tc.loc)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("sameHostRedirectOrigin(%q, %q) = (%q, %v), want (%q, %v)", tc.cur, tc.loc, got, ok, tc.want, tc.ok)
		}
	}

	// 2. 爱快 3.x HTTPS 服务直接登录与拉取
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Action/login":
			http.SetCookie(w, &http.Cookie{Name: "sess_key", Value: "v3-session", Path: "/"})
			fmt.Fprint(w, `{"Result":10000,"ErrMsg":"Success"}`)
		case "/Action/call":
			ck, err := r.Cookie("sess_key")
			if err != nil || ck.Value != "v3-session" {
				fmt.Fprint(w, `{"Result":10014,"ErrMsg":"no session"}`)
				return
			}
			var body M
			_ = json.NewDecoder(r.Body).Decode(&body)
			if api.S(body, "func_name") == "monitor_lanip" && api.S(api.Obj(body["param"]), "TYPE") == "data,total" {
				fmt.Fprint(w, `{"Result":30000,"Data":{"total":1,"data":[{"ip_addr":"203.0.113.7","mac":"11:22:33:44:55:66","comment":"爱快3x终端"}]}}`)
				return
			}
			fmt.Fprint(w, `{"Result":30000,"Data":{"total":0,"data":[]}}`)
		}
	}))
	defer httpsSrv.Close()

	ik := Ikuai{Host: httpsSrv.URL, Username: "admin", Password: "secret", Verify: false}
	clients, err := ik.Clients(context.Background())
	if err != nil {
		t.Fatalf("v3 https failed: %v", err)
	}
	if len(clients) != 1 || api.S(clients["203.0.113.7"], "name") != "爱快3x终端" {
		t.Fatalf("unexpected v3 clients: %+v", clients)
	}

	// 3. 跨端口重定向必须被拦截，防止凭据发往本机其他端口
	crossPortSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/", http.StatusFound)
	}))
	defer crossPortSrv.Close()

	ikCrossPort := Ikuai{Host: crossPortSrv.URL, Username: "admin", Password: "secret", Verify: false}
	if _, err := ikCrossPort.Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("cross-port redirect should be rejected, got: %v", err)
	}

	// 4. 跨主机重定向必须被拦截，防止凭据外泄
	crossHostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/Action/login", http.StatusFound)
	}))
	defer crossHostSrv.Close()

	ikCross := Ikuai{Host: crossHostSrv.URL, Username: "admin", Password: "secret", Verify: false}
	if _, err := ikCross.Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("cross-host redirect should be rejected, got: %v", err)
	}
}

func TestIkuaiV4TokenSyncAndSecurity(t *testing.T) {
	const token = "ikToken_Secret40_2026"
	var apiCalls atomic.Int32
	var dhcpClientsPage2Hit atomic.Bool

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiCalls.Add(1)
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"code":3007,"message":"invalid token"}`)
			return
		}
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/api/v4.0/security/terminals":
			// 夹杂裸 nil 以验证固件非标准 JSON 清洗
			fmt.Fprint(w, `{"code":0,"results":{"total":2,"data":[
				{"id":1,"mac":"AA-BB-CC-DD-EE-01","tagname":"Mac%20mini%20WiFi","comment":"Mac%20mini%20WiFi","extra":nil},
				{"id":2,"mac":"AA:BB:CC:DD:EE:02","tagname":"Aqara%20M1S网关","comment":""}
			]}}`)
		case "/api/v4.0/monitoring/clients-online":
			fmt.Fprintf(w, `{"code":0,"results":{"total":2,"data":[
				{"ip_addr":"198.51.100.103","mac":"aa:bb:cc:dd:ee:01","termname":"Mac","client_vendor":"Apple","ssid":"HomeWiFi","vlan_id":10},
				{"ip_addr":"198.51.100.104","mac":"aa:bb:cc:dd:ee:03","comment":"%s","termname":"iPhone","client_vendor":"Apple","interface":"lan1"}
			]}}`, token)
		case "/api/v4.0/network/dhcp/static":
			fmt.Fprint(w, `{"code":0,"results":{"static_total":2,"static_data":[
				{"ip_addr":"198.51.100.107","mac":"aa:bb:cc:dd:ee:02","hostname":"Aqara-Hub","enabled":"yes"},
				{"ip_addr":"198.51.100.199","mac":"aa:bb:cc:dd:ee:99","comment":"禁用绑定","enabled":"no"}
			]}}`)
		case "/api/v4.0/network/dhcp/clients":
			// 第 1 页满 200 条且 total=201，确保真实触发第 2 页并验证 "data":timeout 清洗
			if page == "1" {
				items := make([]string, 200)
				for i := range items {
					items[i] = `{"ip_addr":"198.51.100.108","mac":"aa:bb:cc:dd:ee:04","hostname":"Switch-OLED"}`
				}
				fmt.Fprintf(w, `{"code":0,"results":{"total":201,"data":[%s]}}`, strings.Join(items, ","))
				return
			}
			dhcpClientsPage2Hit.Store(true)
			fmt.Fprint(w, `{"code":0,"results":{"total":201,"data":timeout}}`)
		case "/api/v4.0/monitoring/clients-offline":
			// 实机离线接口分页总数为 offline_total
			fmt.Fprint(w, `{"code":0,"results":{"offline_total":1,"offline_data":[
				{"ip_addr":"198.51.100.109","mac":"aa:bb:cc:dd:ee:05","termname":"Kindle-Oasis","client_vendor":"Amazon"}
			]}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ikPath := filepath.Join(st.SecretsDir, "ikuai.env")
	if err := config.WriteEnv(ikPath,
		"IKUAI_AUTH_MODE=token",
		"IKUAI_HOST="+srv.URL,
		"IKUAI_API_TOKEN="+token,
		"IKUAI_VERIFY_SSL=false",
	); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:      st.DataDir,
		SecretsDir:   st.SecretsDir,
		UnifiEnvPath: filepath.Join(st.SecretsDir, "unifi.env"),
		IkuaiEnvPath: ikPath,
	}
	s := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	d := New(s)
	res := d.SyncIkuai(context.Background(), true)
	if res["ok"] != true || res["synced_count"] != 5 {
		t.Fatalf("v4 token sync failed: %+v", res)
	}
	if !dhcpClientsPage2Hit.Load() {
		t.Fatal("expected dhcp/clients page 2 (data:timeout) branch to be exercised")
	}

	snap := d.Snapshot()
	if name, src := snap.Resolve("198.51.100.103"); name != "Mac mini WiFi" || src != "ikuai" {
		t.Fatalf("v4 mac_comment decode mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("198.51.100.104"); name != "***" || src != "ikuai" {
		t.Fatalf("v4 token redaction mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("198.51.100.107"); name != "Aqara M1S网关" || src != "ikuai" {
		t.Fatalf("v4 tagname + dhcp static mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("198.51.100.108"); name != "Switch-OLED" || src != "ikuai" {
		t.Fatalf("v4 dhcp lease mismatch: name=%q src=%q", name, src)
	}
	if name, src := snap.Resolve("198.51.100.109"); name != "Kindle-Oasis" || src != "ikuai" {
		t.Fatalf("v4 offline client mismatch: name=%q src=%q", name, src)
	}
	if _, ok := snap.ikuaiClients["198.51.100.199"]; ok {
		t.Fatal("disabled v4 dhcp static must be skipped")
	}
	if vendor := api.S(snap.ikuaiClients["198.51.100.103"], "vendor"); vendor != "Apple" {
		t.Fatalf("expected client_vendor=Apple, got %q", vendor)
	}
	if vlan := api.Int(snap.ikuaiClients["198.51.100.103"]["vlan"]); vlan != 10 {
		t.Fatalf("expected vlan=10, got %d", vlan)
	}

	// 错误令牌应返回清晰的 401/3007 提示，且不继续请求所有接口
	apiCalls.Store(0)
	badTok := Ikuai{Host: srv.URL, AuthMode: IkuaiAuthModeToken, Token: "wrong-token", Verify: false}
	if _, err := badTok.Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "令牌无效或已过期") {
		t.Fatalf("expected auth error for bad token, got: %v", err)
	}
	if apiCalls.Load() != 1 {
		t.Fatalf("expected early stop on 401/3007, got %d calls", apiCalls.Load())
	}

	// 404（例如误连 3.x 系统）应提示改用账号密码模式
	v3OnlySrv := httptest.NewServer(http.NotFoundHandler())
	defer v3OnlySrv.Close()
	if _, err := (Ikuai{Host: v3OnlySrv.URL, AuthMode: IkuaiAuthModeToken, Token: token}).Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "账号密码") {
		t.Fatalf("expected v4 unsupported hint on 404, got: %v", err)
	}

	// 跨主机重定向必须被拦截，防止 Bearer Token 泄露
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/api/v4.0/security/terminals", http.StatusFound)
	}))
	defer redirSrv.Close()
	if _, err := (Ikuai{Host: redirSrv.URL, AuthMode: IkuaiAuthModeToken, Token: token}).Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "重定向") {
		t.Fatalf("cross-host redirect should be rejected in token mode, got: %v", err)
	}

	// 验证 sanitizeIkuaiV4JSON 不会误伤字符串内部的 "nil" 或 "\"data\":timeout"，并能处理带空格的冒号写法
	cleaned := string(sanitizeIkuaiV4JSON([]byte(`{"name":"vanilla","note":"\"data\":timeout","a":nil,"data": timeout,"b":timeout}`)))
	if cleaned != `{"name":"vanilla","note":"\"data\":timeout","a":null,"data": [],"b":[]}` {
		t.Fatalf("sanitizeIkuaiV4JSON unexpected result: %s", cleaned)
	}

	// 截断或损坏的 HTTP 200 JSON 必须报错，绝不把半截解析结果写入缓存
	truncatedJSONSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v4.0/security/terminals" {
			fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
			return
		}
		fmt.Fprint(w, `{"code":0,"results":{"total":2,"data":[{"ip_addr":"203.0.113.10","mac":"aa:bb:cc:dd:ee:10"}`)
	}))
	defer truncatedJSONSrv.Close()
	if _, err := (Ikuai{Host: truncatedJSONSrv.URL, AuthMode: IkuaiAuthModeToken, Token: token}).Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "JSON 解析失败") {
		t.Fatalf("expected JSON parse error on truncated 200 response, got: %v", err)
	}

	// 任意单个 v4 数据源首屏失败（例如 403/500）必须整体报错，避免残缺设备列表覆盖完整缓存
	partialSourceFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4.0/security/terminals":
			fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
		case "/api/v4.0/monitoring/clients-online":
			fmt.Fprint(w, `{"code":0,"results":{"total":1,"data":[{"ip_addr":"203.0.113.11","mac":"aa:bb:cc:dd:ee:11"}]}}`)
		case "/api/v4.0/network/dhcp/static":
			w.WriteHeader(403)
			fmt.Fprint(w, `{"code":403,"message":"forbidden"}`)
		default:
			fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
		}
	}))
	defer partialSourceFailSrv.Close()
	if _, err := (Ikuai{Host: partialSourceFailSrv.URL, AuthMode: IkuaiAuthModeToken, Token: token}).Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "权限不足") {
		t.Fatalf("expected error when a v4 data source returns 403 on page 1, got: %v", err)
	}

	// 第 2 页分页拉取中断时必须报错，绝不静默截断设备列表
	partialSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v4.0/security/terminals":
			fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
		case "/api/v4.0/monitoring/clients-online":
			if r.URL.Query().Get("page") == "1" {
				items := make([]string, 0, 200)
				for i := 0; i < 200; i++ {
					items = append(items, fmt.Sprintf(`{"ip_addr":"203.0.113.%d","mac":"aa:bb:cc:00:%02x:%02x"}`, (i%250)+1, i/256, i%256))
				}
				fmt.Fprintf(w, `{"code":0,"results":{"total":250,"data":[%s]}}`, strings.Join(items, ","))
				return
			}
			w.WriteHeader(500)
			fmt.Fprint(w, `{"code":500,"message":"backend busy"}`)
		default:
			fmt.Fprint(w, `{"code":0,"results":{"total":0,"data":[]}}`)
		}
	}))
	defer partialSrv.Close()
	if _, err := (Ikuai{Host: partialSrv.URL, AuthMode: IkuaiAuthModeToken, Token: token}).Clients(context.Background()); err == nil {
		t.Fatal("expected error when page 2 pagination fails, got nil")
	}

	// 纯空白令牌不应被判定为已配置
	if (Ikuai{Host: srv.URL, AuthMode: IkuaiAuthModeToken, Token: "   "}).Configured() {
		t.Fatal("whitespace-only token must not be treated as configured")
	}

	// 写入不含令牌的新地址文件时，绝不复借环境变量中的令牌
	t.Setenv("IKUAI_API_TOKEN", "env-token-secret")
	if err := config.WriteEnv(ikPath, "IKUAI_AUTH_MODE=token", "IKUAI_HOST=https://other.example"); err != nil {
		t.Fatal(err)
	}
	if LoadIkuai(ikPath).Configured() {
		t.Fatal("inherited env token must not pair with file host")
	}

	// 验证爱快底层 client_model / dhcp_hostname 提取、Unknown 过滤以及同 IP 跨 MAC 防串台
	ikUnit := Ikuai{}
	merged := map[string]M{}
	comments := map[string]string{
		"aa:bb:cc:00:00:02": "历史离线手机",
		"aa:bb:cc:00:00:04": "Aqara P100门锁",
	}
	// 在线设备占领 198.51.100.118（直接提取 client_model）；198.51.100.119 单独验证首候选 Unknown 时回退至 model_name / manufacturer
	ikUnit.mergeClientRows(merged, comments, []any{
		M{"ip_addr": "198.51.100.118", "mac": "aa:bb:cc:00:00:01", "client_vendor": "Unknown", "client_model": "OPPO%20Watch%20A58"},
		M{"ip_addr": "198.51.100.119", "mac": "aa:bb:cc:00:00:09", "client_vendor": "Unknown", "manufacturer": "Apple", "client_model": "Unknown", "model_name": "HomePod%20mini"},
	}, "ikuai-lanip", true)
	// 同一 MAC 的 DHCP 租约应能正常补齐 dhcp_hostname 与真实 vendor
	ikUnit.mergeClientRows(merged, comments, []any{
		M{"ip_addr": "198.51.100.118", "mac": "aa:bb:cc:00:00:01", "hostname": "oppo-watch", "client_vendor": "OPPO"},
	}, "ikuai-dhcp-lease", false)
	// 不同 MAC 的离线历史记录不得篡改在线设备的名称或型号
	ikUnit.mergeClientRows(merged, comments, []any{
		M{"ip_addr": "198.51.100.118", "mac": "aa:bb:cc:00:00:02", "client_vendor": "Apple", "client_model": "iPhone"},
		// 同为离线历史时，带明确备注名的记录应整条替换前一条无名随机 MAC 空壳记录，且不混拼前一条的 vendor
		M{"ip_addr": "198.51.100.122", "mac": "aa:bb:cc:00:00:03", "client_vendor": "Apple", "client_model": "iPhone"},
		M{"ip_addr": "198.51.100.122", "mac": "aa:bb:cc:00:00:04", "client_vendor": "AzureWave", "termname": "Aqara%20P100门锁"},
	}, "ikuai-offline", false)

	c118 := merged["198.51.100.118"]
	if api.S(c118, "mac") != "aa:bb:cc:00:00:01" || api.S(c118, "model") != "OPPO Watch A58" || api.S(c118, "dhcp_hostname") != "oppo-watch" || api.S(c118, "vendor") != "OPPO" || api.S(c118, "name") == "历史离线手机" {
		t.Fatalf("unexpected merged online client 198.51.100.118: %+v", c118)
	}
	c119 := merged["198.51.100.119"]
	if api.S(c119, "model") != "HomePod mini" || api.S(c119, "vendor") != "Apple" {
		t.Fatalf("expected Unknown candidates on 198.51.100.119 to fall back to model_name/manufacturer: %+v", c119)
	}
	c122 := merged["198.51.100.122"]
	if api.S(c122, "mac") != "aa:bb:cc:00:00:04" || api.S(c122, "name") != "Aqara P100门锁" || api.S(c122, "vendor") != "AzureWave" || api.S(c122, "model") != "" {
		t.Fatalf("offline cross-MAC fields leaked into 198.51.100.122: %+v", c122)
	}
}
