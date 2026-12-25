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
