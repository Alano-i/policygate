package devices

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestInferIconURLMatchesKnownDevices(t *testing.T) {
	const fp, app = "/api/devices/icon/", "/api/devices/icon/app/"
	for want, names := range map[string][]string{
		fp + "4456":                   {"HomePod-mini", "Bedroom HomePod Mini", "HomePodMini"},
		fp + "299":                    {"HomePod", "客厅HomePod", "homepod_2"},
		fp + "4405":                   {"AppleTV", "Apple-TV-4K", "apple tv", "客厅 Apple TV", "苹果电视"},
		fp + "5667":                   {"Apple-Watch", "AppleWatch"},
		fp + "6127":                   {"MacBook-Air", "MacBookAir", "macbookair"},
		fp + "5525":                   {"MacBookPro", "MacBook_Pro", "Alices-MacBook-Pro.local", "macbookpro"},
		fp + "4684":                   {"MacBook"},
		fp + "5419":                   {"Mac-mini", "Macmini"},
		fp + "4731":                   {"Mac Studio"},
		fp + "5048":                   {"Mac-Pro"},
		fp + "5187":                   {"iMac", "office-imac"},
		fp + "5808":                   {"iPad", "iPad-Air", "iPadPro"},
		fp + "5665":                   {"iPhone", "iPhone-15-Pro", "iPhone15Pro", "iphone15pro", "小明的iPhone", "Test (iPhone)", "苹果手机"},
		app + "proxmox-backup-server": {"pbs", "proxmox-backup-server", "PBS01"},
		app + "proxmox":               {"pve", "pve-node1", "pve2", "Proxmox VE"},
		app + "ikuai":                 {"iKuai", "爱快路由"},
		app + "openwrt":               {"OpenWrt", "ImmortalWrt", "iStoreOS"},
		app + "vmware-esxi":           {"ESXi", "vmware-esxi-01"},
		app + "vmware":                {"VMware"},
		app + "unraid":                {"Unraid"},
		app + "truenas":               {"TrueNAS", "truenas-scale"},
		fp + "2295":                   {"Synology", "群晖", "DiskStation", "DS218", "ds1621xs", "DS224+", "nas-ds923"},
		fp + "5135":                   {"QNAP", "威联通NAS"},
		fp + "6267":                   {"UGREEN-NAS", "绿联"},
		app + "fnos":                  {"fnOS", "飞牛"},
		fp + "4454":                   {"PS5", "PlayStation 5", "PlayStation5", "PS5-1234"},
		fp + "24":                     {"PS4", "PlayStation 4"},
		app + "playstation":           {"PlayStation"},
		fp + "2363":                   {"Nintendo Switch", "nintendo-switch", "NintendoSwitch", "Nintendo"},
		fp + "2308":                   {"WiiU"},
		app + "xbox":                  {"XBOX", "Xbox-SeriesX"},
		fp + "293":                    {"SonosZP", "Sonos One"},
		fp + "4338":                   {"Sonos Arc"},
		fp + "5223":                   {"roborock-vacuum-a15", "石头扫地机"},
		fp + "5236":                   {"Bambu Lab P1S", "BambuLab", "拓竹"},
		fp + "4133":                   {"raspberrypi", "RaspberryPi", "raspi4", "树莓派"},
		fp + "2014":                   {"Philips-hue", "Hue Bridge"},
		fp + "5581":                   {"Galaxy-S23-Ultra", "Samsung Galaxy", "Galaxy-A54-5G"},
		fp + "5812":                   {"Galaxy-Tab-S9"},
		fp + "5346":                   {"Pixel-8-Pro", "Google Pixel"},
		app + "xiaomi-global":         {"Xiaomi-13", "Redmi-Note-12", "小米手机", "mi-tv"},
		fp + "3282":                   {"mi-box", "MiBox", "小米盒子"},
		app + "huawei":                {"HUAWEI-P60", "华为手机"},
		fp + "2199":                   {"HP LaserJet Pro", "HP-Printer", "惠普打印机"},
		fp + "2188":                   {"Epson EcoTank"},
		fp + "1616":                   {"Canon Printer"},
		fp + "1607":                   {"brother-printer"},
		app + "printer":               {"Printer", "办公室打印机"},
	} {
		for _, name := range names {
			if got := inferIconURL(name); got != want {
				t.Errorf("%q: got %q, want %q", name, got, want)
			}
		}
	}
}

func TestInferIconURLRejectsLowConfidenceNames(t *testing.T) {
	for _, name := range []string{
		"", "  ", "---", "admin", "mini", "mi", "machine", "mac", "mac-address", "macvlan",
		"switch", "network-switch", "Switch-24-PoE", "smart switch", "server", "host", "desktop", "pc", "nas", "router",
		"DESKTOP-AB12CD3", "android-1a2b3c4d", "IP-AD-01", "ipaddress", "pvector", "tps5", "ps42", "vps5",
		"DS-7608", "DS7616", "DS1307", "ds", "ds920client", "hdmi-tv", "hp", "brother", "my-brother-pc", "canon",
		"pixel", "pixel-clock", "pixel-64", "Pixel Watch 3", "galaxy", "galaxy-server", "Galaxy Buds", "hue", "3D Printer", "3D打印机",
		"可爱快乐", "石头", "苹果", "交换机", "客厅的灯", "raspberries", "Synology Router", "Synology DSM Router", "dsm", "QNAP Switch",
		"\x00\xff\xfe", strings.Repeat("x", 4096) + "-iphone",
	} {
		if got := inferIconURL(name); got != "" {
			t.Errorf("%q must not get a default icon, got %q", name, got)
		}
	}
}

func TestIconRulesAreWellFormed(t *testing.T) {
	for _, r := range slices.Concat(iconRules, vendorFallbackRules) {
		if got, ok := NormalizeSafeIconURL(r.icon); !ok || got != r.icon {
			t.Errorf("invalid built-in icon %q", r.icon)
		}
		for _, p := range slices.Concat(r.any, r.with, r.without) {
			if p.text == "" {
				t.Errorf("%s has an empty phrase", r.icon)
			}
		}
	}
}

func TestInferredIconPriorityAndSources(t *testing.T) {
	s := Snapshot{
		aliases: map[string]M{
			"192.168.1.10": {"alias": "Apple TV"},
			"192.168.1.11": {"alias": "Apple TV"},
			"192.168.1.12": {"alias": "Apple TV"},
			"192.168.1.13": {"alias": "Living room"},
		},
		clients: map[string]M{
			"192.168.1.10": {"name": "iPhone", "icon_id": "1234"},
			"192.168.1.11": {"name": "iPhone", "icon_id": "1234", "icon_engine": "2"},
			"192.168.1.12": {"name": "iPhone"},
			"192.168.1.13": {"name": "phone", "icon_id": "0", "model_name": "PlayStation 5"},
		},
		ikuaiClients:   map[string]M{"192.168.1.14": {"name": "Reception", "hostname": "iPad"}},
		openwrtClients: map[string]M{"192.168.1.15": {"name": "MacBookPro"}},
		iconOverrides:  map[string]string{"ip:192.168.1.10": "/api/devices/icon/app/docker"},
	}
	for ip, want := range map[string]string{
		"192.168.1.10":    "/api/devices/icon/app/docker",    // manual
		"192.168.1.11":    "/api/devices/icon/1234?engine=2", // exact UniFi id
		"192.168.1.12":    "/api/devices/icon/4405",          // alias before synced names
		"192.168.1.13":    "/api/devices/icon/4454",          // model name, invalid icon_id
		"192.168.1.14":    "/api/devices/icon/5808",          // iKuai hostname
		"192.168.1.15/32": "/api/devices/icon/5525",          // OpenWrt name
		"192.168.1.16":    "",
		"":                "",
	} {
		if got := s.IconURL(ip); got != want {
			t.Errorf("IconURL(%q) = %q, want %q", ip, got, want)
		}
		if got := s.HasCustomIcon(ip); got != (ip == "192.168.1.10") {
			t.Errorf("HasCustomIcon(%q) = %v", ip, got)
		}
	}

	// Without a loaded app catalog, a container never inherits its host's inferred icon.
	if got := s.EffectiveIconURL("192.168.1.12", "docker-host", "proxmox"); got != "" {
		t.Errorf("container inherited %q", got)
	}
	s.iconOverrides["container:docker-host:proxmox"] = "/api/devices/icon/app/proxmox"
	if got := s.EffectiveIconURL("192.168.1.12", "docker-host", "proxmox"); got != "/api/devices/icon/app/proxmox" {
		t.Errorf("container override = %q", got)
	}
}

func TestOverviewInfersIconsForIkuaiAndOpenWrt(t *testing.T) {
	const containerIP, namedIP = "192.168.1.30", "192.168.1.31"
	clash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"connections":[
			{"id":"c1","metadata":{"sourceIP":%q},"upload":1,"download":2,"chains":["DIRECT"]},
			{"id":"c2","metadata":{"sourceIP":%q},"upload":1,"download":2,"chains":["DIRECT"]}
		]}`, containerIP, namedIP)
	}))
	defer clash.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, Runtime: config.Runtime{
		GatewayAPIURL: clash.URL,
		ConnAgents:    []config.Agent{{Name: namedIP, URL: "http://127.0.0.1:1"}},
	}}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := New(state)
	now := float64(time.Now().Unix())
	reg.ikuaiClients = map[string]M{
		"192.168.1.20": {"name": "iPhone-15-Pro", "online": true},
		"192.168.1.21": {"name": "network-switch"},
		containerIP:    {"name": "Synology"},
		namedIP:        {"name": "Proxmox"},
	}
	reg.ikuaiTimestamp = now
	reg.openwrtClients = map[string]M{"192.168.1.22": {"name": "AppleTV", "hostname": "AppleTV"}}
	reg.openwrtTimestamp = now
	if _, _, fail := reg.SetIconOverride("container", "", "docker-host", "portainer", "/api/devices/icon/app/portainer"); fail != nil {
		t.Fatal(fail)
	}

	center := &Center{DeviceRegistry: reg, Gateway: func() Gateway { return Gateway{} }}
	center.Enrich = func(context.Context, map[string]M) M {
		return M{"results": M{
			"c1": M{"container_name": "plain", "container_host": "docker-host"},
			"c2": M{"container_name": "portainer", "container_host": "docker-host"},
		}}
	}
	mux := http.NewServeMux()
	center.Register(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", "/api/devices/overview", nil))
	var out M
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("overview: %d %s", w.Code, w.Body.String())
	}
	type view struct {
		icon   string
		custom bool
	}
	got := map[string]view{}
	for _, raw := range api.Arr(out["devices"]) {
		d := api.Obj(raw)
		got[api.S(d, "kind")+" "+api.S(d, "name")] = view{api.S(d, "device_icon_url"), d["icon_custom"] == true}
	}
	for key, want := range map[string]view{
		"device iPhone-15-Pro":  {"/api/devices/icon/5665", false},
		"device AppleTV":        {"/api/devices/icon/4405", false},
		"device network-switch": {"", false},
		"device Proxmox":        {"/api/devices/icon/app/proxmox", false},
		"container plain":       {"", false},
		"container portainer":   {"/api/devices/icon/app/portainer", true},
	} {
		if v, ok := got[key]; !ok || v != want {
			t.Errorf("%s = %+v (present %v), want %+v", key, v, ok, want)
		}
	}
}

func TestCatalogSearchSplitsSeparatorsAndCamelCase(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata.json":
			fmt.Fprint(w, `{"proxmox":{"aliases":["Proxmox VE"]},"home-assistant":{"aliases":[]},"qbittorrent":{"aliases":["qBittorrent"]},"cplusplus":{"aliases":[]}}`)
		case "/public.json":
			fmt.Fprint(w, `{"devices":[]}`)
		default:
			fmt.Fprint(w, `{"dev_ids":{
				"1":{"name":"Apple iPhone 15 Pro Max"},"2":{"name":"Apple iPhone 15 Pro"},"3":{"name":"Apple iPhone 15"},
				"4":{"name":"Apple MacBook Pro 14"},"5":{"name":"Synology DS920+"},"6":{"name":"Apple TV 4K"},
				"7":{"name":"Synology DS218"},"8":{"name":"PlayStation 5"}
			}}`)
		}
	}))
	defer srv.Close()
	cat := NewIconCatalog(filepath.Join(t.TempDir(), "c"), filepath.Join(t.TempDir(), "missing.env"))
	cat.appMetaURL, cat.uiPublicURL, cat.unifiPublicURL = srv.URL+"/metadata.json", srv.URL+"/public.json", srv.URL+"/devicelist.json"
	cat.fetcher.direct = srv.Client()

	for query, want := range map[string][]string{
		"iPhone-15-Pro":  {"2", "1"},
		"iPhone15Pro":    {"2", "1"},
		"iphone 15 pro":  {"2", "1"},
		"MacBook_Pro":    {"4"},
		"MacBookPro":     {"4"},
		"Synology-DS920": {"5"},
		"DS920+":         {"5"},
		"AppleTV":        {"6"},
		"apple.tv":       {"6"},
		"PlayStation5":   {"8"},
		"proxmox-ve":     {"proxmox"},
		"Home_Assistant": {"home-assistant"},
		"home/assistant": {"home-assistant"},
		"qBittorrent":    {"qbittorrent"},
		"c++":            {}, // a lone letter must not match everything
		"---":            {},
		"no-such-icon":   {},
	} {
		got := []string{}
		for _, it := range searchItems(cat, "all", query) {
			got = append(got, it.ID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("search %q = %v, want %v", query, got, want)
		}
	}
	// A split match, even an exact one, ranks below the weakest literal match.
	tv := newCatalogQuery("AppleTV")
	literal := tv.score(IconCatalogItem{idLower: "x", nameLower: "remote", searchBlob: "x remote appletv"})
	split := tv.score(IconCatalogItem{idLower: "y", nameLower: "apple tv", searchBlob: "y apple tv"})
	if split <= 0 || split >= literal {
		t.Errorf("split score %d must be positive and below literal score %d", split, literal)
	}
	// A normalized exact name still ranks as an exact match.
	it := IconCatalogItem{idLower: "home-assistant", nameLower: "home assistant", searchBlob: "home-assistant home assistant"}
	if s := newCatalogQuery("Home_Assistant").score(it); s != 1000 {
		t.Errorf("normalized exact score = %d", s)
	}
}

func TestLayeredFingerprintCatalogAndContainerInference(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := New(state)

	// 写入本地磁盘缓存的应用图库（含 router、et 等泛指/短词条目，验证不会被误选为默认图标）
	appItems := []diskCatalogItem{
		{Source: "app", ID: "lucky", Name: "Lucky", IconURL: "/api/devices/icon/app/lucky"},
		{Source: "app", ID: "syncthing", Name: "Syncthing", IconURL: "/api/devices/icon/app/syncthing"},
		{Source: "app", ID: "movie-pilot", Name: "MoviePilot", IconURL: "/api/devices/icon/app/movie-pilot"},
		{Source: "app", ID: "qbittorrent", Name: "qBittorrent", IconURL: "/api/devices/icon/app/qbittorrent"},
		{Source: "app", ID: "clouddrive", Name: "Clouddrive", IconURL: "/api/devices/icon/app/clouddrive"},
		{Source: "app", ID: "router", Name: "Router", IconURL: "/api/devices/icon/app/router"},
		{Source: "app", ID: "et", Name: "ET", IconURL: "/api/devices/icon/app/et"},
	}
	tmpFile, err := reg.catalog.writeTemp(time.Now(), appItems)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpFile, reg.catalog.diskPath("app")); err != nil {
		t.Fatal(err)
	}
	unifiItems := []diskCatalogItem{
		{Source: "unifi", ID: "4626", Name: "Apple iPhone 13 Mini", Subtitle: "Apple, Inc. · Smartphone", IconURL: "/api/devices/icon/4626"},
		{Source: "unifi", ID: "5665", Name: "Apple iPhone 17", Subtitle: "Apple, Inc. · Smartphone", IconURL: "/api/devices/icon/5665"},
		{Source: "unifi", ID: "6110", Name: "Apple iPhone 18 Pro", Subtitle: "Apple, Inc. · Smartphone", IconURL: "/api/devices/icon/6110"},
		{Source: "unifi", ID: "6112", Name: "Apple iPhone Duo", Subtitle: "Apple, Inc. · Smartphone", IconURL: "/api/devices/icon/6112"},
		{Source: "unifi", ID: "2141", Name: "Apple Mac Mini", Subtitle: "Apple, Inc. · Desktop/Laptop", IconURL: "/api/devices/icon/2141"},
		{Source: "unifi", ID: "4593", Name: "Synology DS920+", Subtitle: "Synology Inc. · NAS", IconURL: "/api/devices/icon/4593"},
		{Source: "unifi", ID: "4152", Name: "T-Mobile Router", Subtitle: "T-Mobile · Network", IconURL: "/api/devices/icon/4152"},
		{Source: "unifi", ID: "4575", Name: "Lifx Smart Switch", Subtitle: "Lifx · Smart Home", IconURL: "/api/devices/icon/4575"},
		{Source: "unifi", ID: "2213", Name: "Linux Mint Debian", Subtitle: "Linux Mint · OS", IconURL: "/api/devices/icon/2213"},
	}
	unifiTmp, err := reg.catalog.writeTemp(time.Now(), unifiItems)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(unifiTmp, reg.catalog.diskPath("unifi")); err != nil {
		t.Fatal(err)
	}

	reg.ikuaiClients = map[string]M{
		// 1) 虚拟机业务名称精确命中应用图库，优先于底层 VMware 厂商 OUI
		"198.51.100.80": {"name": "Lucky", "vendor": "VMware", "online": true},
		// 2) 底层 model=iPhone + 简短备注 "13 mini" 自动合成精确命中 Apple iPhone 13 Mini (4626)，即使低优先级 dhcp_hostname 为 "iPhone" 也不截胡
		"198.51.100.114": {"name": "13 mini", "dhcp_hostname": "iPhone", "model": "iPhone", "vendor": "Apple", "online": true},
		"198.51.100.124": {"name": "晾衣机", "model": "米家智能晾衣架", "vendor": "Xiaomi", "online": true},
		"198.51.100.129": {"model": "iPhone", "vendor": "Apple"},
		// 3) 具体代数型号（iPhone_18_pro / iPhone Duo / DS920+）精确命中 UniFi 细分图标，泛称 Mac mini / Debian 仍保持精选代表图标
		"198.51.100.118": {"name": "iPhone_18_pro", "model": "iPhone", "vendor": "Apple", "online": true},
		"198.51.100.119": {"name": "iPhone Duo", "model": "iPhone", "vendor": "Apple", "online": true},
		"198.51.100.116": {"name": "Mac mini", "model": "Apple Mac mini", "vendor": "Apple", "online": true},
		"198.51.100.88":  {"name": "Debian", "vendor": "VMware", "online": true},
		"198.51.100.90":  {"name": "DS920+", "vendor": "Synology", "online": true},
		// 4) DHCP 原始主机名识别
		"198.51.100.104": {"name": "主卧灯", "dhcp_hostname": "yeelink-ceiling-v6", "vendor": "Espressif"},
		// 5) 无名称无具体型号时，专有虚拟化/品牌 OUI 保底
		"198.51.100.120": {"vendor": "HomeAssistant"},
		"198.51.100.126": {"vendor": "Proxmox"},
		"198.51.100.13":  {"name": "ET", "vendor": "VMware"},
		"198.51.100.123": {"vendor": "Apple"},
		// 6) 通用网卡芯片厂与泛指词（含 T-Mobile Router / Lifx Smart Switch 去品牌前缀后的泛指短词）绝不误判
		"198.51.100.200": {"name": "router", "vendor": "Intel"},
		"198.51.100.201": {"name": "smart switch", "vendor": "AzureWave"},
		"198.51.100.202": {"vendor": "Broadlink"},
	}
	reg.ikuaiTimestamp = float64(time.Now().Unix())

	snap := reg.Snapshot()
	wantDevices := map[string]string{
		"198.51.100.80":  "/api/devices/icon/app/lucky",
		"198.51.100.114": "/api/devices/icon/4626",
		"198.51.100.124": "/api/devices/icon/app/xiaomi-global",
		"198.51.100.129": "/api/devices/icon/5665",
		"198.51.100.118": "/api/devices/icon/6110",
		"198.51.100.119": "/api/devices/icon/6112",
		"198.51.100.116": "/api/devices/icon/5419",
		"198.51.100.88":  "/api/devices/icon/app/debian-linux",
		"198.51.100.90":  "/api/devices/icon/4593",
		"198.51.100.104": "/api/devices/icon/4801",
		"198.51.100.120": "/api/devices/icon/app/home-assistant",
		"198.51.100.126": "/api/devices/icon/app/proxmox",
		"198.51.100.13":  "/api/devices/icon/app/vmware",
		"198.51.100.123": "/api/devices/icon/app/apple",
		"198.51.100.200": "",
		"198.51.100.201": "",
		"198.51.100.202": "",
	}
	for ip, want := range wantDevices {
		if got := snap.IconURL(ip); got != want {
			t.Errorf("IconURL(%q) = %q, want %q", ip, got, want)
		}
		if snap.HasCustomIcon(ip) {
			t.Errorf("HasCustomIcon(%q) must be false for inferred icon", ip)
		}
	}

	// 验证设备先无备注（默认通用 iPhone 5665），后续在爱快改名为 iPhone_18_pro 后自动升级为 6110 专属图标
	reg.ikuaiClients["198.51.100.129"] = M{"name": "iPhone_18_pro", "model": "iPhone", "vendor": "Apple"}
	if got := reg.Snapshot().IconURL("198.51.100.129"); got != "/api/devices/icon/6110" {
		t.Errorf("dynamic rename to iPhone_18_pro: got %q, want /api/devices/icon/6110", got)
	}
	// 若改为非型号昵称（如“家人的手机”），仍由底层 model=iPhone 稳健兜底通用 iPhone 图标 5665
	reg.ikuaiClients["198.51.100.129"] = M{"name": "家人的手机", "model": "iPhone", "vendor": "Apple"}
	if got := reg.Snapshot().IconURL("198.51.100.129"); got != "/api/devices/icon/5665" {
		t.Errorf("nickname fallback via underlying model: got %q, want /api/devices/icon/5665", got)
	}

	// 验证跨采集源不同 MAC 绝不错误合成（例如陈旧 UniFi 缓存为 iPhone，而爱快/OpenWrt 同 IP 已分配给另一台不同 MAC 设备）
	reg.clients = map[string]M{
		"198.51.100.210": {"mac": "aa:bb:cc:00:11:01", "model_name": "iPhone"},
	}
	reg.ikuaiClients["198.51.100.210"] = M{"mac": "aa:bb:cc:00:11:02", "name": "13 mini", "vendor": "AzureWave"}
	reg.aliases = map[string]M{"198.51.100.210": {"alias": "13 mini"}}
	if got := reg.Snapshot().IconURL("198.51.100.210"); got == "/api/devices/icon/4626" {
		t.Fatalf("cross-collector mismatched MAC must not synthesize specific model icon, got %q", got)
	}

	// 验证华硕采集源也参与图标推断与 MAC 一致性保护
	reg.asusClients = map[string]M{
		"198.51.100.220": {"mac": "aa:bb:cc:00:22:01", "name": "PS5", "hostname": "PS5-1234", "vendor": "Sony"},
		"198.51.100.221": {"mac": "aa:bb:cc:00:22:02", "name": "LivingRoom", "vendor": "Apple"},
	}
	reg.clients["198.51.100.221"] = M{"mac": "aa:bb:cc:00:22:99", "model_name": "iPhone"}
	if got := reg.Snapshot().IconURL("198.51.100.220"); got != "/api/devices/icon/4454" {
		t.Errorf("ASUS PS5 icon: got %q, want /api/devices/icon/4454", got)
	}
	reg.asusClients["198.51.100.222"] = M{"mac": "aa:bb:cc:00:22:03", "name": "13 mini", "vendor": "AzureWave"}
	reg.clients["198.51.100.222"] = M{"mac": "aa:bb:cc:00:22:04", "model_name": "iPhone"}
	reg.aliases["198.51.100.222"] = M{"alias": "13 mini"}
	if got := reg.Snapshot().IconURL("198.51.100.222"); got == "/api/devices/icon/4626" {
		t.Fatalf("ASUS mismatched MAC must not synthesize specific model icon, got %q", got)
	}

	// 验证 IconCatalog.Close 在请求确已进入服务端后可立即取消在途请求，且在超时保护内干净汇合后台加载协程
	hang := make(chan struct{})
	reqStarted := make(chan struct{}, 2)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case reqStarted <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-hang:
		}
	}))
	defer func() {
		close(hang)
		slowSrv.Close()
	}()
	closingCat := NewIconCatalog(filepath.Join(t.TempDir(), "closing"), filepath.Join(t.TempDir(), "missing.env"))
	closingCat.appMetaURL = slowSrv.URL + "/metadata.json"
	closingCat.unifiPublicURL = slowSrv.URL + "/devicelist.json"
	closingCat.fetcher.direct = slowSrv.Client()
	warmDone := make(chan struct{})
	go func() {
		defer close(warmDone)
		closingCat.Warmup(context.Background())
	}()
	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("Warmup did not reach catalog server in time")
	}
	closeDone := make(chan struct{})
	go func() {
		defer close(closeDone)
		closingCat.Close()
	}()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("IconCatalog.Close timed out waiting for in-flight load")
	}
	select {
	case <-warmDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Warmup outlived IconCatalog.Close")
	}

	// 验证 Docker 容器精确匹配、Compose 实例后缀与末尾主版本号剥离，且不标为自定义图标
	wantContainers := map[string]string{
		"syncthing":     "/api/devices/icon/app/syncthing",
		"moviepilot":    "/api/devices/icon/app/movie-pilot",
		"qbittorrent-1": "/api/devices/icon/app/qbittorrent",
		"clouddrive2":   "/api/devices/icon/app/clouddrive",
		"plain":         "",
		"et":            "",
		"115sub-lite":   "",
	}
	for cname, want := range wantContainers {
		if got := snap.EffectiveIconURL("198.51.100.80", "nas-host", cname); got != want {
			t.Errorf("EffectiveIconURL(container=%q) = %q, want %q", cname, got, want)
		}
		if snap.HasCustomContainerIcon("nas-host", cname) {
			t.Errorf("HasCustomContainerIcon(%q) must be false for inferred icon", cname)
		}
	}
}
