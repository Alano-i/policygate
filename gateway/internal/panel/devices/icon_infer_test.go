package devices

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
		"可爱快乐", "石头", "苹果", "交换机", "客厅的灯", "raspberries", "Synology Router", "QNAP Switch",
		"\x00\xff\xfe", strings.Repeat("x", 4096) + "-iphone",
	} {
		if got := inferIconURL(name); got != "" {
			t.Errorf("%q must not get a default icon, got %q", name, got)
		}
	}
}

func TestIconRulesAreWellFormed(t *testing.T) {
	for _, r := range iconRules {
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

	// A container never takes an inferred icon, from its host or its own name.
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
