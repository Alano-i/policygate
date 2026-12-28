package devices

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestMultiSourceIconProxySecurityAndCaching(t *testing.T) {
	icon := minimalPNG()
	var uiHits, appHits atomic.Int32

	uiUUID := "1ec20a87-b6e0-74f4-6a7b-b85bd507200e"
	uiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uiHits.Add(1)
		switch r.URL.Path {
		case "/ui/icons/" + uiUUID + "_101x101.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
		case "/ui/icons/11111111-1111-1111-1111-111111111111_101x101.png":
			w.Header().Set("Location", "http://127.0.0.1/evil.png")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer uiSrv.Close()

	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		appHits.Add(1)
		switch r.URL.Path {
		case "/flaresolverr.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(icon)
		case "/bad-magic.png":
			_, _ = w.Write([]byte("<svg>not png</svg>"))
		case "/huge.png":
			_, _ = w.Write(append(append([]byte(nil), pngMagic...), bytes.Repeat([]byte("X"), maxIconBytes+128)...))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer appSrv.Close()

	cacheDir := filepath.Join(t.TempDir(), "device_icons")
	ic := NewIconCache(cacheDir)
	ic.baseURL = uiSrv.URL
	ic.appBaseURL = appSrv.URL
	// Keep no-redirect behavior even with httptest client.
	client := uiSrv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	ic.fetcher.direct = client

	mux := http.NewServeMux()
	ic.Register(mux)

	// 1. UI hardware icon fetches, validates PNG, writes 0600 disk cache, and hits cache on 2nd request.
	w1 := httptest.NewRecorder()
	mux.ServeHTTP(w1, httptest.NewRequest("GET", "/api/devices/icon/ui/"+uiUUID, nil))
	if w1.Code != http.StatusOK || !bytes.Equal(w1.Body.Bytes(), icon) {
		t.Fatalf("ui icon first fetch: code=%d len=%d", w1.Code, w1.Body.Len())
	}
	if fi, err := os.Stat(filepath.Join(cacheDir, "ui_"+uiUUID+".png")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("ui cached file perm = %v err = %v", fi, err)
	}
	w2 := httptest.NewRecorder()
	mux.ServeHTTP(w2, httptest.NewRequest("GET", "/api/devices/icon/ui/"+uiUUID, nil))
	if w2.Code != http.StatusOK || uiHits.Load() != 1 {
		t.Fatalf("ui cache miss: code=%d hits=%d", w2.Code, uiHits.Load())
	}

	// 2. Dashboard-icons app icon fetches and caches cleanly.
	a1 := httptest.NewRecorder()
	mux.ServeHTTP(a1, httptest.NewRequest("GET", "/api/devices/icon/app/flaresolverr", nil))
	if a1.Code != http.StatusOK || !bytes.Equal(a1.Body.Bytes(), icon) {
		t.Fatalf("app icon first fetch: code=%d len=%d", a1.Code, a1.Body.Len())
	}
	if fi, err := os.Stat(filepath.Join(cacheDir, "app_flaresolverr.png")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("app cached file perm = %v err = %v", fi, err)
	}
	a2 := httptest.NewRecorder()
	mux.ServeHTTP(a2, httptest.NewRequest("GET", "/api/devices/icon/app/flaresolverr", nil))
	if a2.Code != http.StatusOK || appHits.Load() != 1 {
		t.Fatalf("app cache miss: code=%d hits=%d", a2.Code, appHits.Load())
	}

	// 3. Redirects, invalid magic bytes, and oversized responses are rejected (502) and never cached.
	for _, target := range []string{
		"/api/devices/icon/ui/11111111-1111-1111-1111-111111111111",
		"/api/devices/icon/app/bad-magic",
		"/api/devices/icon/app/huge",
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", target, nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("%s status = %d, want 502", target, rec.Code)
		}
	}

	// 4. Invalid UUIDs and slugs (path traversal, uppercase, symbols, too long) return 400 without hitting upstream.
	beforeUI, beforeApp := uiHits.Load(), appHits.Load()
	for _, bad := range []string{
		"/api/devices/icon/ui/NOT-A-UUID",
		"/api/devices/icon/ui/1EC20A87-B6E0-74F4-6A7B-B85BD507200E",
		"/api/devices/icon/ui/..%2Fetc%2Fpasswd",
		"/api/devices/icon/app/..%2Fsecret",
		"/api/devices/icon/app/foo..bar",
		"/api/devices/icon/app/-leading-dash",
		"/api/devices/icon/app/UpperCase",
		"/api/devices/icon/app/" + strings.Repeat("a", 85),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("GET", bad, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad path %q status = %d, want 400", bad, rec.Code)
		}
	}
	if uiHits.Load() != beforeUI || appHits.Load() != beforeApp {
		t.Fatalf("invalid params hit upstream: ui=%d->%d app=%d->%d", beforeUI, uiHits.Load(), beforeApp, appHits.Load())
	}

	// 5. Public IP filter blocks private, loopback, CGNAT, and link-local addresses (anti-SSRF).
	for _, blocked := range []string{"127.0.0.1", "10.0.0.8", "192.168.1.1", "172.16.0.0", "100.64.0.1", "169.254.169.254", "::1", "fc00::1", "fe80::1"} {
		if isPublicIconIP(netip.MustParseAddr(blocked)) {
			t.Fatalf("expected %s to be blocked as non-public IP", blocked)
		}
	}
	if !isPublicIconIP(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("expected 1.1.1.1 to be allowed as public IP")
	}

	// 6. Redirect whitelist only permits HTTPS redirects to approved CDN hosts.
	for _, allowed := range []string{
		"https://raw.githubusercontent.com/homarr-labs/dashboard-icons/HEAD/png/flaresolverr.png",
		"https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/docker.png",
		"https://static.ui.com/fingerprint/ui/icons/1ec20a87-b6e0-74f4-6a7b-b85bd507200e_101x101.png",
	} {
		u, _ := url.Parse(allowed)
		if !isAllowedIconURL(u) {
			t.Fatalf("expected redirect %q to be allowed", allowed)
		}
	}
	for _, denied := range []string{
		"http://raw.githubusercontent.com/homarr-labs/dashboard-icons/HEAD/png/flaresolverr.png",
		"https://127.0.0.1/evil.png",
		"https://10.0.0.8/secret.png",
		"https://evil.example/icon.png",
		"https://user:pass@raw.githubusercontent.com/x.png",
	} {
		u, _ := url.Parse(denied)
		if isAllowedIconURL(u) {
			t.Fatalf("expected redirect %q to be denied", denied)
		}
	}
}

func TestNormalizeSafeIconURL(t *testing.T) {
	validCases := map[string]string{
		"/api/devices/icon/4456":                                    "/api/devices/icon/4456",
		"/api/devices/icon/4456?engine=0":                           "/api/devices/icon/4456",
		"/api/devices/icon/4456?engine=2":                           "/api/devices/icon/4456?engine=2",
		"/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e": "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e",
		"/api/devices/icon/app/flaresolverr":                        "/api/devices/icon/app/flaresolverr",
		"/api/devices/icon/app/adguard-home":                        "/api/devices/icon/app/adguard-home",
		"/api/devices/icon/app/node.js_1":                           "/api/devices/icon/app/node.js_1",
	}
	for in, want := range validCases {
		got, ok := NormalizeSafeIconURL(in)
		if !ok || got != want {
			t.Fatalf("NormalizeSafeIconURL(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}
	for _, bad := range []string{
		"",
		"https://static.ui.com/fingerprint/0/4456_101x101.png",
		"//evil.example/icon.png",
		"javascript:alert(1)",
		"data:image/png;base64,iVBORw0KGgo=",
		"/api/devices/icon/0",
		"/api/devices/icon/4456?engine=2&foo=1",
		"/api/devices/icon/ui/invalid-uuid",
		"/api/devices/icon/app/foo..bar",
		"/api/devices/icon/app/foo/bar",
		"/api/devices/icon/app/flaresolverr#hash",
	} {
		if got, ok := NormalizeSafeIconURL(bad); ok {
			t.Fatalf("NormalizeSafeIconURL(%q) unexpectedly accepted as %q", bad, got)
		}
	}
}

func TestIconCatalogMultiSourceSearchCachingAndDegradation(t *testing.T) {
	const unifiKey = "secret-unifi-catalog-key"
	var appHits, uiHits, unifiHits atomic.Int32
	var failUI atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata.json":
			appHits.Add(1)
			fmt.Fprint(w, `{
				"flaresolverr":{"base":"svg","aliases":["FlareSolverr"],"categories":["Proxy","Media"]},
				"qbittorrent":{"base":"svg","aliases":["qBittorrent"],"categories":["Downloads"]},
				"docker":{"base":"svg","aliases":[],"categories":["Containers"]},
				"bad..slug":{"base":"png","aliases":["Evil"],"categories":[]}
			}`)
		case "/public.json":
			uiHits.Add(1)
			if failUI.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, `{"version":"1","devices":[
				{"deviceType":"console","shortnames":["UCG-Fiber","UCGF"],"sku":"UCG-Fiber","icon":{"id":"1ec20a87-b6e0-74f4-6a7b-b85bd507200e"},"line":{"name":"UniFi"},"product":{"name":"Cloud Gateway Fiber","abbrev":"UCG Fiber"}},
				{"deviceType":"switch","shortnames":["USW-Pro-HD-24-PoE"],"sku":"USW-Pro-HD-24-PoE","icon":{"id":"2ec20a87-b6e0-74f4-6a7b-b85bd507200e"},"line":{"name":"UniFi"},"product":{"name":"Pro HD 24 PoE"}}
			]}`)
		case "/proxy/network/v2/api/fingerprint_devices/0":
			unifiHits.Add(1)
			fmt.Fprintf(w, `{
				"dev_ids":{
					"4456":{"name":"Apple HomePod %s","vendor_id":"1","family_id":"2","dev_type_id":"3"},
					"4454":{"name":"PlayStation 5","vendor_id":"2","family_id":"3","dev_type_id":"4"},
					"0":{"name":"InvalidZero","vendor_id":"1"}
				},
				"vendor_ids":{"1":"Apple","2":"Sony"},
				"family_ids":{"2":"Smart Speaker","3":"Game Console"},
				"dev_type_ids":{"3":"Audio","4":"Console"}
			}`, unifiKey)
		case "/devicelist.json":
			fmt.Fprint(w, `{"dev_ids":{"4454":{"name":"PlayStation 5","vendor_id":"2"}},"vendor_ids":{"2":"Sony"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	unifiEnv := filepath.Join(st.SecretsDir, "unifi.env")
	if err := config.WriteEnv(unifiEnv, "UNIFI_HOST="+srv.URL, "UNIFI_API_KEY="+unifiKey); err != nil {
		t.Fatal(err)
	}

	catalogDir := filepath.Join(st.DataDir, "cache", "icon_catalogs")
	cat := NewIconCatalog(catalogDir, unifiEnv)
	cat.appMetaURL = srv.URL + "/metadata.json"
	cat.uiPublicURL = srv.URL + "/public.json"
	cat.fetcher.direct = srv.Client()

	// 1. Partial failure on ui source must not break app or unifi search.
	failUI.Store(true)
	resPartial := cat.Search(context.Background(), "all", "flaresolverr", 20)
	itemsPartial := resPartial["items"].([]IconCatalogItem)
	if len(itemsPartial) != 1 || itemsPartial[0].IconURL != "/api/devices/icon/app/flaresolverr" {
		t.Fatalf("partial search failed: %+v", itemsPartial)
	}
	// Verify UniFi API key is redacted from fingerprint entries.
	resHomePod := cat.Search(context.Background(), "unifi", "homepod", 20)
	itemsHP := resHomePod["items"].([]IconCatalogItem)
	if len(itemsHP) != 1 || strings.Contains(itemsHP[0].Name, unifiKey) || itemsHP[0].IconURL != "/api/devices/icon/4456" {
		t.Fatalf("unifi fingerprint item = %+v", itemsHP)
	}

	// 2. Recover UI source after cooldown and verify disk cache files + permissions.
	failUI.Store(false)
	cat.now = func() time.Time { return time.Now().Add(iconCatalogFailCooldown + 2*time.Second) }
	resUI := cat.Search(context.Background(), "ui", "gateway fiber", 20)
	itemsUI := resUI["items"].([]IconCatalogItem)
	if len(itemsUI) != 1 || itemsUI[0].IconURL != "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e" {
		t.Fatalf("ui public.json search failed: %+v", itemsUI)
	}
	for _, fn := range []string{"dashboard_icons.json", "ui_public.json", "unifi_fingerprints.json"} {
		fi, err := os.Stat(filepath.Join(catalogDir, fn))
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("catalog cache %s perm = %v err = %v", fn, fi, err)
		}
	}

	// 3. Cold-start second catalog instance must serve directly from 24h disk cache without upstream calls.
	hitsAppBefore, hitsUIBefore, hitsUniFiBefore := appHits.Load(), uiHits.Load(), unifiHits.Load()
	catCold := NewIconCatalog(catalogDir, unifiEnv)
	catCold.appMetaURL = srv.URL + "/metadata.json"
	catCold.uiPublicURL = srv.URL + "/public.json"
	catCold.fetcher.direct = srv.Client()
	catCold.now = cat.now
	resCold := catCold.Search(context.Background(), "all", "", 48)
	if len(resCold["items"].([]IconCatalogItem)) < 5 {
		t.Fatalf("expected featured items from disk cache, got %v", resCold["items"])
	}
	if appHits.Load() != hitsAppBefore || uiHits.Load() != hitsUIBefore || unifiHits.Load() != hitsUniFiBefore {
		t.Fatalf("disk cache missed on cold restart: app=%d->%d ui=%d->%d unifi=%d->%d",
			hitsAppBefore, appHits.Load(), hitsUIBefore, uiHits.Load(), hitsUniFiBefore, unifiHits.Load())
	}

	// 4. Without a controller the unifi source loads the public index instead.
	catNoUniFi := NewIconCatalog(filepath.Join(t.TempDir(), "catalogs"), filepath.Join(t.TempDir(), "missing.env"))
	catNoUniFi.appMetaURL = srv.URL + "/metadata.json"
	catNoUniFi.uiPublicURL = srv.URL + "/public.json"
	catNoUniFi.unifiPublicURL = srv.URL + "/devicelist.json"
	catNoUniFi.fetcher.direct = srv.Client()
	resNoUniFi := catNoUniFi.Search(context.Background(), "all", "qbittorrent", 10)
	sources := api.Obj(resNoUniFi["sources"])
	if u := api.Obj(sources["unifi"]); u["available"] != true || u["ready"] != true || u["count"] != 1 {
		t.Fatalf("expected the public unifi index to be available, got %v", u)
	}
	if len(resNoUniFi["items"].([]IconCatalogItem)) != 1 {
		t.Fatalf("expected qbittorrent match without unifi, got %v", resNoUniFi["items"])
	}
}

func TestIconOverrideCRUDPriorityAndOverview(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Seed UniFi client icon for 192.168.1.20 and alias for 192.168.1.1.
	if err := store.WriteJSON(filepath.Join(st.DataDir, clientsFile), M{
		"updated_at":    "2026-12-27T00:00:00Z",
		"updated_at_ts": float64(time.Now().Unix()),
		"clients": M{
			"192.168.1.20": M{"name": "Sonos", "icon_id": "4456", "icon_engine": "0", "online": true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		Runtime: config.Runtime{
			ConnAgents: []config.Agent{{Name: "192.168.1.10", URL: "http://192.168.1.10:9876"}},
		},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := New(state)
	if fail := reg.Set("192.168.1.1", "Main Gateway", "", false); fail != nil {
		t.Fatal(fail)
	}

	mux := http.NewServeMux()
	reg.RegisterIcons(mux)

	// 1. Reject arbitrary external URLs or invalid targets.
	for _, payload := range []string{
		`{"kind":"device","ip":"192.168.1.1","icon_url":"https://evil.test/x.png"}`,
		`{"kind":"device","ip":"192.168.1.1","icon_url":"javascript:alert(1)"}`,
		`{"kind":"container","container_host":"docker-host","container_name":"","icon_url":"/api/devices/icon/app/flaresolverr"}`,
		`{"kind":"device","ip":"not-an-ip","icon_url":"/api/devices/icon/app/docker"}`,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/devices/icon-override", strings.NewReader(payload)))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("payload %s status = %d, want 400", payload, rec.Code)
		}
	}

	// 2. Save custom icons for a physical device (overriding UniFi), main gateway, and Docker container.
	gwIcon := "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e"
	appIcon := "/api/devices/icon/app/flaresolverr"
	sonosOverride := "/api/devices/icon/app/sonos"
	for _, payload := range []string{
		fmt.Sprintf(`{"kind":"device","ip":"192.168.1.1","icon_url":"%s"}`, gwIcon),
		fmt.Sprintf(`{"kind":"device","ip":"192.168.1.20","icon_url":"%s"}`, sonosOverride),
		fmt.Sprintf(`{"kind":"container","container_host":"docker-host","container_name":"flaresolverr","icon_url":"%s"}`, appIcon),
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest("PUT", "/api/devices/icon-override", strings.NewReader(payload)))
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT %s failed: %d %s", payload, rec.Code, rec.Body.String())
		}
	}

	// Verify persistence file mode is 0600 and reload into a new registry.
	if fi, err := os.Stat(filepath.Join(st.DataDir, iconOverridesFile)); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("override file perm = %v err = %v", fi, err)
	}
	reloaded := New(state)
	snap := reloaded.Snapshot()

	// Priority: manual override beats UniFi auto icon.
	if got := snap.IconURL("192.168.1.20"); got != sonosOverride || !snap.HasCustomIcon("192.168.1.20") {
		t.Fatalf("manual override should beat UniFi: got=%q custom=%v", got, snap.HasCustomIcon("192.168.1.20"))
	}
	if got := snap.IconURL("192.168.1.1"); got != gwIcon {
		t.Fatalf("gateway icon = %q, want %q", got, gwIcon)
	}
	// Case-insensitive container key normalization.
	if got := snap.ContainerIconURL("DOCKER-HOST", "FlareSolverr"); got != appIcon {
		t.Fatalf("container icon = %q, want %q", got, appIcon)
	}
	// Container without override must NOT inherit host physical icon.
	if got := snap.EffectiveIconURL("192.168.1.20", "docker-host", "other-container"); got != "" {
		t.Fatalf("container without override should be empty, got %q", got)
	}

	// 3. Verify overview exposes both physical device and container custom icons accurately.
	center := &Center{DeviceRegistry: reloaded}
	rows := center.rows(
		[]any{
			M{"id": "c1", "metadata": M{"sourceIP": "192.168.1.10"}, "download": 100, "upload": 50, "chains": []any{"DIRECT"}},
			M{"id": "c2", "metadata": M{"sourceIP": "192.168.1.10"}, "download": 100, "upload": 50, "chains": []any{"DIRECT"}},
		},
		M{
			"c1": M{"container_host": "docker-host", "container_name": "flaresolverr"},
			"c2": M{"container_host": "docker-host", "container_name": "unconfigured-app"},
		},
		M{}, nil, time.Now(),
	)
	var foundGW, foundFlare, foundUnconf *row
	for _, r := range rows {
		switch {
		case r.Kind == "device" && r.IP == "192.168.1.1":
			foundGW = r
		case r.Kind == "container" && r.Name == "flaresolverr":
			foundFlare = r
		case r.Kind == "container" && r.Name == "unconfigured-app":
			foundUnconf = r
		}
	}
	if foundGW == nil || foundGW.IconURL != gwIcon || !foundGW.IconCustom {
		t.Fatalf("overview gateway row = %+v", foundGW)
	}
	if foundFlare == nil || foundFlare.IconURL != appIcon || !foundFlare.IconCustom {
		t.Fatalf("overview flaresolverr row = %+v", foundFlare)
	}
	if foundUnconf == nil || foundUnconf.IconURL != "" || foundUnconf.IconCustom {
		t.Fatalf("overview unconfigured container row = %+v", foundUnconf)
	}

	// 4. Delete physical device override -> falls back cleanly to UniFi auto icon.
	mux2 := http.NewServeMux()
	reloaded.RegisterIcons(mux2)
	delReq := httptest.NewRequest("DELETE", "/api/devices/icon-override?kind=device&ip=192.168.1.20", nil)
	delRec := httptest.NewRecorder()
	mux2.ServeHTTP(delRec, delReq)
	var delBody M
	if delRec.Code != http.StatusOK || json.Unmarshal(delRec.Body.Bytes(), &delBody) != nil || delBody["removed"] != true {
		t.Fatalf("DELETE override failed: %d %s", delRec.Code, delRec.Body.String())
	}
	if got := reloaded.Snapshot().IconURL("192.168.1.20"); got != "/api/devices/icon/4456" || reloaded.Snapshot().HasCustomIcon("192.168.1.20") {
		t.Fatalf("after delete should fall back to UniFi 4456, got %q custom=%v", got, reloaded.Snapshot().HasCustomIcon("192.168.1.20"))
	}
}

// Icon metadata and app icons share the live fetch proxy setting.
func TestIconCatalogAndAppIconsUseSubFetchProxy(t *testing.T) {
	icon := minimalPNG()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case "cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/metadata.json":
			fmt.Fprint(w, `{"proxmox-backup-server":{"aliases":["Proxmox Backup Server"],"categories":["Backup"]}}`)
		case "cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/proxmox-backup-server.png":
			http.Redirect(w, r, "https://raw.githubusercontent.com/homarr-labs/dashboard-icons/HEAD/png/proxmox-backup-server.png", http.StatusMovedPermanently)
		case "raw.githubusercontent.com/homarr-labs/dashboard-icons/HEAD/png/proxmox-backup-server.png":
			_, _ = w.Write(icon)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer origin.Close()
	proxy := newConnectProxy(t, origin)
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	cfg.SubFetchProxy = proxy.URL
	reg := New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)})
	var direct atomic.Int32
	insecure := &tls.Config{InsecureSkipVerify: true}
	reg.catalog.fetcher.direct, reg.catalog.fetcher.proxyTLS = failingClient(&direct), insecure
	reg.icons.fetcher.direct, reg.icons.fetcher.proxyTLS = failingClient(&direct), insecure

	items := reg.catalog.Search(context.Background(), "app", "proxmox", 10)["items"].([]IconCatalogItem)
	if len(items) != 1 || items[0].IconURL != "/api/devices/icon/app/proxmox-backup-server" {
		t.Fatalf("catalog via proxy = %+v", items)
	}
	got, err := reg.icons.GetApp(context.Background(), "proxmox-backup-server")
	if err != nil || !bytes.Equal(got, icon) {
		t.Fatalf("app icon via proxy: %d bytes, %v", len(got), err)
	}
	if want := "cdn.jsdelivr.net:443 cdn.jsdelivr.net:443 raw.githubusercontent.com:443"; strings.Join(proxy.seen(), " ") != want || direct.Load() != 0 {
		t.Fatalf("tunnels = %v direct = %d", proxy.seen(), direct.Load())
	}
	for name, want := range map[string]bool{
		"app_proxmox-backup-server.png": true, "ui_1ec20a87-b6e0-74f4-6a7b-b85bd507200e.png": true, "2_4456.png": true,
		"app_Bad.png": false, "ui_x.png": false, "custom": false, "app_x.txt": false,
	} {
		if isProxyCacheFile(name) != want {
			t.Errorf("isProxyCacheFile(%q) = %v", name, !want)
		}
	}
}

func TestContainerIconKeyIsUnambiguousAndKeepsSavedKeys(t *testing.T) {
	// Segments without a delimiter keep the original key format.
	if got := ContainerIconKey("Docker-Host", "FlareSolverr"); got != "container:docker-host:flaresolverr" {
		t.Fatalf("plain key = %q", got)
	}
	seen := map[string][2]string{}
	for _, target := range [][2]string{
		{"a:b", "c"}, {"a", "b:c"}, {"a%3ab", "c"}, {"a", "b%3ac"}, {"a%253ab", "c"},
		{"192.0.2.10:9105", "app"}, {"192.0.2.10", "9105:app"}, {"2001:db8::1", "app"},
	} {
		key := ContainerIconKey(target[0], target[1])
		if prev, dup := seen[key]; key == "" || dup {
			t.Fatalf("%v and %v share key %q", prev, target, key)
		}
		seen[key] = target
		host, name := parseContainerIconKey(strings.TrimPrefix(key, "container:"))
		if host != target[0] || name != target[1] {
			t.Fatalf("round trip of %v = %q %q", target, host, name)
		}
	}

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	icon := func(slug string) string { return "/api/devices/icon/app/" + slug }
	// Keys as written before segments were escaped.
	if err := store.WriteJSON(filepath.Join(st.DataDir, iconOverridesFile), map[string]string{
		"container:docker-host:plain":     icon("plain"),
		"container:192.0.2.10:9105:port":  icon("port"),
		"container:2001:db8::1:six":       icon("six"),
		"container:100%host:percent":      icon("percent"),
		"container::missing-host":         icon("bad"),
		"container:missing-name:":         icon("bad"),
		"container:no-container-segments": icon("bad"),
	}); err != nil {
		t.Fatal(err)
	}
	state := &api.State{PolicyStore: st, Config: config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}}
	reg := New(state)
	if n := len(reg.Snapshot().iconOverrides); n != 4 {
		t.Fatalf("loaded %d overrides, want 4: %v", n, reg.Snapshot().iconOverrides)
	}
	for _, target := range [][2]string{{"a:b", "c"}, {"a", "b:c"}} {
		if _, _, fail := reg.SetIconOverride("container", "", target[0], target[1], icon("split-"+target[0][:1]+fmt.Sprint(len(target[0])))); fail != nil {
			t.Fatal(fail)
		}
	}
	// The first save rewrites the file; everything must survive a reload.
	for _, r := range []*DeviceRegistry{reg, New(state)} {
		snap := r.Snapshot()
		for _, tc := range [][3]string{
			{"docker-host", "plain", "plain"}, {"192.0.2.10:9105", "port", "port"}, {"2001:db8::1", "six", "six"},
			{"100%host", "percent", "percent"}, {"a:b", "c", "split-a3"}, {"a", "b:c", "split-a1"},
		} {
			if got := snap.ContainerIconURL(tc[0], tc[1]); got != icon(tc[2]) {
				t.Fatalf("icon of %q/%q = %q, want %q", tc[0], tc[1], got, icon(tc[2]))
			}
		}
	}
}

func uniFiCatalog(t *testing.T, handler http.HandlerFunc) *IconCatalog {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	env := filepath.Join(t.TempDir(), "unifi.env")
	if err := config.WriteEnv(env, "UNIFI_HOST="+srv.URL, "UNIFI_API_KEY=test-key"); err != nil {
		t.Fatal(err)
	}
	cat := NewIconCatalog(filepath.Join(t.TempDir(), "catalogs"), env)
	cat.unifiPublicURL = "https://catalog.example.test/devicelist.json" // blocked by the host list
	return cat
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

const publicFingerprints = `{
	"dev_ids":{
		"4456":{"name":"  Apple\u0000\tHome\u0007Pod\n mini ","vendor_id":"1","family_id":"2","dev_type_id":"3"},
		"7":{"name":" \u0000\n ","vendor_id":"1"},
		"0":{"name":"InvalidZero"}
	},
	"vendor_ids":{"1":"Apple \r\n Inc."},
	"family_ids":{"2":"Smart\u0000  Speaker"},
	"dev_type_ids":{"3":"\tAudio\u001b"}
}`

// publicFingerprintServer points cat at a counted stand-in for the public index.
func publicFingerprintServer(t *testing.T, cat *IconCatalog, handler http.HandlerFunc) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-API-Key") != "" {
			t.Error("controller key sent to the public index")
		}
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	cat.unifiPublicURL, cat.fetcher.direct = srv.URL+"/devicelist.json", srv.Client()
	return &hits
}

func searchItems(cat *IconCatalog, source, query string) []IconCatalogItem {
	return cat.Search(context.Background(), source, query, 10)["items"].([]IconCatalogItem)
}

func TestUniFiPublicIndexWithoutController(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.env")
	cat := NewIconCatalog(filepath.Join(t.TempDir(), "catalogs"), missing)
	if cat.unifiPublicURL != "https://static.ui.com/fingerprint/0/devicelist.json" {
		t.Fatalf("default public index = %q", cat.unifiPublicURL)
	}
	if u, err := url.Parse(cat.unifiPublicURL); err != nil || !isAllowedIconURL(u) {
		t.Fatalf("default public index is not on the host list: %v", err)
	}
	hits := publicFingerprintServer(t, cat, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, publicFingerprints) })

	res := cat.Search(context.Background(), "unifi", "", 10)
	if u := api.Obj(api.Obj(res["sources"])["unifi"]); u["available"] != true || u["ready"] != true || u["count"] != 1 {
		t.Fatalf("unifi source = %v", u)
	}
	// Control characters and extra whitespace are cleaned without a controller key too.
	items := searchItems(cat, "unifi", "homepod")
	if len(items) != 1 || items[0].Name != "Apple HomePod mini" || items[0].Subtitle != "Apple Inc. · Smart Speaker" ||
		strings.Join(items[0].Keywords, "|") != "Apple Inc.|Smart Speaker|Audio" || items[0].IconURL != "/api/devices/icon/4456" {
		t.Fatalf("public fingerprint items = %+v", items)
	}
	if fi, err := os.Stat(cat.diskPath("unifi")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("disk cache = %v, %v", fi, err)
	}
	cold := NewIconCatalog(cat.dir, missing)
	cold.unifiPublicURL, cold.fetcher.direct = cat.unifiPublicURL, cat.fetcher.direct
	if got := searchItems(cold, "unifi", "homepod"); len(got) != 1 || hits.Load() != 1 {
		t.Fatalf("cold start items = %+v, public hits = %d", got, hits.Load())
	}
}

func TestUniFiControllerIsPreferredOverPublicIndex(t *testing.T) {
	cat := uniFiCatalog(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"dev_ids":{"1":{"name":"Controller Device"}}}`)
	})
	hits := publicFingerprintServer(t, cat, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, publicFingerprints) })
	if items := searchItems(cat, "unifi", ""); len(items) != 1 || items[0].Name != "Controller Device" || hits.Load() != 0 {
		t.Fatalf("items = %+v, public hits = %d", items, hits.Load())
	}

	// Removing the controller and clearing its catalog switches to the public index.
	if err := os.Remove(cat.unifiEnvPath); err != nil {
		t.Fatal(err)
	}
	cat.ClearUniFi()
	if items := searchItems(cat, "unifi", ""); len(items) != 1 || items[0].ID != "4456" || hits.Load() != 1 {
		t.Fatalf("after clear: items = %+v, public hits = %d", items, hits.Load())
	}
}

func TestUniFiControllerFailureFallsBackToPublicIndex(t *testing.T) {
	for name, controller := range map[string]http.HandlerFunc{
		"status":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"invalid": func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") },
		"empty":   func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"dev_ids":{}}`) },
	} {
		t.Run(name, func(t *testing.T) {
			cat := uniFiCatalog(t, controller)
			hits := publicFingerprintServer(t, cat, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, publicFingerprints) })
			if items := searchItems(cat, "unifi", "homepod"); len(items) != 1 || hits.Load() != 1 {
				t.Fatalf("items = %+v, public hits = %d", items, hits.Load())
			}
		})
	}
}

func TestUniFiControllerTimeoutKeepsPublicFetchBudget(t *testing.T) {
	asked := make(chan time.Time, 1)
	release := make(chan struct{})
	cat := uniFiCatalog(t, func(http.ResponseWriter, *http.Request) {
		asked <- time.Now()
		<-release
	})
	t.Cleanup(func() { close(release) }) // before the server closes
	cat.unifiTimeout = 200 * time.Millisecond
	publicFingerprintServer(t, cat, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, publicFingerprints) })
	var deadline time.Time
	base := cat.fetcher.direct.Transport
	cat.fetcher.direct = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		deadline, _ = r.Context().Deadline()
		return base.RoundTrip(r)
	})}
	if items := searchItems(cat, "unifi", "homepod"); len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	// A budget shared with the controller attempt would have started before it was asked.
	if got := deadline.Sub(<-asked); got <= iconCatalogFetchBudget {
		t.Fatalf("public fetch deadline is %v after the controller request, want more than %v", got, iconCatalogFetchBudget)
	}
}

func TestUniFiPublicIndexFailureIsIsolatedAndCoolsDown(t *testing.T) {
	cat := NewIconCatalog(filepath.Join(t.TempDir(), "catalogs"), filepath.Join(t.TempDir(), "missing.env"))
	var down atomic.Bool
	down.Store(true)
	hits := publicFingerprintServer(t, cat, func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, publicFingerprints)
	})
	if err := os.MkdirAll(cat.dir, 0700); err != nil {
		t.Fatal(err)
	}
	for source, item := range map[string]diskCatalogItem{
		"app": {Source: "app", ID: "docker", Name: "Docker", IconURL: "/api/devices/icon/app/docker"},
		"ui":  {Source: "ui", ID: "gw", Name: "Gateway", IconURL: "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e"},
	} {
		if err := store.WriteJSON(cat.diskPath(source), diskCatalog{FetchedAt: time.Now().Unix(), Items: []diskCatalogItem{item}}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ { // the second search is within the cooldown
		res := cat.Search(context.Background(), "all", "", 10)
		u := api.Obj(api.Obj(res["sources"])["unifi"])
		if len(res["items"].([]IconCatalogItem)) != 2 || u["available"] != true || u["ready"] != false || hits.Load() != 1 {
			t.Fatalf("search %d: %v, public hits = %d", i, res, hits.Load())
		}
	}
	down.Store(false)
	cat.now = func() time.Time { return time.Now().Add(iconCatalogFailCooldown + time.Second) }
	if items := searchItems(cat, "all", "homepod"); len(items) != 1 || hits.Load() != 2 {
		t.Fatalf("after cooldown: items = %+v, public hits = %d", items, hits.Load())
	}
}

func TestClearUniFiDiscardsInflightFetch(t *testing.T) {
	for _, oldStatus := range []int{http.StatusOK, http.StatusBadGateway} {
		var hits atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		cat := uniFiCatalog(t, func(w http.ResponseWriter, _ *http.Request) {
			if hits.Add(1) == 1 {
				close(started)
				<-release
				w.WriteHeader(oldStatus)
				fmt.Fprint(w, `{"dev_ids":{"1":{"name":"Old Controller Device"}}}`)
				return
			}
			fmt.Fprint(w, `{"dev_ids":{"2":{"name":"New Controller Device"}}}`)
		})
		c := make(chan M, 1)
		go func() { c <- cat.Search(context.Background(), "unifi", "device", 10) }()
		waitSignal(t, started, "the first fetch")
		cat.mu.Lock()
		st, oldGen := cat.sources["unifi"], cat.sources["unifi"].gen
		cat.mu.Unlock()
		cat.ClearUniFi()

		// The waiting search retries at once instead of returning the old result.
		var res M
		select {
		case res = <-c:
		case <-time.After(5 * time.Second):
			t.Fatal("search did not retry after the clear")
		}
		check := func(when string, items []IconCatalogItem) {
			t.Helper()
			if len(items) != 1 || items[0].Name != "New Controller Device" {
				t.Fatalf("%s: items = %+v", when, items)
			}
		}
		check("during the old fetch", res["items"].([]IconCatalogItem))

		// Let the old fetch finish, then replay a load of the old generation to
		// completion so its late publish is covered without sleeping.
		close(release)
		cat.load(context.Background(), "unifi", st, oldGen, false)
		check("memory after the old load", cat.Search(context.Background(), "unifi", "device", 10)["items"].([]IconCatalogItem))
		disk, _, _, ok := cat.readDisk("unifi")
		if !ok {
			t.Fatal("new catalog missing on disk")
		}
		check("disk after the old load", disk)
		cat.mu.Lock()
		cooling := !cat.sources["unifi"].failedAt.IsZero()
		cat.mu.Unlock()
		if cooling {
			t.Fatal("old fetch put the new controller into cooldown")
		}
	}
}

func TestClearUniFiDropsStaleLoadResult(t *testing.T) {
	var started, release chan struct{}
	cat := uniFiCatalog(t, func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
		fmt.Fprint(w, `{"dev_ids":{"1":{"name":"Old Controller Device"}}}`)
	})
	started, release = make(chan struct{}), make(chan struct{})
	st := cat.sources["unifi"]
	st.inflight = make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		cat.load(context.Background(), "unifi", st, 0, true)
	}()
	waitSignal(t, started, "the fetch")
	cat.ClearUniFi()
	close(release)
	waitSignal(t, done, "the old load")
	if len(st.items) != 0 || st.inflight != nil || !st.failedAt.IsZero() {
		t.Fatalf("old load changed the cleared state: %+v", st)
	}
	if files, _ := filepath.Glob(filepath.Join(cat.dir, "*")); len(files) != 0 {
		t.Fatalf("old load left files: %v", files)
	}
	if temps, _ := filepath.Glob(filepath.Join(cat.dir, ".catalog-*")); len(temps) != 0 {
		t.Fatalf("old load left temporary files: %v", temps)
	}
}

func TestIconCatalogDiskLoadDoesNotBlockOtherSearches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	cat := NewIconCatalog(t.TempDir(), filepath.Join(t.TempDir(), "missing.env"))
	cat.appMetaURL, cat.uiPublicURL, cat.fetcher.direct = srv.URL, srv.URL, srv.Client()
	for source, item := range map[string]diskCatalogItem{
		"app": {Source: "app", ID: "docker", Name: "Docker", IconURL: "/api/devices/icon/app/docker"},
		"ui":  {Source: "ui", ID: "gw", Name: "Gateway", IconURL: "/api/devices/icon/ui/1ec20a87-b6e0-74f4-6a7b-b85bd507200e"},
	} {
		if err := store.WriteJSON(cat.diskPath(source), diskCatalog{FetchedAt: time.Now().Unix(), Items: []diskCatalogItem{item}}); err != nil {
			t.Fatal(err)
		}
	}
	var appReads atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	cat.readFile = func(path string) ([]byte, error) {
		if path == cat.diskPath("app") {
			if appReads.Add(1) == 1 {
				close(started)
			}
			<-release
		}
		return os.ReadFile(path)
	}
	count := func(source string) int {
		return len(cat.Search(context.Background(), source, "", 10)["items"].([]IconCatalogItem))
	}
	var wg sync.WaitGroup
	var found atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			found.Add(int32(count("app")))
		}()
	}
	waitSignal(t, started, "the app disk read")
	uiDone := make(chan int, 1)
	go func() { uiDone <- count("ui") }()
	select {
	case n := <-uiDone:
		if n != 1 {
			t.Errorf("ui items = %d, want 1", n)
		}
	case <-time.After(5 * time.Second):
		t.Error("ui search blocked behind the app disk read")
	}
	close(release)
	wg.Wait()
	if found.Load() != 8 || appReads.Load() != 1 || hits.Load() != 0 {
		t.Fatalf("app items = %d, disk reads = %d, upstream hits = %d; want 8, 1, 0", found.Load(), appReads.Load(), hits.Load())
	}
}

func TestIconCatalogQueryTruncatesByRune(t *testing.T) {
	keyword := strings.Repeat("图", maxCatalogQueryRunes)
	cat := NewIconCatalog(t.TempDir(), filepath.Join(t.TempDir(), "missing.env"))
	if err := store.WriteJSON(cat.diskPath("app"), diskCatalog{FetchedAt: time.Now().Unix(), Items: []diskCatalogItem{
		{Source: "app", ID: "docker", Name: "Docker", IconURL: "/api/devices/icon/app/docker", Keywords: []string{keyword}},
	}}); err != nil {
		t.Fatal(err)
	}
	reg := &DeviceRegistry{catalog: cat}
	for query, want := range map[string]int{
		keyword:                        1,
		keyword + "标标":                 1, // truncated to exactly the keyword
		strings.Repeat("图", 99) + "标图": 0, // 100 runes are kept, not fewer
	} {
		res, fail := reg.handleIconCatalog(httptest.NewRequest("GET", "/api/devices/icons/catalog?source=app&q="+url.QueryEscape(query), nil), nil)
		if fail != nil || len(res["items"].([]IconCatalogItem)) != want {
			t.Fatalf("query of %d runes: %v %v, want %d items", len([]rune(query)), res, fail, want)
		}
	}
}
