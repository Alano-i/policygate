package devices

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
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

// connectProxy is a CONNECT proxy that sends every tunnel to one TLS origin
// and records the requested targets and credentials.
type connectProxy struct {
	*httptest.Server
	mu      sync.Mutex
	targets []string
	auths   []string
}

func newConnectProxy(t *testing.T, origin *httptest.Server) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.targets = append(p.targets, r.Host)
		p.auths = append(p.auths, r.Header.Get("Proxy-Authorization"))
		p.mu.Unlock()
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		up, err := net.Dial("tcp", origin.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer up.Close()
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		go func() { _, _ = io.Copy(up, buf); _ = up.Close() }()
		_, _ = io.Copy(conn, up)
	}))
	t.Cleanup(p.Close)
	return p
}

func (p *connectProxy) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func failingClient(hits *atomic.Int32) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, errors.New("dial tcp: i/o timeout")
	})}
}

// The production direct client must refuse unsafe addresses and hosts by itself.
func TestSafePublicClientBlocksUnsafeTargets(t *testing.T) {
	for _, raw := range []string{
		"127.0.0.1", "10.0.0.8", "192.168.1.1", "172.16.0.0", "100.64.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1",
		"::1", "::", "fc00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
	} {
		if isPublicIconIP(netip.MustParseAddr(raw)) {
			t.Errorf("%s accepted as public", raw)
		}
	}
	for _, raw := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !isPublicIconIP(netip.MustParseAddr(raw)) {
			t.Errorf("%s rejected", raw)
		}
	}

	var hits atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer local.Close()
	_, port, _ := net.SplitHostPort(local.Listener.Addr().String())

	client := newSafePublicClient(2 * time.Second)
	dial := client.Transport.(iconHostTransport).base.DialContext
	// A hostname that resolves to loopback is the DNS-rebinding case.
	for _, addr := range []string{"127.0.0.1:" + port, "localhost:" + port, "169.254.169.254:80", "10.0.0.8:443", "[::1]:" + port} {
		conn, err := dial(context.Background(), "tcp", addr)
		if err == nil {
			conn.Close()
		}
		if !errors.Is(err, errIconBlocked) {
			t.Errorf("dial %s = %v, want blocked", addr, err)
		}
	}
	for _, target := range []string{
		local.URL, "http://static.ui.com/x.png", "https://example.com/x.png", "https://static.ui.com:8443/x.png",
		"https://user:pass@static.ui.com/x.png", "https://127.0.0.1/x.png",
	} {
		if _, _, err := readIconUpstream(context.Background(), client, target, "image/png", 10); !errors.Is(err, errIconBlocked) {
			t.Errorf("fetch %s = %v, want blocked", target, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("local server reached %d times", hits.Load())
	}

	via := []*http.Request{{}}
	redirect := func(raw string, via []*http.Request) error {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return client.CheckRedirect(&http.Request{URL: u}, via)
	}
	for _, ok := range []string{"https://raw.githubusercontent.com/a.png", "https://cdn.jsdelivr.net/a.png", "https://objects.githubusercontent.com/a.png"} {
		if err := redirect(ok, via); err != nil {
			t.Errorf("redirect to %s denied: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://raw.githubusercontent.com/a.png", "https://127.0.0.1/a.png", "https://169.254.169.254/", "https://example.com/a.png", "https://raw.githubusercontent.com.example.com/a.png"} {
		if err := redirect(bad, via); !errors.Is(err, http.ErrUseLastResponse) {
			t.Errorf("redirect to %s = %v", bad, err)
		}
	}
	if err := redirect("https://static.ui.com/a.png", make([]*http.Request, maxIconRedirects+1)); !errors.Is(err, http.ErrUseLastResponse) {
		t.Errorf("redirect loop = %v", err)
	}
}

func TestIconFetchPrefersSubFetchProxy(t *testing.T) {
	icon := minimalPNG()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host + r.URL.Path {
		case "static.ui.com/fingerprint/0/1_101x101.png":
			http.Redirect(w, r, "https://raw.githubusercontent.com/moved.png", http.StatusMovedPermanently)
		case "raw.githubusercontent.com/moved.png":
			_, _ = w.Write(icon)
		case "static.ui.com/fingerprint/0/2_101x101.png":
			http.Redirect(w, r, "https://169.254.169.254/latest", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer origin.Close()
	proxy := newConnectProxy(t, origin)
	var directHits atomic.Int32

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir}
	cfg.SubFetchProxy = strings.Replace(proxy.URL, "http://", "http://user:proxy-secret@", 1)
	ic := New(&api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}).IconCache()
	ic.fetcher.proxyTLS = &tls.Config{InsecureSkipVerify: true}
	ic.fetcher.direct = failingClient(&directHits)

	// A CDN redirect to another allowed host is followed inside the tunnel.
	got, err := ic.Get(context.Background(), "0", "1")
	if err != nil || string(got) != string(icon) {
		t.Fatalf("proxied fetch: %d bytes, %v", len(got), err)
	}
	if want := "static.ui.com:443 raw.githubusercontent.com:443"; strings.Join(proxy.seen(), " ") != want {
		t.Fatalf("tunnels = %v, want %s", proxy.seen(), want)
	}
	if proxy.auths[0] == "" {
		t.Fatal("proxy credentials not used")
	}
	// Forbidden redirects and origin 404s never fall back or leave the list.
	if _, err := ic.Get(context.Background(), "0", "2"); !errors.Is(err, errIconUnavailable) {
		t.Fatalf("forbidden redirect = %v", err)
	}
	if _, err := ic.Get(context.Background(), "0", "3"); !errors.Is(err, errIconNotFound) {
		t.Fatalf("origin 404 = %v", err)
	}
	for _, target := range proxy.seen() {
		if strings.HasPrefix(target, "169.254.") {
			t.Fatalf("forbidden redirect reached the proxy: %v", proxy.seen())
		}
	}
	if directHits.Load() != 0 {
		t.Fatalf("direct client used %d times", directHits.Load())
	}

	// A dead proxy falls back to one direct attempt and leaks no credentials.
	proxy.Close()
	w := httptest.NewRecorder()
	ic.ServeHTTP(w, func() *http.Request {
		r := httptest.NewRequest("GET", "/api/devices/icon/4", nil)
		r.SetPathValue("id", "4")
		return r
	}())
	if w.Code != http.StatusBadGateway || directHits.Load() != 1 || strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatalf("dead proxy: status=%d direct=%d body=%s", w.Code, directHits.Load(), w.Body)
	}
}

func TestIconFetchWithoutUsableProxyStaysDirect(t *testing.T) {
	for _, via := range []string{"", "  ", "ftp://10.0.0.8:21", "not a url", "http://"} {
		var hits atomic.Int32
		f := iconFetcher{direct: failingClient(&hits), timeout: time.Second, proxyFunc: func() string { return via }}
		if _, _, err := f.get(context.Background(), "https://static.ui.com/x.png", "image/png", 10); !errors.Is(err, errIconTransport) || hits.Load() != 1 {
			t.Errorf("proxy %q: err=%v direct=%d", via, err, hits.Load())
		}
	}
	for _, via := range []string{"http://10.0.0.8:1", "https://10.0.0.8:1", "socks5://10.0.0.8:1", "socks5h://10.0.0.8:1"} {
		if !validIconProxy(via) {
			t.Errorf("proxy %q rejected", via)
		}
	}
}

func TestIconNegativeCacheSeparatesMissingFromTransient(t *testing.T) {
	var status, hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer upstream.Close()
	for _, tc := range []struct {
		name   string
		status int
		want   error
		code   int
		ttl    time.Duration
	}{
		{"404", 404, errIconNotFound, 404, iconNegCacheTTL},
		{"410", 410, errIconNotFound, 404, iconNegCacheTTL},
		{"503", 503, errIconUnavailable, 502, iconTempCooldown},
		{"429", 429, errIconUnavailable, 502, iconTempCooldown},
		{"timeout", 0, errIconUnavailable, 502, iconTempCooldown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			ic := NewIconCache(t.TempDir())
			ic.baseURL = upstream.URL
			ic.fetcher.direct = upstream.Client()
			ic.now = func() time.Time { return now }
			hits.Store(0)
			status.Store(int32(tc.status))
			if tc.status == 0 {
				ic.fetcher.direct = failingClient(&hits)
			}
			get := func(want int32) {
				t.Helper()
				_, err := ic.Get(context.Background(), "0", "7")
				if !errors.Is(err, tc.want) || hits.Load() != want {
					t.Fatalf("err=%v hits=%d, want %v / %d", err, hits.Load(), tc.want, want)
				}
			}
			get(1)
			now = now.Add(tc.ttl - time.Second)
			get(1)
			now = now.Add(2 * time.Second)
			get(2)
			w := httptest.NewRecorder()
			writeIconResponse(w, nil, tc.want)
			if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response %d %v", w.Code, w.Header())
			}
		})
	}
}

func TestIconFetchConcurrencyIsBounded(t *testing.T) {
	icon := minimalPNG()
	started := make(chan struct{}, 64)
	release := make(chan struct{})
	var active, peak atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := active.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		started <- struct{}{}
		<-release
		active.Add(-1)
		_, _ = w.Write(icon)
	}))
	defer upstream.Close()
	ic := NewIconCache(t.TempDir())
	ic.baseURL = upstream.URL
	ic.fetcher.direct = upstream.Client()
	if cap(ic.sem) != maxConcurrentIconFetches {
		t.Fatalf("slots = %d", cap(ic.sem))
	}
	waiting := make(chan struct{}, 64)
	ic.onWait = func() { waiting <- struct{}{} }

	const callers = 3 * maxConcurrentIconFetches
	errs := make(chan error, callers)
	for i := 1; i <= callers; i++ {
		go func() {
			_, err := ic.Get(context.Background(), "0", parsePositiveIconID(i))
			errs <- err
		}()
	}
	for range callers {
		<-waiting
	}
	for range maxConcurrentIconFetches {
		<-started
	}
	// Every slot is taken: a waiter gives up when its context ends.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ic.acquire(ctx); !errors.Is(err, errIconBusy) {
		t.Fatalf("acquire with cancelled context = %v", err)
	}
	if _, err := ic.Get(ctx, "0", "1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller = %v", err)
	}
	<-waiting
	close(release)
	for range callers {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if peak.Load() != maxConcurrentIconFetches {
		t.Fatalf("peak concurrency = %d, want %d", peak.Load(), maxConcurrentIconFetches)
	}

	// A full queue is refused outright and does not poison the negative cache.
	ic.mu.Lock()
	for i := range maxPendingIconFetches {
		ic.inflight[string(rune('a'+i))] = &iconCall{done: make(chan struct{})}
	}
	ic.mu.Unlock()
	if _, err := ic.Get(context.Background(), "0", "9999"); !errors.Is(err, errIconBusy) {
		t.Fatalf("full queue = %v", err)
	}
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.remember("0_9999", errIconBusy); len(ic.neg) != 0 {
		t.Fatalf("busy recorded as failure: %v", ic.neg)
	}
}

func TestIconDiskCacheQuotaEvictsOldestProxyFilesOnly(t *testing.T) {
	icon := minimalPNG()
	dir := t.TempDir()
	base := time.Now().Add(-time.Hour)
	add := func(name string, age int) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, icon, 0600); err != nil {
			t.Fatal(err)
		}
		at := base.Add(time.Duration(-age) * time.Minute)
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
	}
	check := func(present bool, names ...string) {
		t.Helper()
		for _, name := range names {
			if _, err := os.Lstat(filepath.Join(dir, name)); (err == nil) != present {
				t.Errorf("%s present=%v, want %v", name, err == nil, present)
			}
		}
	}
	// Older than every cached icon, yet never eligible.
	keep := []string{"custom/0_1.png", "notes.txt", "0_x.png", ".icon-1.tmp"}
	for _, name := range keep {
		add(name, 500)
	}
	add("0_1.png", 40)
	add("2_2.png", 30)
	add("0_3.png", 20)

	ic := NewIconCache(dir)
	if ic.maxFiles != 2048 || ic.maxBytes != 128<<20 {
		t.Fatalf("default quota = %d files / %d bytes", ic.maxFiles, ic.maxBytes)
	}
	ic.maxFiles = 3
	if err := ic.writeCachedPNG("0_4.png", icon); err != nil {
		t.Fatal(err)
	}
	check(false, "0_1.png")
	check(true, append(keep, "2_2.png", "0_3.png", "0_4.png")...)

	// Rewriting an existing entry needs no extra room.
	if err := ic.writeCachedPNG("0_3.png", icon); err != nil {
		t.Fatal(err)
	}
	check(true, "2_2.png", "0_3.png", "0_4.png")

	ic.maxFiles, ic.maxBytes = 100, int64(2*len(icon))
	if err := ic.writeCachedPNG("0_5.png", icon); err != nil {
		t.Fatal(err)
	}
	check(false, "2_2.png", "0_4.png")
	check(true, append(keep, "0_3.png", "0_5.png")...)
}

func TestIconPNGStructureValidation(t *testing.T) {
	icon := minimalPNG()
	if !validIconPNG(icon) {
		t.Fatal("valid PNG rejected")
	}
	huge := pngWithSize(maxIconDimension+1, 1)
	for name, data := range map[string][]byte{
		"empty": nil, "signature only": pngMagic, "signature plus junk": append(append([]byte(nil), pngMagic...), "junk"...),
		"corrupt header": append(append([]byte(nil), icon[:20]...), make([]byte, 40)...), "too wide": huge, "html": []byte("<html></html>"),
	} {
		if validIconPNG(data) {
			t.Errorf("%s accepted", name)
		}
	}
	if !validIconPNG(pngWithSize(maxIconDimension, 1)) {
		t.Error("maximum dimension rejected")
	}
	// A poisoned file from an older build is ignored rather than served.
	path := filepath.Join(t.TempDir(), "0_1.png")
	if err := os.WriteFile(path, append(append([]byte(nil), pngMagic...), "junk"...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readCachedPNG(path); ok {
		t.Error("corrupt cached file served")
	}
}

func TestExtractUniFiIconSkipsUnusableCandidates(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   M
		id   string
		rank int
	}{
		{"zero override uses fingerprint override", M{"dev_id_override": float64(0), "fingerprint": M{"dev_id_override": float64(12), "computed_dev_id": float64(13)}}, "12", 3},
		{"invalid override uses computed", M{"dev_id_override": "none", "fingerprint": M{"dev_id_override": "", "computed_dev_id": float64(13)}, "dev_id": float64(14)}, "13", 2},
		{"all fingerprint values unusable", M{"dev_id_override": float64(-1), "fingerprint": M{"dev_id_override": float64(0), "computed_dev_id": float64(0)}, "dev_id": float64(14)}, "14", 1},
		{"valid override wins", M{"dev_id_override": float64(11), "fingerprint": M{"dev_id_override": float64(12)}}, "11", 3},
		{"nothing usable", M{"dev_id_override": float64(0), "dev_id": "x"}, "", 0},
	} {
		if id, _, rank := extractUniFiIcon(tc.in); id != tc.id || rank != tc.rank {
			t.Errorf("%s: id=%q rank=%d, want %q/%d", tc.name, id, rank, tc.id, tc.rank)
		}
	}
}
