package devices

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"image/png"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/auth"
)

const (
	defaultIconCDNBase    = "https://static.ui.com/fingerprint"
	defaultAppIconCDNBase = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png"
	maxIconBytes          = 512 * 1024
	maxIconDimension      = 4096
	iconFetchTimeout      = 8 * time.Second  // one attempt
	iconFetchBudget       = 14 * time.Second // proxy attempt plus direct fallback
	iconQueueTimeout      = 10 * time.Second

	iconNegCacheTTL  = 10 * time.Minute // upstream says the icon does not exist
	iconTempCooldown = 15 * time.Second // timeouts, 5xx and other transient failures
	iconNegCacheMax  = 4096

	maxConcurrentIconFetches = 16
	maxPendingIconFetches    = 256
	maxIconCacheFiles        = 2048
	maxIconCacheBytes        = 128 << 20
)

var (
	pngMagic           = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	errIconNotFound    = errors.New("device icon not found")
	errIconUnavailable = errors.New("device icon temporarily unavailable")
	errIconBusy        = errors.New("too many pending device icon fetches")
)

// validIconID matches ^[1-9][0-9]{0,7}$ strictly.
func validIconID(s string) bool {
	if len(s) == 0 || len(s) > 8 || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validIconEngine matches ^[0-9]{1,2}$ strictly.
func validIconEngine(s string) bool {
	if len(s) == 0 || len(s) > 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validUIIconUUID matches ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ strictly.
func validUIIconUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// validAppIconSlug matches ^[a-z0-9][a-z0-9._-]{0,80}$ and rejects "..".
func validAppIconSlug(s string) bool {
	if len(s) == 0 || len(s) > 81 || strings.Contains(s, "..") {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func parsePositiveIconID(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if validIconID(s) {
			return s
		}
	case int:
		if x > 0 {
			s := strconv.Itoa(x)
			if validIconID(s) {
				return s
			}
		}
	case int64:
		if x > 0 {
			s := strconv.FormatInt(x, 10)
			if validIconID(s) {
				return s
			}
		}
	case float64:
		if x >= 1 && x <= 99999999 && float64(int64(x)) == x {
			s := strconv.FormatInt(int64(x), 10)
			if validIconID(s) {
				return s
			}
		}
	}
	return ""
}

func parseIconEngine(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if validIconEngine(s) {
			return s
		}
	case int:
		if x >= 0 && x <= 99 {
			return strconv.Itoa(x)
		}
	case int64:
		if x >= 0 && x <= 99 {
			return strconv.FormatInt(x, 10)
		}
	case float64:
		if x >= 0 && x <= 99 && float64(int64(x)) == x {
			return strconv.FormatInt(int64(x), 10)
		}
	}
	return ""
}

// IconURL formats a validated panel-local URL for a UniFi fingerprint icon.
func IconURL(iconID, iconEngine string) string {
	if !validIconID(iconID) {
		return ""
	}
	engine := strings.TrimSpace(iconEngine)
	if !validIconEngine(engine) {
		engine = "0"
	}
	if engine == "0" {
		return "/api/devices/icon/" + iconID
	}
	return "/api/devices/icon/" + iconID + "?engine=" + engine
}

// UIIconURL formats a validated panel-local URL for a Ubiquiti official hardware icon (public.json).
func UIIconURL(uuid string) string {
	u := strings.ToLower(strings.TrimSpace(uuid))
	if !validUIIconUUID(u) {
		return ""
	}
	return "/api/devices/icon/ui/" + u
}

// AppIconURL formats a validated panel-local URL for a dashboard-icons application/container icon.
func AppIconURL(slug string) string {
	s := strings.TrimSpace(slug)
	if !validAppIconSlug(s) {
		return ""
	}
	return "/api/devices/icon/app/" + s
}

// NormalizeSafeIconURL validates and normalizes a controlled same-origin device icon path.
// Only the three whitelisted local proxy formats are permitted; arbitrary URLs are rejected.
func NormalizeSafeIconURL(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "#\r\n\t ") {
		return "", false
	}
	if rest, ok := strings.CutPrefix(s, "/api/devices/icon/custom/"); ok {
		if _, _, valid := validCustomIconFile(rest); !valid {
			return "", false
		}
		return "/api/devices/icon/custom/" + rest, true
	}
	if rest, ok := strings.CutPrefix(s, "/api/devices/icon/ui/"); ok {
		u := strings.ToLower(rest)
		if !validUIIconUUID(u) {
			return "", false
		}
		return "/api/devices/icon/ui/" + u, true
	}
	if rest, ok := strings.CutPrefix(s, "/api/devices/icon/app/"); ok {
		if !validAppIconSlug(rest) {
			return "", false
		}
		return "/api/devices/icon/app/" + rest, true
	}
	if rest, ok := strings.CutPrefix(s, "/api/devices/icon/"); ok {
		id, query, hasQuery := strings.Cut(rest, "?")
		if !validIconID(id) {
			return "", false
		}
		if !hasQuery {
			return "/api/devices/icon/" + id, true
		}
		engine, ok := strings.CutPrefix(query, "engine=")
		if !ok || !validIconEngine(engine) {
			return "", false
		}
		return IconURL(id, engine), true
	}
	return "", false
}

type iconCall struct {
	done chan struct{}
	data []byte
	err  error
}

type iconFailure struct {
	until time.Time
	err   error
}

// IconCache caches validated PNG icons on disk with singleflight deduplication,
// bounded upstream concurrency, a bounded disk footprint and short negative
// caching across UniFi fingerprint, Ubiquiti public.json and dashboard-icons.
type IconCache struct {
	dir                string
	baseURL            string
	appBaseURL         string
	fetcher            iconFetcher
	customImportClient *http.Client
	now                func() time.Time
	maxFiles           int
	maxBytes           int64
	sem                chan struct{}
	onWait             func() // tests only: a caller is about to wait for an in-flight fetch
	writeMu            sync.Mutex
	customMu           sync.Mutex
	mu                 sync.Mutex
	inflight           map[string]*iconCall
	neg                map[string]iconFailure
}

func NewIconCache(dir string) *IconCache {
	return &IconCache{
		dir:                dir,
		baseURL:            defaultIconCDNBase,
		appBaseURL:         defaultAppIconCDNBase,
		fetcher:            iconFetcher{direct: newSafePublicClient(iconFetchTimeout), timeout: iconFetchTimeout},
		customImportClient: newCustomImportClient(nil),
		now:                time.Now,
		maxFiles:           maxIconCacheFiles,
		maxBytes:           maxIconCacheBytes,
		sem:                make(chan struct{}, maxConcurrentIconFetches),
		inflight:           map[string]*iconCall{},
		neg:                map[string]iconFailure{},
	}
}

func (c *IconCache) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/devices/icon/custom/{file}", c.ServeCustomIcon)
	m.HandleFunc("GET /api/devices/icon/ui/{uuid}", c.ServeUIIcon)
	m.HandleFunc("GET /api/devices/icon/app/{slug}", c.ServeAppIcon)
	m.HandleFunc("GET /api/devices/icon/{id}", c.ServeHTTP)
}

func (c *IconCache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	engine := r.URL.Query().Get("engine")
	if engine == "" {
		engine = "0"
	}
	if !validIconID(id) || !validIconEngine(engine) {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid device icon parameter"})
		return
	}
	data, err := c.Get(r.Context(), engine, id)
	writeIconResponse(w, data, err)
}

func (c *IconCache) ServeUIIcon(w http.ResponseWriter, r *http.Request) {
	uuid := r.PathValue("uuid")
	if !validUIIconUUID(uuid) {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid UI hardware icon UUID"})
		return
	}
	data, err := c.GetUI(r.Context(), uuid)
	writeIconResponse(w, data, err)
}

func (c *IconCache) ServeAppIcon(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !validAppIconSlug(slug) {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid application icon slug"})
		return
	}
	data, err := c.GetApp(r.Context(), slug)
	writeIconResponse(w, data, err)
}

func writeIconResponse(w http.ResponseWriter, data []byte, err error) {
	if err != nil {
		status, detail := http.StatusBadGateway, "Device icon temporarily unavailable"
		switch {
		case errors.Is(err, errIconNotFound):
			status, detail = http.StatusNotFound, "Device icon not found"
		case errors.Is(err, errIconBusy):
			status, detail = http.StatusServiceUnavailable, "Too many pending device icon requests"
		}
		w.Header().Set("Cache-Control", "no-store")
		auth.WriteJSON(w, status, map[string]string{"detail": detail})
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// validIconPNG checks the PNG header structure and its declared dimensions,
// not just the signature.
func validIconPNG(data []byte) bool {
	if !bytes.HasPrefix(data, pngMagic) {
		return false
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	return err == nil && cfg.Width > 0 && cfg.Height > 0 && cfg.Width <= maxIconDimension && cfg.Height <= maxIconDimension
}

func readCachedPNG(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxIconBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > maxIconBytes || !validIconPNG(data) {
		return nil, false
	}
	return data, true
}

// isProxyCacheFile matches only files written by getCached, so eviction never
// touches anything else that lives in the cache directory.
func isProxyCacheFile(name string) bool {
	stem, ok := strings.CutSuffix(name, ".png")
	if !ok {
		return false
	}
	source, id, ok := strings.Cut(stem, "_")
	if !ok {
		return false
	}
	switch source {
	case "ui":
		return validUIIconUUID(id)
	case "app":
		return validAppIconSlug(id)
	}
	return validIconEngine(source) && validIconID(id)
}

// makeRoom evicts the oldest cached icons until one more file of the given
// size fits within the file-count and total-size quota.
func (c *IconCache) makeRoom(name string, size int64) error {
	entries, err := os.ReadDir(c.dir)
	if err != nil {
		return err
	}
	var files []os.FileInfo
	total := size
	for _, entry := range entries {
		if entry.Name() == name || !entry.Type().IsRegular() || !isProxyCacheFile(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, info)
		total += info.Size()
	}
	if len(files) < c.maxFiles && total <= c.maxBytes {
		return nil
	}
	slices.SortFunc(files, func(a, b os.FileInfo) int {
		return cmp.Or(a.ModTime().Compare(b.ModTime()), strings.Compare(a.Name(), b.Name()))
	})
	for len(files) > 0 && (len(files) >= c.maxFiles || total > c.maxBytes) {
		if err := os.Remove(filepath.Join(c.dir, files[0].Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		total -= files[0].Size()
		files = files[1:]
	}
	return nil
}

func (c *IconCache) writeCachedPNG(name string, data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(c.dir, 0700)
	if err := c.makeRoom(name, int64(len(data))); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(c.dir, ".icon-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(c.dir, name)); err != nil {
		return err
	}
	ok = true
	return nil
}

// acquire reserves one upstream fetch slot or gives up when ctx ends.
func (c *IconCache) acquire(ctx context.Context) error {
	select {
	case c.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errIconBusy
	}
}

func (c *IconCache) fetchUpstream(target string) ([]byte, error) {
	queueCtx, cancelQueue := context.WithTimeout(context.Background(), iconQueueTimeout)
	defer cancelQueue()
	if err := c.acquire(queueCtx); err != nil {
		return nil, err
	}
	defer func() { <-c.sem }()
	ctx, cancel := context.WithTimeout(context.Background(), iconFetchBudget)
	defer cancel()
	data, status, err := c.fetcher.get(ctx, target, "image/png", maxIconBytes)
	switch {
	case status == http.StatusNotFound || status == http.StatusGone:
		return nil, errIconNotFound
	case err != nil || status != http.StatusOK || !validIconPNG(data):
		return nil, errIconUnavailable
	}
	return data, nil
}

// remember records a failed fetch. Only a definitive upstream 404/410 is held
// for long; a saturated queue says nothing about the icon and is not recorded.
// The caller holds c.mu.
func (c *IconCache) remember(key string, err error) {
	ttl := iconTempCooldown
	switch {
	case err == nil:
		delete(c.neg, key)
		return
	case errors.Is(err, errIconBusy):
		return
	case errors.Is(err, errIconNotFound):
		ttl = iconNegCacheTTL
	}
	t := c.now()
	if len(c.neg) >= iconNegCacheMax {
		for k, f := range c.neg {
			if !t.Before(f.until) {
				delete(c.neg, k)
			}
		}
		if len(c.neg) >= iconNegCacheMax {
			c.neg = map[string]iconFailure{}
		}
	}
	c.neg[key] = iconFailure{t.Add(ttl), err}
}

// getCached serves <dir>/<key>.png, fetching it from target on a miss.
func (c *IconCache) getCached(ctx context.Context, key, target string) ([]byte, error) {
	name := key + ".png"
	if data, ok := readCachedPNG(filepath.Join(c.dir, name)); ok {
		return data, nil
	}
	c.mu.Lock()
	if f, ok := c.neg[key]; ok {
		if c.now().Before(f.until) {
			c.mu.Unlock()
			return nil, f.err
		}
		delete(c.neg, key)
	}
	call, ok := c.inflight[key]
	if !ok {
		if len(c.inflight) >= maxPendingIconFetches {
			c.mu.Unlock()
			return nil, errIconBusy
		}
		call = &iconCall{done: make(chan struct{})}
		c.inflight[key] = call
		// Detached from ctx: a disconnecting caller must not fail the others.
		go func() {
			data, err := c.fetchUpstream(target)
			if err == nil {
				_ = c.writeCachedPNG(name, data)
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			call.data, call.err = data, err
			delete(c.inflight, key)
			c.remember(key, err)
			close(call.done)
		}()
	}
	c.mu.Unlock()
	if c.onWait != nil {
		c.onWait()
	}
	select {
	case <-call.done:
		return call.data, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *IconCache) Get(ctx context.Context, engine, id string) ([]byte, error) {
	if !validIconID(id) || !validIconEngine(engine) {
		return nil, errIconNotFound
	}
	target := fmt.Sprintf("%s/%s/%s_101x101.png", strings.TrimRight(c.baseURL, "/"), engine, id)
	return c.getCached(ctx, engine+"_"+id, target)
}

func (c *IconCache) GetUI(ctx context.Context, uuid string) ([]byte, error) {
	if !validUIIconUUID(uuid) {
		return nil, errIconNotFound
	}
	target := fmt.Sprintf("%s/ui/icons/%s_101x101.png", strings.TrimRight(c.baseURL, "/"), uuid)
	return c.getCached(ctx, "ui_"+uuid, target)
}

func (c *IconCache) GetApp(ctx context.Context, slug string) ([]byte, error) {
	if !validAppIconSlug(slug) {
		return nil, errIconNotFound
	}
	target := fmt.Sprintf("%s/%s.png", strings.TrimRight(c.appBaseURL, "/"), slug)
	return c.getCached(ctx, "app_"+slug, target)
}
