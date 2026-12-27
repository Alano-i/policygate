package devices

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
)

const (
	defaultUIPublicCatalogURL        = "https://static.ui.com/fingerprint/ui/public.json"
	defaultUniFiPublicFingerprintURL = "https://static.ui.com/fingerprint/0/devicelist.json"
	defaultDashboardIconsMetaURL     = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/metadata.json"
	iconCatalogCacheTTL              = 24 * time.Hour
	iconCatalogFailCooldown          = 60 * time.Second
	iconCatalogFetchTimeout          = 15 * time.Second // one attempt
	iconCatalogFetchBudget           = 25 * time.Second // proxy attempt plus direct fallback
	maxCatalogResponseBytes          = 16 * 1024 * 1024
	defaultCatalogLimit              = 48
	maxCatalogLimit                  = 100
	maxCatalogQueryRunes             = 100
)

// IconCatalogItem describes one searchable icon entry returned by /api/devices/icons/catalog.
type IconCatalogItem struct {
	Source   string   `json:"source"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Subtitle string   `json:"subtitle,omitempty"`
	IconURL  string   `json:"icon_url"`
	Keywords []string `json:"-"`

	// Precomputed lower-case search fields (not serialized).
	idLower       string
	nameLower     string
	subtitleLower string
	searchBlob    string
}

type diskCatalog struct {
	FetchedAt int64             `json:"fetched_at"`
	Items     []diskCatalogItem `json:"items"`
}

type diskCatalogItem struct {
	Source   string   `json:"source"`
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Subtitle string   `json:"subtitle,omitempty"`
	IconURL  string   `json:"icon_url"`
	Keywords []string `json:"keywords,omitempty"`
}

type catalogSourceState struct {
	items     []IconCatalogItem
	byID      map[string]IconCatalogItem
	fetchedAt time.Time
	failedAt  time.Time
	inflight  chan struct{}
	gen       uint64 // bumped on clear; a load started under an older value is discarded
}

// IconCatalog lazily loads, caches on disk (24h TTL), and searches icons across
// dashboard-icons ("app"), Ubiquiti public.json ("ui"), and the UniFi client
// fingerprint database ("unifi"), read from the local controller when one is
// configured and from the public Ubiquiti index otherwise.
type IconCatalog struct {
	dir            string
	unifiEnvPath   string
	appMetaURL     string
	uiPublicURL    string
	unifiPublicURL string
	unifiTimeout   time.Duration // local controller attempt
	fetcher        iconFetcher
	ttl            time.Duration
	failCooldown   time.Duration
	now            func() time.Time
	readFile       func(string) ([]byte, error)

	mu      sync.Mutex
	sources map[string]*catalogSourceState
}

func NewIconCatalog(dir, unifiEnvPath string) *IconCatalog {
	return &IconCatalog{
		dir:            dir,
		unifiEnvPath:   unifiEnvPath,
		appMetaURL:     defaultDashboardIconsMetaURL,
		uiPublicURL:    defaultUIPublicCatalogURL,
		unifiPublicURL: defaultUniFiPublicFingerprintURL,
		unifiTimeout:   iconCatalogFetchTimeout,
		fetcher:        iconFetcher{direct: newSafePublicClient(iconCatalogFetchTimeout), timeout: iconCatalogFetchTimeout},
		ttl:            iconCatalogCacheTTL,
		failCooldown:   iconCatalogFailCooldown,
		now:            time.Now,
		readFile:       os.ReadFile,
		sources: map[string]*catalogSourceState{
			"app":   {},
			"ui":    {},
			"unifi": {},
		},
	}
}

// ClearUniFi drops the cached UniFi catalog and invalidates any load still in
// flight, so results from the previous controller are never published or saved.
func (c *IconCatalog) ClearUniFi() {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.sources["unifi"]
	if st.inflight != nil {
		close(st.inflight) // waiters retry against the new configuration
	}
	*st = catalogSourceState{gen: st.gen + 1}
	_ = os.Remove(c.diskPath("unifi"))
}

func (c *IconCatalog) diskPath(source string) string {
	switch source {
	case "app":
		return filepath.Join(c.dir, "dashboard_icons.json")
	case "ui":
		return filepath.Join(c.dir, "ui_public.json")
	case "unifi":
		return filepath.Join(c.dir, "unifi_fingerprints.json")
	default:
		return ""
	}
}

func prepareCatalogItems(raw []diskCatalogItem) ([]IconCatalogItem, map[string]IconCatalogItem) {
	items := make([]IconCatalogItem, 0, len(raw))
	byID := make(map[string]IconCatalogItem, len(raw))
	for _, r := range raw {
		url, ok := NormalizeSafeIconURL(r.IconURL)
		if !ok || strings.TrimSpace(r.Name) == "" {
			continue
		}
		item := IconCatalogItem{
			Source:        r.Source,
			ID:            r.ID,
			Name:          r.Name,
			Subtitle:      r.Subtitle,
			IconURL:       url,
			Keywords:      r.Keywords,
			idLower:       strings.ToLower(r.ID),
			nameLower:     strings.ToLower(r.Name),
			subtitleLower: strings.ToLower(r.Subtitle),
		}
		parts := make([]string, 0, 3+len(r.Keywords))
		parts = append(parts, item.idLower, item.nameLower)
		if item.subtitleLower != "" {
			parts = append(parts, item.subtitleLower)
		}
		for _, kw := range r.Keywords {
			if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
				parts = append(parts, k)
			}
		}
		item.searchBlob = strings.Join(parts, " ")
		items = append(items, item)
		byID[item.idLower] = item
	}
	return items, byID
}

func (c *IconCatalog) readDisk(source string) ([]IconCatalogItem, map[string]IconCatalogItem, time.Time, bool) {
	path := c.diskPath(source)
	if path == "" {
		return nil, nil, time.Time{}, false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 2 || info.Size() > maxCatalogResponseBytes {
		return nil, nil, time.Time{}, false
	}
	data, err := c.readFile(path)
	if err != nil {
		return nil, nil, time.Time{}, false
	}
	var dc diskCatalog
	if json.Unmarshal(data, &dc) != nil || len(dc.Items) == 0 || dc.FetchedAt <= 0 {
		return nil, nil, time.Time{}, false
	}
	items, byID := prepareCatalogItems(dc.Items)
	if len(items) == 0 {
		return nil, nil, time.Time{}, false
	}
	return items, byID, time.Unix(dc.FetchedAt, 0), true
}

// writeTemp writes a catalog to a temporary file that the caller renames into
// place or removes.
func (c *IconCatalog) writeTemp(fetchedAt time.Time, items []diskCatalogItem) (string, error) {
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return "", err
	}
	_ = os.Chmod(c.dir, 0700)
	payload, err := json.Marshal(diskCatalog{FetchedAt: fetchedAt.Unix(), Items: items})
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(c.dir, ".catalog-*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	ok = true
	return tmpName, nil
}

// fetchPublicBody downloads one public catalog within its own fetch budget.
func (c *IconCatalog) fetchPublicBody(target string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), iconCatalogFetchBudget)
	defer cancel()
	data, status, err := c.fetcher.get(ctx, target, "application/json", maxCatalogResponseBytes)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, errors.New("catalog upstream returned non-200")
	}
	return data, nil
}

func humanizeSlug(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool { return r == '-' || r == '_' })
	for i, p := range parts {
		if len(p) > 0 {
			runes := []rune(p)
			runes[0] = unicode.ToUpper(runes[0])
			parts[i] = string(runes)
		}
	}
	return strings.Join(parts, " ")
}

func cleanCatalogText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func compactAlphaNum(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseDashboardIconsCatalog(raw []byte) ([]diskCatalogItem, error) {
	var meta map[string]struct {
		Aliases    []string `json:"aliases"`
		Categories []string `json:"categories"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	items := make([]diskCatalogItem, 0, len(meta))
	for slug, entry := range meta {
		if !validAppIconSlug(slug) {
			continue
		}
		slugCompact := compactAlphaNum(slug)
		name := ""
		keywords := make([]string, 0, len(entry.Aliases)+len(entry.Categories)+1)
		for _, a := range entry.Aliases {
			if cleaned := cleanCatalogText(a); cleaned != "" {
				if name == "" && len(cleaned) <= 48 && compactAlphaNum(cleaned) == slugCompact {
					name = cleaned
				}
				keywords = append(keywords, cleaned)
			}
		}
		if name == "" {
			name = humanizeSlug(slug)
		}
		cats := make([]string, 0, len(entry.Categories))
		for _, cat := range entry.Categories {
			if cleaned := cleanCatalogText(strings.ReplaceAll(cat, "-", " ")); cleaned != "" {
				cats = append(cats, cleaned)
				keywords = append(keywords, cleaned)
			}
		}
		subtitle := strings.Join(cats, " · ")
		if subtitle == "" {
			subtitle = "Docker / 应用"
		}
		items = append(items, diskCatalogItem{
			Source:   "app",
			ID:       slug,
			Name:     name,
			Subtitle: subtitle,
			IconURL:  AppIconURL(slug),
			Keywords: keywords,
		})
	}
	slices.SortFunc(items, func(a, b diskCatalogItem) int {
		return strings.Compare(a.ID, b.ID)
	})
	return items, nil
}

func parseUIPublicCatalog(raw []byte) ([]diskCatalogItem, error) {
	var doc struct {
		Devices []struct {
			DeviceType string   `json:"deviceType"`
			Shortnames []string `json:"shortnames"`
			SKU        string   `json:"sku"`
			Icon       struct {
				ID string `json:"id"`
			} `json:"icon"`
			Line struct {
				Name string `json:"name"`
			} `json:"line"`
			Product struct {
				Name   string `json:"name"`
				Abbrev string `json:"abbrev"`
			} `json:"product"`
			Compliance struct {
				ModelName string `json:"modelName"`
			} `json:"compliance"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	byUUID := make(map[string]diskCatalogItem, len(doc.Devices))
	for _, dev := range doc.Devices {
		uuid := strings.ToLower(strings.TrimSpace(dev.Icon.ID))
		if !validUIIconUUID(uuid) {
			continue
		}
		name := cleanCatalogText(api.Or(dev.Product.Name, dev.Compliance.ModelName, dev.SKU))
		if name == "" && len(dev.Shortnames) > 0 {
			name = cleanCatalogText(dev.Shortnames[0])
		}
		if name == "" {
			continue
		}
		subParts := []string{}
		if v := cleanCatalogText(dev.Line.Name); v != "" {
			subParts = append(subParts, v)
		}
		if v := cleanCatalogText(dev.DeviceType); v != "" {
			subParts = append(subParts, v)
		}
		subtitle := strings.Join(subParts, " · ")
		if subtitle == "" {
			subtitle = "Ubiquiti"
		}
		keywords := make([]string, 0, len(dev.Shortnames)+4)
		for _, sn := range dev.Shortnames {
			if cleaned := cleanCatalogText(sn); cleaned != "" {
				keywords = append(keywords, cleaned)
			}
		}
		for _, extra := range []string{dev.SKU, dev.Product.Abbrev, dev.Compliance.ModelName, dev.Line.Name, dev.DeviceType} {
			if cleaned := cleanCatalogText(extra); cleaned != "" {
				keywords = append(keywords, cleaned)
			}
		}
		if prev, exists := byUUID[uuid]; exists {
			prev.Keywords = append(prev.Keywords, keywords...)
			if len(name) > len(prev.Name) {
				prev.Keywords = append(prev.Keywords, prev.Name)
				prev.Name = name
			} else if name != prev.Name {
				prev.Keywords = append(prev.Keywords, name)
			}
			byUUID[uuid] = prev
			continue
		}
		byUUID[uuid] = diskCatalogItem{
			Source:   "ui",
			ID:       uuid,
			Name:     name,
			Subtitle: subtitle,
			IconURL:  UIIconURL(uuid),
			Keywords: keywords,
		}
	}
	items := make([]diskCatalogItem, 0, len(byUUID))
	for _, item := range byUUID {
		items = append(items, item)
	}
	slices.SortFunc(items, func(a, b diskCatalogItem) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return items, nil
}

// fetchUniFiFingerprints prefers the configured local controller and falls back
// to the public index when there is none or it yields no usable catalog. The
// controller timeout does not count against the public fetch budget.
func (c *IconCatalog) fetchUniFiFingerprints() ([]diskCatalogItem, error) {
	if u := Load(c.unifiEnvPath); u.Configured() {
		if items, err := c.fetchControllerFingerprints(u); err == nil && len(items) > 0 {
			return items, nil
		}
	}
	raw, err := c.fetchPublicBody(c.unifiPublicURL)
	if err != nil {
		return nil, err
	}
	return parseUniFiFingerprintCatalog(raw, UniFi{})
}

func (c *IconCatalog) fetchControllerFingerprints(u UniFi) ([]diskCatalogItem, error) {
	req, err := http.NewRequest(http.MethodGet, u.Host+"/proxy/network/v2/api/fingerprint_devices/0", nil)
	if err != nil {
		return nil, err
	}
	client := gwdriver.Client(c.unifiTimeout)
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: !u.Verify}
	req.Header.Set("X-API-Key", u.Key)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("unifi fingerprint catalog returned non-200")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogResponseBytes+1))
	if err != nil || len(raw) > maxCatalogResponseBytes {
		return nil, errors.New("unifi fingerprint catalog too large")
	}
	return parseUniFiFingerprintCatalog(raw, u)
}

func parseUniFiFingerprintCatalog(raw []byte, u UniFi) ([]diskCatalogItem, error) {
	var doc struct {
		DevIDs map[string]struct {
			Name      string `json:"name"`
			VendorID  string `json:"vendor_id"`
			FamilyID  string `json:"family_id"`
			DevTypeID string `json:"dev_type_id"`
		} `json:"dev_ids"`
		VendorIDs  map[string]string `json:"vendor_ids"`
		FamilyIDs  map[string]string `json:"family_ids"`
		DevTypeIDs map[string]string `json:"dev_type_ids"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	// Redact the controller key first: u.text alone leaves text as is without a key.
	text := func(s string) string { return cleanCatalogText(u.text(s)) }
	items := make([]diskCatalogItem, 0, len(doc.DevIDs))
	for devID, dev := range doc.DevIDs {
		if !validIconID(devID) {
			continue
		}
		name := text(dev.Name)
		if name == "" {
			continue
		}
		vendor := text(doc.VendorIDs[dev.VendorID])
		family := text(doc.FamilyIDs[dev.FamilyID])
		devType := text(doc.DevTypeIDs[dev.DevTypeID])
		subParts := []string{}
		if vendor != "" {
			subParts = append(subParts, vendor)
		}
		if family != "" && !strings.EqualFold(family, vendor) {
			subParts = append(subParts, family)
		} else if devType != "" && !strings.EqualFold(devType, vendor) {
			subParts = append(subParts, devType)
		}
		keywords := make([]string, 0, 3)
		for _, kw := range []string{vendor, family, devType} {
			if kw != "" {
				keywords = append(keywords, kw)
			}
		}
		items = append(items, diskCatalogItem{
			Source:   "unifi",
			ID:       devID,
			Name:     name,
			Subtitle: strings.Join(subParts, " · "),
			IconURL:  IconURL(devID, "0"),
			Keywords: keywords,
		})
	}
	slices.SortFunc(items, func(a, b diskCatalogItem) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return items, nil
}

// ensureSource returns the items of one source, loading them when the memory
// cache is cold or expired. Disk reads, parsing and upstream fetches run outside
// c.mu, with at most one current load per source.
func (c *IconCatalog) ensureSource(ctx context.Context, source string) ([]IconCatalogItem, map[string]IconCatalogItem, bool) {
	for {
		now := c.now()
		c.mu.Lock()
		st := c.sources[source]
		if st == nil {
			c.mu.Unlock()
			return nil, nil, false
		}
		fresh := len(st.items) > 0 && now.Sub(st.fetchedAt) < c.ttl
		// Respect short failure cooldown while serving stale disk/memory items if available.
		cooling := !st.failedAt.IsZero() && now.Sub(st.failedAt) < c.failCooldown
		if fresh || cooling {
			items, byID := st.items, st.byID
			c.mu.Unlock()
			return items, byID, len(items) > 0
		}
		gen := st.gen
		if st.inflight == nil {
			st.inflight = make(chan struct{})
			go c.load(source, st, gen, len(st.items) == 0)
		}
		wait := st.inflight
		c.mu.Unlock()

		select {
		case <-wait:
		case <-ctx.Done():
		}
		c.mu.Lock()
		items, byID, cleared := st.items, st.byID, st.gen != gen
		c.mu.Unlock()
		if cleared && ctx.Err() == nil {
			continue
		}
		return items, byID, len(items) > 0
	}
}

// load fills one source from disk when its memory cache is cold, then from
// upstream when the disk copy is missing or expired. Every result is dropped if
// the source was cleared after gen was read.
func (c *IconCatalog) load(source string, st *catalogSourceState, gen uint64, cold bool) {
	if cold {
		if items, byID, fetchedAt, ok := c.readDisk(source); ok {
			fresh := c.now().Sub(fetchedAt) < c.ttl
			c.mu.Lock()
			if st.gen != gen {
				c.mu.Unlock()
				return
			}
			st.items, st.byID, st.fetchedAt = items, byID, fetchedAt
			if fresh {
				st.finish()
			}
			c.mu.Unlock()
			if fresh {
				return
			}
		}
	}

	parsed, err := c.fetchSource(source)
	fetchedAt := c.now()
	if err != nil || len(parsed) == 0 {
		c.mu.Lock()
		defer c.mu.Unlock()
		if st.gen == gen {
			st.failedAt = fetchedAt
			st.finish()
		}
		return
	}
	items, byID := prepareCatalogItems(parsed)
	tmpName, tmpErr := c.writeTemp(fetchedAt, parsed)
	c.mu.Lock()
	defer c.mu.Unlock()
	if st.gen != gen {
		if tmpErr == nil {
			_ = os.Remove(tmpName)
		}
		return
	}
	// Only the rename needs the lock: it must not land after a clear.
	if tmpErr == nil && os.Rename(tmpName, c.diskPath(source)) != nil {
		_ = os.Remove(tmpName)
	}
	st.items, st.byID, st.fetchedAt, st.failedAt = items, byID, fetchedAt, time.Time{}
	st.finish()
}

// finish wakes the waiters of the current load. The caller holds IconCatalog.mu.
func (st *catalogSourceState) finish() {
	close(st.inflight)
	st.inflight = nil
}

func (c *IconCatalog) fetchSource(source string) ([]diskCatalogItem, error) {
	switch source {
	case "app":
		raw, err := c.fetchPublicBody(c.appMetaURL)
		if err != nil {
			return nil, err
		}
		return parseDashboardIconsCatalog(raw)
	case "ui":
		raw, err := c.fetchPublicBody(c.uiPublicURL)
		if err != nil {
			return nil, err
		}
		return parseUIPublicCatalog(raw)
	case "unifi":
		return c.fetchUniFiFingerprints()
	}
	return nil, errors.New("unknown icon catalog source")
}

var featuredAppSlugs = []string{
	"docker", "qbittorrent", "flaresolverr", "emby", "jellyfin", "plex",
	"adguard-home", "home-assistant", "proxmox", "synology", "tailscale",
	"wireguard", "portainer", "nginx-proxy-manager", "vaultwarden", "immich",
	"sonarr", "radarr", "transmission", "aria2", "grafana", "openwrt",
	"debian", "ubuntu", "linux", "cloudflare", "github", "gitea",
	"nextcloud", "minio", "redis", "postgres", "mariadb", "mosquitto",
	"pihole", "uptime-kuma", "frp", "alist", "moviepilot", "nas-tools",
	"clash", "sing-box", "homebridge", "esphome", "frigate", "zigbee2mqtt",
	"plex-meta-manager", "bazarr",
}

var featuredUIQueries = []string{
	"cloud gateway fiber", "cloud gateway ultra", "cloud gateway max",
	"dream machine pro", "dream machine se", "dream router",
	"usw pro", "u7 pro", "u6 pro", "u6 enterprise", "unvr",
	"g5 turret", "g5 bullet", "usw flex", "cloud key",
}

var featuredUniFiQueries = []string{
	"macbook pro", "iphone", "apple tv", "homepod", "ipad",
	"playstation 5", "synology", "sonos", "proxmox", "nintendo switch",
	"xbox", "raspberry pi", "mac mini", "huawei", "xiaomi", "oppo",
}

func pickFeatured(source string, items []IconCatalogItem, byID map[string]IconCatalogItem, limit int) []IconCatalogItem {
	if len(items) == 0 || limit <= 0 {
		return nil
	}
	out := make([]IconCatalogItem, 0, min(limit, len(items)))
	seen := make(map[string]bool, limit)
	add := func(it IconCatalogItem) {
		if seen[it.ID] || len(out) >= limit {
			return
		}
		seen[it.ID] = true
		out = append(out, it)
	}
	switch source {
	case "app":
		for _, slug := range featuredAppSlugs {
			if it, ok := byID[slug]; ok {
				add(it)
			}
		}
	case "ui":
		for _, q := range featuredUIQueries {
			for _, it := range items {
				if strings.Contains(it.nameLower, q) {
					add(it)
					break
				}
			}
		}
	case "unifi":
		for _, q := range featuredUniFiQueries {
			for _, it := range items {
				if strings.Contains(it.nameLower, q) {
					add(it)
					break
				}
			}
		}
	}
	for _, it := range items {
		if len(out) >= limit {
			break
		}
		add(it)
	}
	return out
}

// catalogQuery holds the forms of one search text, most literal first.
type catalogQuery struct {
	full   string   // lower-cased input
	words  []string // split on separators
	parts  []string // also split on camelCase; nil when that adds nothing
	spaced string   // words joined by single spaces
	split  string   // parts joined by single spaces
}

func newCatalogQuery(raw string) catalogQuery {
	raw = strings.TrimSpace(raw)
	q := catalogQuery{full: strings.ToLower(raw)}
	if q.words = splitQueryWords(q.full); len(q.words) == 0 {
		q.words = strings.Fields(q.full)
	}
	parts := splitQueryParts(raw)
	if !slices.Equal(parts, q.words) && slices.ContainsFunc(parts, func(p string) bool { return len([]rune(p)) > 1 }) {
		q.parts, q.split = parts, strings.Join(parts, " ")
	}
	q.spaced = strings.Join(q.words, " ")
	return q
}

func (q catalogQuery) score(it IconCatalogItem) int {
	if s := max(scoreCatalogItem(it, q.full, q.words), scoreCatalogItem(it, q.spaced, q.words)); s > 0 {
		return s
	}
	if len(q.parts) == 0 {
		return 0
	}
	// Below every literal match, in the same relative order.
	return min(99, scoreCatalogItem(it, q.split, q.parts)/10)
}

func scoreCatalogItem(it IconCatalogItem, fullQuery string, tokens []string) int {
	for _, tok := range tokens {
		if !strings.Contains(it.searchBlob, tok) {
			return 0
		}
	}
	score := 100
	switch {
	case it.idLower == fullQuery || it.nameLower == fullQuery:
		score = 1000
	case strings.HasPrefix(it.idLower, fullQuery) || strings.HasPrefix(it.nameLower, fullQuery):
		score = 650
	case strings.Contains(it.nameLower, fullQuery) || strings.Contains(it.idLower, fullQuery):
		score = 400
	default:
		nameHits := 0
		for _, tok := range tokens {
			if strings.HasPrefix(it.nameLower, tok) || strings.HasPrefix(it.idLower, tok) {
				nameHits += 120
			} else if strings.Contains(it.nameLower, tok) || strings.Contains(it.idLower, tok) {
				nameHits += 70
			}
		}
		score += nameHits
	}
	return score
}

// Search queries one or all icon catalogs and returns ranked matches with per-source status.
func (c *IconCatalog) Search(ctx context.Context, source, query string, limit int) M {
	if limit <= 0 {
		limit = defaultCatalogLimit
	}
	if limit > maxCatalogLimit {
		limit = maxCatalogLimit
	}
	if source == "" {
		source = "all"
	}
	targets := []string{"app", "ui", "unifi"}
	if source != "all" {
		targets = []string{source}
	}

	type loaded struct {
		items []IconCatalogItem
		byID  map[string]IconCatalogItem
		ready bool
	}
	results := make(map[string]loaded, 3)
	var wg sync.WaitGroup
	var rmu sync.Mutex
	for _, src := range targets {
		wg.Add(1)
		go func(s string) {
			defer wg.Done()
			items, byID, ready := c.ensureSource(ctx, s)
			rmu.Lock()
			results[s] = loaded{items: items, byID: byID, ready: ready}
			rmu.Unlock()
		}(src)
	}
	wg.Wait()

	// Report metadata for all sources without forcing unneeded upstream fetches for unselected sources.
	c.mu.Lock()
	sourceInfo := func(name string) M {
		st := c.sources[name]
		count := 0
		if st != nil {
			count = len(st.items)
		}
		m := M{"count": count, "ready": count > 0}
		if name == "unifi" {
			m["available"] = true // the public index needs no controller
		}
		return m
	}
	sourcesMeta := M{
		"app":   sourceInfo("app"),
		"ui":    sourceInfo("ui"),
		"unifi": sourceInfo("unifi"),
	}
	c.mu.Unlock()

	q := newCatalogQuery(query)
	if q.full == "" {
		var out []IconCatalogItem
		if source == "all" {
			appQuota := min(limit, max(16, limit/2))
			uiQuota := min(limit-appQuota, max(10, limit/4))
			unifiQuota := max(0, limit-appQuota-uiQuota)
			if len(results["unifi"].items) == 0 {
				uiQuota = limit - appQuota
				unifiQuota = 0
			}
			out = append(out, pickFeatured("app", results["app"].items, results["app"].byID, appQuota)...)
			out = append(out, pickFeatured("ui", results["ui"].items, results["ui"].byID, uiQuota)...)
			if unifiQuota > 0 {
				out = append(out, pickFeatured("unifi", results["unifi"].items, results["unifi"].byID, unifiQuota)...)
			}
			// Backfill if one source was unavailable or short.
			if len(out) < limit {
				seen := map[string]bool{}
				for _, it := range out {
					seen[it.Source+":"+it.ID] = true
				}
				for _, src := range []string{"app", "ui", "unifi"} {
					for _, it := range pickFeatured(src, results[src].items, results[src].byID, limit) {
						if len(out) >= limit {
							break
						}
						k := it.Source + ":" + it.ID
						if !seen[k] {
							seen[k] = true
							out = append(out, it)
						}
					}
				}
			}
		} else {
			out = pickFeatured(source, results[source].items, results[source].byID, limit)
		}
		if out == nil {
			out = []IconCatalogItem{}
		}
		return M{
			"items":         out,
			"total_matched": len(out),
			"sources":       sourcesMeta,
		}
	}

	type scored struct {
		item  IconCatalogItem
		score int
	}
	matched := make([]scored, 0, min(limit*4, 256))
	for _, src := range targets {
		for _, it := range results[src].items {
			if sc := q.score(it); sc > 0 {
				matched = append(matched, scored{item: it, score: sc})
			}
		}
	}
	slices.SortFunc(matched, func(a, b scored) int {
		return cmp.Or(
			cmp.Compare(b.score, a.score),
			cmp.Compare(len(a.item.Name), len(b.item.Name)),
			strings.Compare(a.item.nameLower, b.item.nameLower),
			strings.Compare(a.item.Source, b.item.Source),
			strings.Compare(a.item.ID, b.item.ID),
		)
	})
	totalMatched := len(matched)
	if len(matched) > limit {
		matched = matched[:limit]
	}
	out := make([]IconCatalogItem, len(matched))
	for i, s := range matched {
		out[i] = s.item
	}
	return M{
		"items":         out,
		"total_matched": totalMatched,
		"sources":       sourcesMeta,
	}
}

func (d *DeviceRegistry) handleIconCatalog(r *http.Request, _ M) (M, *api.Failure) {
	q := r.URL.Query()
	source := strings.ToLower(strings.TrimSpace(q.Get("source")))
	if source == "" {
		source = "all"
	}
	if !slices.Contains([]string{"all", "app", "ui", "unifi"}, source) {
		return api.Bad("无效的图标来源，仅支持 all、app、ui 或 unifi")
	}
	limit := defaultCatalogLimit
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxCatalogLimit {
			return api.Bad("limit 参数应为 1 到 100 之间的整数")
		}
		limit = n
	}
	query := strings.TrimSpace(q.Get("q"))
	if runes := []rune(query); len(runes) > maxCatalogQueryRunes {
		query = string(runes[:maxCatalogQueryRunes])
	}
	return d.catalog.Search(r.Context(), source, query, limit), nil
}
