package iptv

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/store"
)

const playlist = "iptv_cache.m3u"
const metadata = "iptv_cache.meta.json"
const ttl = 6 * time.Hour
const disabled = "IPTV 模块未启用"

type Service struct {
	*api.State
	mu        sync.Mutex
	content   string
	fetched   time.Time
	count     int
	lastError any
	pending   chan struct{}
}

func (s *Service) enabled() bool { return s.Config.IPTVMSD != "" && s.Config.IPTVSourceURL != "" }

func (s *Service) load() {
	f, e := store.OpenFile(s.DataDir, playlist)
	if e != nil {
		return
	}
	defer f.Close()
	stat, e := f.Stat()
	if e != nil {
		return
	}
	b, e := io.ReadAll(f)
	if e != nil {
		return
	}
	s.fetched = stat.ModTime()
	var meta api.M
	if store.ReadJSON(s.DataDir, metadata, &meta) == nil {
		if ts, ok := meta["fetched_at"].(float64); ok {
			s.fetched = time.UnixMicro(int64(ts * 1e6))
		}
	}
	s.content = string(b)
	s.count = strings.Count("\n"+s.content, "\n#EXTINF:")
}

func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000-07:00") }

func (s *Service) status(cache string) api.M {
	m := api.M{
		"enabled":       s.enabled(),
		"cached":        !s.fetched.IsZero(),
		"stale":         false,
		"channel_count": s.count,
		"updated_at":    nil,
		"expires_at":    nil,
		"msd":           "",
		"source_url":    "",
		"last_error":    s.lastError,
	}
	if s.enabled() {
		m["msd"] = s.Config.IPTVMSD
		m["source_url"] = s.Config.IPTVSourceURL
	}
	if cache != "" {
		m["cache"] = cache
	}
	if !s.fetched.IsZero() {
		m["updated_at"] = iso(s.fetched)
		m["expires_at"] = iso(s.fetched.Add(ttl))
		m["stale"] = time.Since(s.fetched) >= ttl
	}
	return m
}

func (s *Service) fetch(ctx context.Context) (string, error) {
	fail := errors.New("fetch upstream failed")
	req, e := http.NewRequestWithContext(ctx, "GET", s.Config.IPTVSourceURL, nil)
	if e != nil {
		return "", fail
	}
	req.Header.Set("User-Agent", "PolicyGate-IPTV-Builder/1.0")
	resp, e := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if e != nil {
		return "", fail
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("fetch upstream failed: %d", resp.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(resp.Body, 16<<20+1))
	if e != nil || len(data) > 16<<20 {
		return "", fail
	}
	return transform(string(data), s.Config.IPTVMSD), nil
}

func (s *Service) get(ctx context.Context, force bool) (string, api.M, error) {
	s.mu.Lock()
	if !force && time.Since(s.fetched) < ttl {
		defer s.mu.Unlock()
		return s.content, s.status("hit"), nil
	}
	if ch := s.pending; ch != nil {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return "", nil, ctx.Err()
		case <-ch:
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.fetched.IsZero() {
			return "", nil, errors.New("fetch upstream failed")
		}
		label := "hit"
		if s.lastError != nil {
			label = "stale_fallback"
		}
		return s.content, s.status(label), nil
	}
	s.pending = make(chan struct{})
	s.mu.Unlock()
	// Release waiters even if the upstream transport panics.
	defer func() {
		s.mu.Lock()
		close(s.pending)
		s.pending = nil
		s.mu.Unlock()
	}()
	content, e := s.fetch(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if e == nil {
		s.fetched = time.Now()
		s.content = content
		s.count = strings.Count(content, "\n#EXTINF:")
		s.lastError = nil
		meta := api.M{
			"fetched_at":    float64(s.fetched.UnixMicro()) / 1e6,
			"updated_at":    iso(s.fetched),
			"channel_count": s.count,
			"msd":           s.Config.IPTVMSD,
		}
		if store.AtomicWrite(filepath.Join(s.DataDir, playlist), []byte(content)) == nil && store.WriteJSON(filepath.Join(s.DataDir, metadata), meta) == nil {
			return content, s.status("refreshed"), nil
		}
		e = errors.New("cache write failed")
	}
	s.lastError = e.Error()
	if s.fetched.IsZero() {
		return "", nil, e
	}
	return s.content, s.status("stale_fallback"), nil
}

func (s *Service) admin(r *http.Request, _ api.M) (api.M, *api.Failure) {
	var m api.M
	if r.Method == "GET" {
		s.mu.Lock()
		m = s.status("")
		s.mu.Unlock()
	} else {
		if !s.enabled() {
			return api.Fail(404, disabled)
		}
		_, meta, e := s.get(r.Context(), true)
		if e != nil {
			return api.Fail(502, "IPTV 刷新失败: "+e.Error())
		}
		m = meta
	}
	name := s.Config.IPTVPlaylistName
	m["playlist_name"] = name
	m["playlist_url"] = ""
	if s.enabled() {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		m["playlist_url"] = api.Or(s.Runtime().SubBaseURL, scheme+"://"+r.Host) + "/iptv/" + name
	}
	return m, nil
}

func (s *Service) serve(w http.ResponseWriter, r *http.Request, name, prefix string) {
	fail := func(code int, msg string) { auth.WriteJSON(w, code, api.M{"detail": msg}) }
	if !s.enabled() {
		fail(404, disabled)
		return
	}
	if name != s.Config.IPTVPlaylistName && name != "playlist.m3u" {
		fail(404, "IPTV 播放列表不存在")
		return
	}
	if prefix != "" {
		var tokens api.M
		store.ReadJSON(s.SecretsDir, "tokens.json", &tokens)
		want := strings.Trim(api.Or(s.Config.LegacySubPrefix, api.S(tokens, "legacy_prefix")), "/")
		if want == "" {
			fail(404, "Legacy IPTV route is not enabled")
			return
		}
		a, b := sha256.Sum256([]byte(want)), sha256.Sum256([]byte(strings.Trim(prefix, "/")))
		if subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
			fail(403, "Invalid legacy IPTV prefix")
			return
		}
	}
	refresh, e := strconv.Atoi(api.Or(r.URL.Query().Get("refresh"), "0"))
	if e != nil {
		fail(422, "查询参数无效")
		return
	}
	content, m, e := s.get(r.Context(), refresh != 0)
	if e != nil {
		fail(502, "IPTV 上游拉取失败且无本地缓存: "+e.Error())
		return
	}
	w.Header().Set("Content-Type", "audio/x-mpegurl; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-IPTV-Cache", api.S(m, "cache"))
	w.Header().Set("X-IPTV-Channels", fmt.Sprint(m["channel_count"]))
	io.WriteString(w, content)
}

var legacy = regexp.MustCompile("^/(.+)/(?:share|api|download)/file/([^/]+[.]m3u)$")

func Register(m *http.ServeMux, state *api.State, fallback http.Handler) http.Handler {
	s := &Service{State: state}
	if s.enabled() {
		s.load()
	}
	api.Bind(m, "GET /api/iptv/status", s.admin)
	api.Bind(m, "POST /api/iptv/refresh", s.admin)
	m.HandleFunc("GET /iptv/{filename}", func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, r.PathValue("filename"), "") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if match := legacy.FindStringSubmatch(r.URL.Path); match != nil {
			s.serve(w, r, match[2], match[1])
			return
		}
		fallback.ServeHTTP(w, r)
	})
}
