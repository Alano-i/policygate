package iptv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

type panicTransport struct {
	service *Service
	waiting chan struct{}
}

func (p *panicTransport) RoundTrip(*http.Request) (*http.Response, error) {
	p.waiting = p.service.pending
	panic("upstream panic")
}

func TestRefreshReleasesWaitersOnPanic(t *testing.T) {
	s := &Service{State: &api.State{Config: config.Settings{IPTVSourceURL: "https://media.example/playlist"}}}
	previous := http.DefaultTransport
	transport := &panicTransport{service: s}
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = previous }()
	func() {
		defer func() {
			if recover() != "upstream panic" {
				t.Fatal("expected transport panic")
			}
		}()
		s.get(context.Background(), true)
	}()
	if s.pending != nil {
		t.Fatal("refresh still pending")
	}
	select {
	case <-transport.waiting:
	default:
		t.Fatal("refresh waiters still blocked")
	}
}

func TestCacheRestore(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, "#EXTM3U\n#EXTINF:-1,news\nudp://@233.18.204.5:5140\n#EXTINF:-1,invalid\nhttps://example.invalid/")
	}))
	defer srv.Close()
	st, e := store.New(t.TempDir(), t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	state := &api.State{PolicyStore: st, Config: config.Settings{IPTVMSD: "media.example", IPTVSourceURL: srv.URL}}
	s := &Service{State: state}
	text, meta, e := s.get(context.Background(), false)
	if e != nil || meta["cache"] != "refreshed" || meta["channel_count"] != 4 || strings.Contains(text, "invalid") {
		t.Fatal("refresh")
	}
	s = &Service{State: state}
	s.load()
	if cached, m, e := s.get(context.Background(), false); cached != text || e != nil || m["cache"] != "hit" {
		t.Fatal("restore")
	}
	s.fetched = time.Now().Add(-7 * time.Hour)
	if cached, m, e := s.get(context.Background(), false); cached != text || e != nil || m["cache"] != "stale_fallback" || m["stale"] != true {
		t.Fatal("fallback")
	}
}
