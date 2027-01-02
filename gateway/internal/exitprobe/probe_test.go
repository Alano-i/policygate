package exitprobe

import (
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	landing := map[string]any{"tag": "end", "type": "socks", "server": "node.test", "server_port": 1080, "detour": "via"}
	relay := map[string]any{"tag": "via", "type": "http", "server": "relay.test", "server_port": 443, "routing_mark": 1}
	req := Request{TargetTag: "end", Outbounds: []map[string]any{relay, landing}}
	chain, err := req.chain()
	if err != nil || chain[0]["tag"] != "end" || chain[1]["routing_mark"] != nil || relay["routing_mark"] != 1 {
		t.Fatal("bad chain")
	}
	doc := config(chain, 0, 12345, "pass")
	route := doc["route"].(map[string]any)
	in := doc["inbounds"].([]any)[0].(map[string]any)
	out := doc["outbounds"].([]map[string]any)
	if route["default_mark"] != uint32(512) || route["final"] != "end" || route["default_domain_resolver"] != "bootstrap" || len(out) != 3 || out[2]["type"] != "direct" || in["listen"] != "127.0.0.1" || in["type"] != "socks" || in["listen_port"] != 12345 || doc["experimental"] != nil {
		t.Fatal("unexpected config")
	}
	req.RoutingMark = 1
	if _, err := req.chain(); err == nil {
		t.Error("missing bypass bit")
	}
	req.RoutingMark = 0
	relay["detour"] = "end"
	if _, err := req.chain(); err == nil {
		t.Error("cycle")
	}
}

func TestShadowTLSChainValidation(t *testing.T) {
	ss := map[string]any{"tag": "hk-stls", "type": "shadowsocks", "method": "aes-256-gcm", "password": "pw", "detour": "hk-stls__shadowtls"}
	stls := map[string]any{"tag": "hk-stls__shadowtls", "type": "shadowtls", "server": "198.51.100.10", "server_port": 443, "version": 3, "password": "secret", "detour": "relay"}
	relay := map[string]any{"tag": "relay", "type": "socks", "server": "198.51.100.11", "server_port": 1080}

	req := Request{TargetTag: "hk-stls", Outbounds: []map[string]any{relay, stls, ss}}
	chain, err := req.chain()
	if err != nil || len(chain) != 3 || chain[0]["tag"] != "hk-stls" || chain[1]["tag"] != "hk-stls__shadowtls" || chain[2]["tag"] != "relay" {
		t.Fatalf("unexpected shadowtls chain: len=%d err=%v chain=%+v", len(chain), err, chain)
	}

	// Reject targeting shadowtls directly.
	if _, err := (Request{TargetTag: "hk-stls__shadowtls", Outbounds: []map[string]any{stls, relay}}).chain(); err == nil {
		t.Error("expected shadowtls target tag to be rejected")
	}

	// Reject shadowsocks without server/server_port when detoured to a non-shadowtls outbound.
	badSS := map[string]any{"tag": "bad-ss", "type": "shadowsocks", "method": "aes-256-gcm", "password": "pw", "detour": "relay"}
	if _, err := (Request{TargetTag: "bad-ss", Outbounds: []map[string]any{badSS, relay}}).chain(); err == nil {
		t.Error("expected endpointless shadowsocks detoured to non-shadowtls to be rejected")
	}

	// Allow native sing-box 1.14+ snell outbound in exitprobe chain.
	snellNode := map[string]any{"tag": "uk-snell", "type": "snell", "server": "198.51.100.25", "server_port": 47781, "psk": "snell-secret", "version": 4}
	snellChain, err := (Request{TargetTag: "uk-snell", Outbounds: []map[string]any{snellNode}}).chain()
	if err != nil || len(snellChain) != 1 || snellChain[0]["type"] != "snell" {
		t.Fatalf("expected snell outbound to be accepted in exitprobe chain, got err=%v chain=%+v", err, snellChain)
	}
}

func TestSOCKSConnect(t *testing.T) {
	for _, host := range []string{"example.invalid", "1.1.1.1"} {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(2 * time.Second))
		server.SetDeadline(time.Now().Add(2 * time.Second))
		done := make(chan error, 1)
		go func() {
			defer client.Close()
			done <- (socksProxy{password: "test"}).handshake(client, host+":443")
		}()
		read := func(n int) []byte {
			p := make([]byte, n)
			if _, err := io.ReadFull(server, p); err != nil {
				t.Fatal(err)
			}
			return p
		}
		if string(read(3)) != "\x05\x01\x02" {
			t.Fatal("auth method")
		}
		server.Write([]byte{5, 2})
		if string(read(12)) != "\x01\x05probe\x04test" {
			t.Fatal("credentials")
		}
		server.Write([]byte{1, 0})
		header := read(5)
		if string(header[:4]) != "\x05\x01\x00\x03" || string(read(int(header[4]))) != host || binary.BigEndian.Uint16(read(2)) != 443 {
			t.Fatal("invalid domain CONNECT")
		}
		for _, b := range []byte{5, 0, 0, 3, 1, 'x', 0, 1} {
			server.Write([]byte{b})
		}
		server.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestOnlySameOriginRedirects(t *testing.T) {
	origin := httptest.NewRequest("GET", "https://video.example.test/", nil)
	for _, target := range []string{"https://127.0.0.1/", "http://video.example.test/", "https://other.example.test/", "https://accounts.google.com/login", "https://video.example.test/unsupported-region", "https://user:pass@video.example.test/"} {
		if checkRedirect(httptest.NewRequest("GET", target, nil), []*http.Request{origin}) != http.ErrUseLastResponse {
			t.Errorf("redirect allowed: %s", target)
		}
	}
	if err := checkRedirect(httptest.NewRequest("GET", "https://video.example.test/jp", nil), []*http.Request{origin}); err != nil {
		t.Error(err)
	}
}

func TestIdentity(t *testing.T) {
	for i, body := range []string{
		`{"ip":"203.0.113.2","country_code":"US","connection":{"asn":64501,"org":"Sample","isp":"Test"}}`,
		`{"ip":"203.0.113.2","country":"US","org":"AS64501 Sample"}`,
		"ip=203.0.113.2\nloc=US\n",
	} {
		id, ok := parseIdentity(i, body)
		if !ok || id.CountryCode != "US" || id.IP != "203.0.113.2" || i < 2 && (id.ASN != 64501 || id.Org != "Sample") {
			t.Errorf("provider %d: %+v", i, id)
		}
	}
	for _, bad := range []string{`{"success":false,"ip":"203.0.113.2"}`, `{"ip":"127.0.0.1"}`, "{}", "invalid"} {
		if _, ok := parseIdentity(0, bad); ok {
			t.Error("invalid identity")
		}
	}
}

func TestServiceResponses(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, tc := range []struct{ id, location, want string }{
			{"google_ai", "https://ai.google.dev/available_regions", "blocked"},
			{"google_ai", "https://accounts.google.com/login", "available"},
			{"google_ai", "https://accounts.google.com.example.test/", "error"},
			{"google_ai", "https://example.test/?next=accounts.google.com", "error"},
			{"google_ai", "/unavailable", "blocked"},
			{"google_ai", "/unsupported-region", "blocked"},
			{"openai", "https://" + openAIWebHost + "/", "available"},
			{"openai", "https://example.test/", "error"},
		} {
			results := []response{{code: code, header: http.Header{"Location": {tc.location}}}}
			if tc.id == "openai" {
				results = append([]response{{code: 401}}, results...)
			}
			if status, _, _ := classify(tc.id, results); status != tc.want {
				t.Errorf("%s %d %s: %s", tc.id, code, tc.location, status)
			}
		}
	}
	t.Run("late Premium markers", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.UserAgent(), "Mozilla/5.0") || r.Header.Get("Accept-Language") != "en-US,en;q=0.9" || r.Header.Get("Cookie") != "" {
				t.Error("unexpected request headers")
			}
			io.WriteString(w, strings.Repeat("x", 320<<10)+`{"gl":"BR"} Premium is not available`)
		}))
		defer server.Close()
		res := fetch(context.Background(), server.Client(), server.URL)
		if status, region, _ := classify("youtube", []response{res}); status != "blocked" || region != "BR" {
			t.Fatalf("got %s/%s", status, region)
		}
	})
	for _, tc := range []struct {
		id                 string
		code, second       int
		body, want, region string
	}{
		{"netflix", 200, 200, `{"country":"CA"}`, "available", "CA"},
		{"netflix", 404, 200, "", "limited", ""},
		{"netflix", 404, 404, "", "blocked", ""},
		{"netflix", 0, 200, "", "error", ""},
		{"youtube", 200, 0, `{"countryCode": "GB"}`, "available", "GB"},
		{"youtube", 200, 0, "Premium is not available in your country", "blocked", ""},
		{"disney", 403, 0, "", "blocked", ""},
		{"disney", 200, 0, "", "available", ""},
		{"tiktok", 200, 0, `<script>{"region":"JP"}</script>`, "available", "JP"},
		{"tiktok", 200, 0, `{"region":"HK"}`, "blocked", "HK"},
		{"tiktok", 200, 0, `{"detectedRegion":"CN"}`, "blocked", "CN"},
		{"tiktok", 200, 0, `Access denied {"region":"US"}`, "blocked", "US"},
		{"tiktok", 200, 0, "", "error", ""},
		{"openai", 401, 200, "", "available", ""},
		{"openai", 403, 200, "unsupported_country_region_territory", "blocked", ""},
		{"openai", 403, 200, "cf-chl-test", "limited", ""},
		{"openai", 500, 200, "", "error", ""},
		{"google_ai", 200, 0, "", "available", ""},
		{"anthropic", 401, 0, "", "available", ""},
	} {
		results := []response{{code: tc.code, body: tc.body}}
		if tc.second > 0 {
			results = append(results, response{code: tc.second})
		}
		status, region, _ := classify(tc.id, results)
		if status != tc.want || region != tc.region {
			t.Errorf("%+v got %s/%s", tc, status, region)
		}
	}
}

func TestDownloadSamplingWindow(t *testing.T) {
	// Deliver 3 MiB in installments, then hold the response open until the
	// sample expires. Delay headers to distinguish setup from transfer time.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		for i := 0; i < 12; i++ {
			if _, err := w.Write(make([]byte, 256<<10)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(250 * time.Millisecond)
		}
		<-r.Context().Done()
	}))
	defer server.Close()
	start := time.Now()
	sample := download(context.Background(), server.Client(), server.URL)
	if !sample.OK || sample.Error != "" || sample.Bytes != 3<<20 || sample.DurationMS <= 0 || time.Since(start).Milliseconds()-sample.DurationMS < 400 {
		t.Fatalf("invalid partial sample: %+v", sample)
	}
	rate := float64(sample.Bytes) / float64(sample.DurationMS) / 1000
	if math.Abs(sample.Mbps-8*rate) > 0.051 || math.Abs(sample.MBs-rate) > 0.0051 {
		t.Fatalf("invalid rates: %+v", sample)
	}
}

func TestDownloadRejectsIncompleteTransfers(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			http.Error(w, "busy", 503)
		case "/empty":
			w.WriteHeader(200)
		case "/short":
			w.Header().Set("Content-Length", "9000")
			io.WriteString(w, "truncated")
		case "/parent":
			io.WriteString(w, "partial")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	for _, path := range []string{"/status", "/empty", "/short", "/parent"} {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		sample := download(ctx, server.Client(), server.URL+path)
		cancel()
		if sample.OK || sample.Error == "" || path == "/parent" && sample.Bytes == 0 {
			t.Errorf("%s: %+v", path, sample)
		}
	}
}

func TestMeasureAndDownload(t *testing.T) {
	e, hits := mockOrigin(t)
	ctx := context.Background()
	r, err := e.measure(ctx, http.DefaultClient, false)
	if err != nil || r.Speedtest != nil || hits.Load() != 0 || r.ASN != 64500 {
		t.Fatal("default probe started download or lost identity")
	}
	r, err = e.measure(ctx, http.DefaultClient, true)
	s := r.Speedtest
	if err != nil || s == nil || !s.OK || s.DurationMS <= 0 || s.Bytes != 10<<20 || s.Mbps <= 0 || math.Abs(s.Mbps-8*s.MBs) > 0.1 || hits.Load() != 1 {
		t.Fatalf("invalid speed %+v", s)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/trace" {
			io.WriteString(w, "ip=203.0.113.6\nloc=FR")
			return
		}
		io.WriteString(w, strings.Repeat("x", 530<<10))
	}))
	defer server.Close()
	if len(fetch(ctx, http.DefaultClient, server.URL).body) != 512<<10 {
		t.Error("body cap")
	}
	e = Endpoints{Identity: [3]string{server.URL, server.URL, server.URL + "/trace"}}
	if r, err = e.measure(ctx, http.DefaultClient, false); err != nil || r.CountryCode != "FR" {
		t.Error("fallback")
	}
}
