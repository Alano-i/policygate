package exitprobe

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

type ServiceProbeResult struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Category  string `json:"category"`
	Status    string `json:"status"`
	Region    string `json:"region"`
	Detail    string `json:"detail"`
	LatencyMS int64  `json:"latency_ms"`
}

type service struct{ id, name, category string }

var services = []service{
	{"netflix", "Netflix", "streaming"},
	{"youtube", "YouTube", "streaming"},
	{"disney", "Disney+", "streaming"},
	{"tiktok", "TikTok", "streaming"},
	{"openai", "OpenAI", "ai"},
	{"google_ai", "Google AI", "ai"},
	{"anthropic", "Anthropic", "ai"},
}

func (s service) check(ctx context.Context, client *http.Client, urls []string) ServiceProbeResult {
	start := time.Now()
	responses := make([]response, len(urls))
	var wg sync.WaitGroup
	for i, url := range urls {
		wg.Add(1)
		go func() { defer wg.Done(); responses[i] = fetch(ctx, client, url) }()
	}
	wg.Wait()
	status, region, detail := classify(s.id, responses)
	return ServiceProbeResult{s.id, s.name, s.category, status, region, detail, time.Since(start).Milliseconds()}
}

var countryPattern = regexp.MustCompile(`(?i)["'](?:countryCode|gl|country|currentCountry|region|detectedRegion)["']\s*:\s*["']([a-z]{2})["']`)
var localePattern = regexp.MustCompile(`(?i)(?:og:locale|hreflang|lang)[^>]{0,40}?[a-z]{2}[-_]([a-z]{2})["']`)

func detectedRegion(r response) string {
	for _, key := range []string{"X-Netflix-Country", "X-Netflix.geo.country", "X-Country-Code", "CF-IPCountry"} {
		if code := countryCode(r.header.Get(key)); code != "" {
			return code
		}
	}
	if code := countryCode(traceField(r.body, "loc")); code != "" {
		return code
	}
	for _, pattern := range []*regexp.Regexp{countryPattern, localePattern} {
		if m := pattern.FindStringSubmatch(r.body); m != nil {
			return countryCode(m[1])
		}
	}
	return ""
}

// Inspect the destination without following it. A sign-in redirect can
// establish reachability, but a query string naming that host cannot.
func (r response) redirect() *url.URL {
	switch r.code {
	case 301, 302, 303, 307, 308:
		target, err := url.Parse(r.header.Get("Location"))
		if err == nil && target.User == nil {
			return target
		}
	}
	return nil
}

func classify(id string, results []response) (status, region, detail string) {
	status, detail = "error", "检测失败"
	if len(results) == 0 {
		return
	}
	for _, r := range results {
		if region == "" {
			region = detectedRegion(r)
		}
		if target := r.redirect(); target != nil && blockedLocation(target) {
			return "blocked", region, "不可用"
		}
		body := strings.ToLower(r.body)
		if r.code == 451 || strings.Contains(body, "unsupported_country_region_territory") ||
			strings.Contains(body, "country, region, or territory not supported") ||
			strings.Contains(body, "not available in your") || strings.Contains(body, "unavailable in your") ||
			strings.Contains(body, "/unavailable") || strings.Contains(body, "/unsupported-region") {
			return "blocked", region, "不可用"
		}
	}
	for _, r := range results {
		body := strings.ToLower(r.body)
		if r.header.Get("Cf-Mitigated") == "challenge" || strings.Contains(body, "cf-chl-") || strings.Contains(body, "just a moment...") || r.code == 429 {
			return "limited", region, "访问验证或限流"
		}
	}
	first := results[0]
	if id == "netflix" {
		if first.code == 200 {
			return "available", region, "完整解锁"
		}
		if first.code == 403 {
			return "blocked", region, "不可用"
		}
		if first.code == 404 && len(results) > 1 {
			switch results[1].code {
			case 200:
				return "limited", region, "仅自制剧"
			case 403, 404:
				return "blocked", region, "不可用"
			}
		}
		return
	}
	for i, r := range results {
		if r.code == 403 {
			return "blocked", region, "不可用"
		}
		// A missing API key confirms reachability without sending credentials.
		if i == 0 && (id == "openai" || id == "anthropic") && r.code == 401 {
			continue
		}
		if target := r.redirect(); target != nil && target.Scheme == "https" {
			if id == "google_ai" && strings.EqualFold(target.Host, "accounts.google.com") ||
				id == "openai" && i == 1 && first.code == 401 && strings.EqualFold(target.Host, openAIWebHost) {
				continue
			}
		}
		if r.code != 200 {
			return
		}
	}
	switch id {
	case "tiktok":
		body := strings.ToLower(first.body)
		if strings.Contains(body, "access denied") || strings.Contains(body, "service is unavailable") || strings.Contains(body, "not available in this region") {
			return "blocked", region, "不可用"
		}
		if region == "" {
			return
		}
		if region == "CN" || region == "HK" {
			return "blocked", region, "不可用"
		}
	case "youtube":
		if strings.Contains(strings.ToLower(first.body), "premium is not available") {
			return "blocked", region, "不可用"
		}
	}
	return "available", region, "可访问"
}
