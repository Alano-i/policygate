package exitprobe

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Endpoints is supplied only by the runner, never decoded from the control API.
type Endpoints struct {
	Identity [3]string
	Services map[string][]string
	Download string
}

// Use the same web host for the fixed trace URL and redirect verification.
const openAIWebHost = "chat" + "gpt.com"

var defaults = Endpoints{
	Identity: [3]string{"https://ipwho.is/", "https://ipinfo.io/json", "https://1.1.1.1/cdn-cgi/trace"},
	Services: map[string][]string{
		"netflix":   {"https://www.netflix.com/title/81280792", "https://www.netflix.com/title/80018499"},
		"youtube":   {"https://www.youtube.com/premium"},
		"disney":    {"https://www.disneyplus.com/"},
		"tiktok":    {"https://www.tiktok.com/"},
		"openai":    {"https://api.openai.com/v1/models", "https://" + openAIWebHost + "/cdn-cgi/trace"},
		"google_ai": {"https://aistudio.google.com/"},
		"anthropic": {"https://api.anthropic.com/v1/models"},
	},
	Download: "https://speed.cloudflare.com/__down?bytes=10000000",
}

type Identity struct {
	IP          string `json:"ip"`
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ASN         int    `json:"asn"`
	Org         string `json:"org"`
	ISP         string `json:"isp"`
}

type response struct {
	code   int
	header http.Header
	body   string
}

func fetch(ctx context.Context, client *http.Client, url string) response {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return response{}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	res, err := client.Do(req)
	if err != nil {
		return response{}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 512<<10))
	if err != nil {
		return response{}
	}
	return response{res.StatusCode, res.Header, string(b)}
}

func traceField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if s, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func countryCode(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return ""
	}
	return code
}

func parseIdentity(provider int, body string) (Identity, bool) {
	var id Identity
	switch provider {
	case 0:
		var data struct {
			Identity
			Success    *bool
			Connection struct {
				ASN      int
				Org, ISP string
			}
		}
		if json.Unmarshal([]byte(body), &data) != nil || data.Success != nil && !*data.Success {
			return id, false
		}
		id = data.Identity
		id.ASN, id.Org, id.ISP = data.Connection.ASN, data.Connection.Org, data.Connection.ISP
	case 1:
		if json.Unmarshal([]byte(body), &id) != nil {
			return id, false
		}
		id.CountryCode, id.Country = id.Country, ""
		if prefix, org, _ := strings.Cut(id.Org, " "); strings.HasPrefix(prefix, "AS") {
			if n, err := strconv.ParseUint(prefix[2:], 10, 32); err == nil {
				id.ASN, id.Org = int(n), org
			}
		}
	case 2:
		id.IP, id.CountryCode = traceField(body, "ip"), traceField(body, "loc")
	}
	id.CountryCode = countryCode(id.CountryCode)
	ip, err := netip.ParseAddr(id.IP)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" {
		return Identity{}, false
	}
	id.IP = ip.Unmap().String()
	for _, v := range []string{id.Country, id.Region, id.City, id.Org, id.ISP} {
		if len(v) > 256 {
			return Identity{}, false
		}
	}
	return id, true
}

func (e Endpoints) measure(ctx context.Context, client *http.Client, speed bool) (Result, error) {
	result := Result{Services: make([]ServiceProbeResult, 0, len(services))}
	var wg sync.WaitGroup
	for _, svc := range services {
		urls := e.Services[svc.id]
		if len(urls) == 0 {
			continue
		}
		i := len(result.Services)
		result.Services = append(result.Services, ServiceProbeResult{})
		wg.Add(1)
		go func(out *ServiceProbeResult) {
			defer wg.Done()
			*out = svc.check(ctx, client, urls)
		}(&result.Services[i])
	}
	for provider, url := range e.Identity {
		if url == "" {
			continue
		}
		start := time.Now()
		res := fetch(ctx, client, url)
		if res.code != 200 {
			continue
		}
		if id, ok := parseIdentity(provider, res.body); ok {
			result.OK, result.Identity, result.ProbeLatencyMS = true, id, time.Since(start).Milliseconds()
			break
		}
	}
	wg.Wait()
	if !result.OK || ctx.Err() != nil {
		return Result{}, ErrProbe
	}
	if speed {
		result.Speedtest = download(ctx, client, e.Download)
	}
	result.Timestamp = time.Now().UTC()
	return result, nil
}

type SpeedResult struct {
	OK         bool    `json:"ok"`
	Mbps       float64 `json:"download_mbps"`
	MBs        float64 `json:"download_mbs"`
	Bytes      int64   `json:"bytes"`
	DurationMS int64   `json:"duration_ms"`
	Error      string  `json:"error"`
}

func download(ctx context.Context, client *http.Client, url string) *SpeedResult {
	dlCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	result := &SpeedResult{Error: "下载测速失败，请稍后重试"}
	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, url, nil)
	if err != nil {
		return result
	}
	req.Header.Set("Accept-Encoding", "identity")
	res, err := client.Do(req)
	if err != nil {
		return result
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return result
	}
	// Measure transfer time separately from setup and time to first byte.
	start := time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(res.Body, 10<<20))
	elapsed := time.Since(start)
	result.DurationMS, result.Bytes = max(1, elapsed.Milliseconds()), n
	sampleExpired := dlCtx.Err() == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded)
	if ctx.Err() != nil || n == 0 || elapsed <= 0 || (err != nil && !sampleExpired) {
		return result
	}
	rate := float64(n) / elapsed.Seconds() / 1e6
	result.Mbps, result.MBs = math.Round(rate*80)/10, math.Round(rate*100)/100
	result.OK, result.Error = true, ""
	return result
}
