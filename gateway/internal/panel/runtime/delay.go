package runtime

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func validDelayProbeURL(raw string) bool {
	if !config.ValidDelayURL(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || cgnatPrefix.Contains(ip) {
			return false
		}
	}
	return true
}

func proxyMetadata(r *http.Request, rt config.Runtime) api.M {
	data, _ := Clash(r.Context(), rt, "proxies", 2*time.Second)
	return api.Obj(data["proxies"])
}

func resolveProxy(proxies api.M, name string) string {
	seen := map[string]bool{}
	for !seen[name] {
		seen[name] = true
		proxy := api.Obj(proxies[name])
		next := api.S(proxy, "now")
		if strings.EqualFold(api.S(proxy, "type"), "direct") || next == "" || (proxies[next] == nil && !strings.EqualFold(next, "direct")) {
			break
		}
		name = next
	}
	return name
}

func isDirect(proxies api.M, name string) bool {
	end := resolveProxy(proxies, name)
	kind := api.S(api.Obj(proxies[end]), "type")
	return strings.EqualFold(kind, "direct") || kind == "" && strings.EqualFold(end, "direct")
}

func probeDelays(r *http.Request, rt config.Runtime, names []string, ms int, target func(string) string) api.M {
	results := api.M{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	jobs := make(chan string)
	for range min(6, len(names)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				p := "proxies/" + strings.ReplaceAll(url.QueryEscape(name), "+", "%20") + "/delay?url=" + url.QueryEscape(target(name)) + "&timeout=" + strconv.Itoa(ms)
				data, e := Clash(r.Context(), rt, p, time.Duration(ms+2500)*time.Millisecond)
				out := api.M{"delay_ms": nil}
				if e != nil {
					out["error"] = "Gateway unavailable"
				} else if delay := api.Int(data["delay"]); delay > 0 {
					out["delay_ms"] = delay
				} else {
					out["error"] = "timeout"
				}
				mu.Lock()
				results[name] = out
				mu.Unlock()
			}
		}()
	}
	for _, name := range names {
		jobs <- name
	}
	close(jobs)
	wg.Wait()
	return results
}

// Keep the upstream group measurement, then replace only direct members.
func prepareDelay(r *http.Request, rt config.Runtime, path string) ([]string, *api.Failure) {
	kind, raw, ok := strings.Cut(strings.TrimSuffix(path, "/delay"), "/")
	if !ok || (kind != "group" && kind != "proxies") || strings.Contains(raw, "/") {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "无效的延迟探测路径"}
	}
	name, err := url.PathUnescape(raw)
	if err != nil || name == "" {
		return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "无效的延迟探测目标"}
	}
	q := r.URL.Query()
	queryChanged := false
	if customURL := strings.TrimSpace(q.Get("url")); customURL != "" {
		if !validDelayProbeURL(customURL) {
			return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "测速 URL 无效"}
		}
		if customURL != q.Get("url") {
			q.Set("url", customURL)
			queryChanged = true
		}
	}
	if rawTimeout := strings.TrimSpace(q.Get("timeout")); rawTimeout != "" {
		ms, err := strconv.Atoi(rawTimeout)
		if err != nil || ms <= 0 {
			return nil, &api.Failure{Status: http.StatusBadRequest, Detail: "测速超时参数无效"}
		}
		clamped := min(30000, max(500, ms))
		if strconv.Itoa(clamped) != q.Get("timeout") {
			q.Set("timeout", strconv.Itoa(clamped))
			queryChanged = true
		}
	}
	proxies := proxyMetadata(r, rt)
	var members []string
	if kind == "group" {
		all := api.Strings(api.Obj(proxies[name])["all"])
		for _, member := range all {
			if isDirect(proxies, member) {
				members = append(members, member)
			}
		}
		if len(members) == 0 {
			if queryChanged {
				r.URL.RawQuery = q.Encode()
			}
			return nil, nil
		}
		if len(members) == len(all) {
			q.Set("url", rt.DirectDelayTestURL)
			members = nil
		}
	} else if isDirect(proxies, name) {
		q.Set("url", rt.DirectDelayTestURL)
	}
	if q.Get("url") == "" {
		q.Set("url", rt.DelayTestURL)
	}
	if q.Get("timeout") == "" {
		q.Set("timeout", "5000")
	}
	r.URL.RawQuery = q.Encode()
	return members, nil
}

func correctGroupDelay(r *http.Request, rt config.Runtime, members []string, status int, data []byte) (int, []byte) {
	// A 504 body describes the error, not per-member measurements.
	group := api.M{}
	if status == http.StatusOK && (json.Unmarshal(data, &group) != nil || group == nil) {
		return status, data
	}
	ms := api.Int(r.URL.Query().Get("timeout"))
	if ms < 500 || ms > 30000 {
		ms = 5000
	}
	results := probeDelays(r, rt, members, ms, func(string) string { return rt.DirectDelayTestURL })
	for name, result := range results {
		if delay := api.Int(api.Obj(result)["delay_ms"]); delay > 0 {
			group[name] = delay
		} else {
			delete(group, name)
		}
	}
	if status == http.StatusGatewayTimeout && len(group) == 0 {
		return status, data
	}
	out, _ := json.Marshal(group)
	return http.StatusOK, out
}
