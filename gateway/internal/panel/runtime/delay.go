package runtime

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
)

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
func prepareDelay(r *http.Request, rt config.Runtime, path string) []string {
	kind, raw, ok := strings.Cut(strings.TrimSuffix(path, "/delay"), "/")
	if !ok || (kind != "group" && kind != "proxies") || strings.Contains(raw, "/") {
		return nil
	}
	name, err := url.PathUnescape(raw)
	if err != nil || name == "" {
		return nil
	}
	proxies := proxyMetadata(r, rt)
	q := r.URL.Query()
	var members []string
	if kind == "group" {
		all := api.Strings(api.Obj(proxies[name])["all"])
		for _, member := range all {
			if isDirect(proxies, member) {
				members = append(members, member)
			}
		}
		if len(members) == 0 {
			return nil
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
	return members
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
