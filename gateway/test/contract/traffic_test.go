package contract

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const agentIP = "203.0.113.21"
const directIP = "203.0.113.22"

func mockTraffic(t *testing.T) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /connections/a", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/connections", func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := ws.CloseRead(r.Context())
		row := object{"id": "a", "metadata": object{"sourceIP": agentIP, "sourcePort": "3456", "host": "cdn.fixture.example"}, "chains": []string{"edge", "catch"}, "upload": 10, "download": 40}
		send := func(rows ...object) { ws.Write(ctx, websocket.MessageText, []byte(body(object{"connections": rows}))) }
		send(row)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2200 * time.Millisecond):
		}
		row["upload"] = 20
		row["download"] = 80
		send(row,
			object{"id": "b", "metadata": object{"sourceIP": directIP, "host": "news.example"}, "rule": "Domain", "download": 25},
			object{"id": "sub", "metadata": object{"sourceIP": agentIP, "host": "media.example"}, "rule": "Domain", "chains": []string{"edge #2"}, "download": 60},
			object{"id": "past", "metadata": object{"sourceIP": agentIP, "host": "archive.example"}, "rule": "Domain", "chains": []string{"archive"}, "download": 15},
		)
		<-ctx.Done()
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"host_label":"box","containers_count":2,"ctnetlink_ok":true}`)
	})
	mux.HandleFunc("/containers", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"host_label":"box","containers":[{"name":"worker","network_mode":"macvlan","ips":[%q]}]}`, directIP)
	})
	mux.HandleFunc("/resolve", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Connections []object }
		if json.NewDecoder(r.Body).Decode(&b) != nil || len(b.Connections) == 0 {
			t.Error("agent request")
			return
		}
		results := object{}
		for _, v := range b.Connections {
			if v["src_ip"] == agentIP && v["proto"] == "tcp" && v["src_port"] == float64(3456) {
				results[v["key"].(string)] = object{"host": "box", "container": "app"}
			}
		}
		fmt.Fprint(w, body(object{"results": results}))
	})
	mux.HandleFunc("/proxy/network/api/s/default/stat/sta", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != password {
			w.WriteHeader(401)
			return
		}
		fmt.Fprintf(w, `{"data":[{"name":"managed","ip":%q,"mac":"AA:BB"}]}`, agentIP)
	})
	mux.HandleFunc("/control/querylog", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"data":[{"client":%q,"question":{"name":"unit.example.","type":"A"}}]}`, agentIP)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func firstRow(t *testing.T, m object, k string) object {
	t.Helper()
	rows, ok := m[k].([]any)
	if !ok || len(rows) == 0 {
		t.Fatalf("missing %s", k)
	}
	return rows[0].(object)
}

func TestCT07Traffic(t *testing.T) {
	v := seed(t)
	base := mockTraffic(t)
	write(t, filepath.Join(v.data, "cache/geosite.dat"), wire(10, wire(10, "GITHUB")+wire(18, "\x08\x02"+wire(18, "fixture.example"))))
	write(t, filepath.Join(v.secrets, "home-wg.json"), body(object{"devices": object{"peer": object{"ip": agentIP + "/32"}}}))
	write(t, filepath.Join(v.secrets, "unifi.env"), "UNIFI_HOST="+base+"\nUNIFI_API_KEY="+password+"\n")
	write(t, filepath.Join(v.secrets, "agh.env"), "AGH_URL="+base+"\nAGH_USERNAME=test\nAGH_PASSWORD="+password+"\n")
	write(t, filepath.Join(v.secrets, "nodes.json"), `{"nodes":[
				{"id":"manual","enabled":true,"outbound":{"type":"socks","tag":"edge"},"tier":"premium","tags":["low-latency","us"]},
				{"id":"past","enabled":false,"outbound":{"type":"socks","tag":"archive"},"tier":"standard","tags":["historical"]}
			]}`)
	write(t, filepath.Join(v.secrets, "subscriptions.json"), `{"subscriptions":[
				{"id":"feed","enabled":true,"name":"Media Feed","tags":["streaming","sub:media-feed","streaming"]},
				{"id":"inactive","enabled":false,"name":"Inactive","tags":["ignored"]}
			]}`)
	write(t, filepath.Join(v.secrets, "subscriptions_cache/feed.json"), `{"outbounds":[{"type":"socks","tag":"edge"}]}`)
	write(t, filepath.Join(v.secrets, "subscriptions_cache/inactive.json"), `{"outbounds":[{"type":"socks","tag":"inactive"}]}`)
	write(t, filepath.Join(v.secrets, "vps_monitors.json"), `{"monitors":[{"id":"edge","name":"edge","node_name":"edge","provider":"kiwivm","enabled":true}]}`)
	write(t, filepath.Join(v.data, "cache/vps_usage_cache.json"), `{"edge":{"usage":{"plan_bytes":10000,"used_bytes":200,"remaining_bytes":9800,"used_pct":2,"days_until_reset":2,"multiplier":2}}}`)
	t.Run("ingest", func(t *testing.T) {
		s := start(t, v, "TRAFFIC_COLLECTOR_ENABLED=1", "GATEWAY_API_URL="+base, "CONN_AGENTS="+agentIP+"="+base, "DNS_PROVIDER=adguard")
		get := func(path string) object { return call(t, s, "GET", path, nil) }
		const dev = "traffic/devices"
		check(t, firstRow(t, get(dev), "devices"), "source", "wireguard")
		check(t, call(t, s, "POST", dev+"/sync-unifi", nil), "synced_count", 1)
		check(t, firstRow(t, get(dev), "devices"), "source", "unifi")
		alias := call(t, s, "PUT", dev+"/"+agentIP, object{"alias": "Desk", "note": "fixture"})
		check(t, alias["device"].(object), "source", "manual")
		info, e := os.Stat(filepath.Join(v.data, "device_aliases.json"))
		must(t, e)
		if info.Mode().Perm() != 0600 {
			t.Error("alias mode")
		}
		dns := firstRow(t, get("dns/querylog"), "items")
		check(t, dns, "device_name", "Desk")
		check(t, dns, "device_source", "manual")
		features := get("features")
		for k, want := range (object{"unifi_configured": true, "conn_agents_configured": true, "conn_agents_count": 1, "vps_monitors_count": 1, "home_wg_configured": true}) {
			check(t, features, k, want)
		}
		deadline := time.Now().Add(9 * time.Second)
		for {
			agents := get("traffic/agents")
			check(t, firstRow(t, agents, "agents"), "online", true)
			if agents["collector"].(object)["active_connections"] == float64(4) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("collector stalled %v", agents["collector"])
			}
			time.Sleep(100 * time.Millisecond)
		}
		enriched := call(t, s, "POST", "traffic/enrich-connections", object{"connections": []object{{"id": "a", "sourceIP": agentIP}, {"id": "b", "sourceIP": directIP}, {"id": "c", "sourceIP": agentIP, "sourcePort": 3456}}})["results"].(object)
		check(t, enriched["a"].(object), "display_label", "box · app")
		check(t, enriched["b"].(object), "container_mode", "macvlan")
		check(t, enriched["c"].(object), "device_name", "Desk")
		check(t, enriched["c"].(object), "container_name", "app")
		const closed = "runtime/connections/closed"
		s.expect(t, 404, "DELETE", "/api/clash/connections/b", "")
		check(t, get(closed), "total", 0)
		s.expect(t, 204, "DELETE", "/api/clash/connections/a", "")
		snapshot := firstRow(t, get(closed), "connections")
		check(t, snapshot, "id", "a")
		check(t, snapshot, "device_name", "Desk")
		check(t, snapshot, "container_name", "app")
		check(t, snapshot, "download", 80)
		check(t, call(t, s, "DELETE", closed, nil), "ok", true)
		check(t, get(closed), "total", 0)
		check(t, call(t, s, "DELETE", dev+"/"+agentIP, nil), "ok", true)
		s.expect(t, 404, "DELETE", "/api/"+dev+"/"+agentIP, "")
	})
	// Cleanup sent SIGTERM well before the first 30-second flush.
	t.Run("restart", func(t *testing.T) { verifyReports(t, start(t, v)) })
}

func verifyReports(t *testing.T, s *instance) {
	get := func(path string) object { return call(t, s, "GET", "traffic/"+path, nil) }
	sum := get("summary")
	k := sum["kpis"].(object)
	for key, want := range (object{"total_bytes": 200, "conn_count": 4, "proxy_bytes": 175, "direct_bytes": 25, "metered_bytes": 100, "metered_ratio_pct": 50}) {
		check(t, k, key, want)
	}
	check(t, sum, "bucket_sec", 300)
	check(t, firstRow(t, sum, "clients"), "display_name", "box · app")
	check(t, firstRow(t, sum, "domains"), "domain_root", "fixture.example")
	check(t, get("summary?scope=metered&scene=catch&range=7d")["kpis"].(object), "total_bytes", 100)
	check(t, get("summary?scope=direct&range=30d")["kpis"].(object), "total_bytes", 25)
	check(t, sum, "available_tags", []string{"historical", "low-latency", "streaming", "sub:media-feed", "us"})
	for _, want := range []struct {
		name, tier string
		tags       []string
		total      int
	}{
		{"edge", "premium", []string{"low-latency", "us"}, 100},
		{"edge #2", "bulk", []string{"sub:media-feed", "streaming"}, 60},
		{"archive", "standard", []string{"historical"}, 15},
	} {
		t.Run(want.tier, func(t *testing.T) {
			filtered := func(query string) object {
				t.Helper()
				return call(t, s, "GET", "traffic/summary?"+query, nil)["kpis"].(object)
			}
			outbounds := sum["outbounds"].([]any)
			i := slices.IndexFunc(outbounds, func(v any) bool { return v.(object)["outbound"] == want.name })
			if i < 0 {
				t.Fatalf("missing outbound %q", want.name)
			}
			row := outbounds[i].(object)
			check(t, row, "tier", want.tier)
			check(t, row, "tags", want.tags)
			check(t, filtered("tier="+want.tier), "total_bytes", want.total)
			for _, tag := range want.tags {
				check(t, filtered("tag="+tag), "total_bytes", want.total)
			}
		})
	}
	check(t, get("summary?tier=premium&tag=streaming")["kpis"].(object), "total_bytes", 0)
	leaks := get("leaks")
	check(t, leaks, "total_leak_bytes", 100)
	check(t, leaks, "leak_ratio_pct", 57.1)
	item := firstRow(t, leaks, "items")
	check(t, item, "top_client", "box · app")
	check(t, firstRow(t, item, "suggested_geosites"), "category", "github")
	f := firstRow(t, get("quota-forecast"), "monitors")
	check(t, f, "rate_source", "observed")
	check(t, f, "observed_7d_bytes", 100)
	check(t, firstRow(t, f, "top_domains"), "billed_bytes", 200)
	rows := get("devices")["devices"].([]any)
	if len(rows) != 2 {
		t.Fatal("missing observed IP")
	}
	check(t, rows[0].(object), "source", "unifi")
	check(t, rows[1].(object), "source", "ip")
	s.expect(t, 422, "GET", "/api/traffic/leaks?range=30d", "").check(t, "code", "REQUEST_VALIDATION_FAILED")
	s.expect(t, 422, "PUT", "/api/traffic/devices/"+agentIP, `{"alias":""}`).check(t, "detail", []object{{"type": "string_too_short", "loc": []string{"body", "alias"}, "msg": "String should have at least 1 character"}})
}

func TestCT07IPTV(t *testing.T) {
	var fail atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail.Load() {
			w.WriteHeader(503)
			return
		}
		fmt.Fprint(w, "#EXTM3U\n#EXTINF:-1 group-title=\"卫视\",北京卫视HD\nudp://@233.18.204.10:5140\n#EXTINF:-1,CCTV-1HD\nudp://@233.18.204.1:5140\n")
	}))
	t.Cleanup(srv.Close)
	fail.Store(false)
	v := seed(t)
	write(t, filepath.Join(v.secrets, "tokens.json"), `{"tokens":[],"legacy_prefix":"demo/legacy"}`)
	s := start(t, v, "ADMIN_TOKEN="+admin, "IPTV_SOURCE_URL="+srv.URL, "IPTV_MSD=media.example:8080", "IPTV_PLAYLIST_NAME=live.m3u")
	s.expect(t, 401, "POST", "/api/iptv/refresh", "")
	s.expect(t, 200, "GET", "/api/iptv/status", "", "X-Admin-Token", admin).check(t, "playlist_url", s.url+"/iptv/live.m3u")
	s.expect(t, 200, "POST", "/api/iptv/refresh", "", "X-Admin-Token", admin).check(t, "channel_count", 5)
	for _, path := range []string{"iptv/live.m3u", "iptv/playlist.m3u", "demo/legacy/share/file/live.m3u", "demo/legacy/api/file/live.m3u", "demo/legacy/download/file/live.m3u"} {
		r := s.expect(t, 200, "GET", "/"+path, "")
		if r.header.Get("Content-Type") != "audio/x-mpegurl; charset=utf-8" || r.header.Get("X-IPTV-Cache") != "hit" || r.header.Get("X-IPTV-Channels") != "5" || !strings.HasPrefix(r.body, "#EXTM3U\n\n#EXTINF:-1,CCTV-1\nhttp://media.example:8080/udp/") || !strings.Contains(r.body, "北京卫视4K HDR") {
			t.Error("playlist mismatch", path)
		}
	}
	s.expect(t, 403, "GET", "/wrong/share/file/live.m3u", "")
	s.expect(t, 404, "GET", "/iptv/other.m3u", "")
	fail.Store(true)
	if s.expect(t, 200, "GET", "/iptv/live.m3u?refresh=1", "").header.Get("X-IPTV-Cache") != "stale_fallback" {
		t.Error("stale fallback")
	}
	disabled := start(t, seed(t), "IPTV_SOURCE_URL="+srv.URL)
	disabled.expect(t, 404, "GET", "/iptv/playlist.m3u", "")
	disabled.expect(t, 404, "POST", "/api/iptv/refresh", "")
}

func TestCT07RuntimeReconnect(t *testing.T) {
	connected := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connections" {
			w.WriteHeader(404)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		connected <- r.Header.Get("Authorization")
		<-conn.CloseRead(r.Context()).Done()
	}))
	t.Cleanup(server.Close)
	s := start(t, seed(t), "TRAFFIC_COLLECTOR_ENABLED=1")
	await := func() {
		t.Helper()
		select {
		case header := <-connected:
			if header != "Bearer fixture-clash" {
				t.Fatal("collector authorization")
			}
		case <-time.After(4 * time.Second):
			t.Fatal("reconnect timed out")
		}
	}
	call(t, s, "PUT", "settings/runtime", object{"gateway_api_url": server.URL, "gateway_api_secret": "fixture-clash"})
	await()
	call(t, s, "POST", "setup/complete", object{"deployment_mode": "pbr_router"})
	await()
}
