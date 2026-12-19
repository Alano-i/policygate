package exitprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/pkg/render"
)

func mockOrigin(t *testing.T) (Endpoints, *atomic.Int32) {
	t.Helper()
	hits := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("unexpected cookie")
		}
		switch r.URL.Path {
		case "/geo":
			fmt.Fprint(w, `{"ip":"203.0.113.1","country_code":"JP","city":"Tokyo","connection":{"asn":64500,"org":"Fixture"}}`)
		case "/catalog":
			w.WriteHeader(404)
		case "/video":
			fmt.Fprint(w, `{"gl":"JP"}`)
		case "/tiktok":
			fmt.Fprintln(w, `<script>{"region":"JP"}</script>`)
		case "/models":
			w.WriteHeader(401)
		case "/download":
			hits.Add(1)
			chunk := make([]byte, 64<<10)
			for i := 0; i < 170; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		default:
			fmt.Fprint(w, "ok")
		}
	}))
	t.Cleanup(server.Close)
	u := server.URL
	return Endpoints{Identity: [3]string{u + "/geo"}, Services: map[string][]string{
		"netflix": {u + "/catalog", u + "/original"},
		"youtube": {u + "/video"}, "disney": {u + "/"}, "tiktok": {u + "/tiktok"},
		"openai": {u + "/models", u + "/status"}, "google_ai": {u + "/"}, "anthropic": {u + "/models"},
	}, Download: u + "/download"}, hits
}

// Set PG_EXITPROBE_BIN to a local binary. All servers, node addresses and
// service fixtures are loopback-only. No public endpoint is contacted.
func TestRealChain(t *testing.T) {
	bin := os.Getenv("PG_EXITPROBE_BIN")
	if bin == "" {
		t.Skip("set PG_EXITPROBE_BIN for offline integration")
	}
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	e, hits := mockOrigin(t)
	var inbound, outbound []map[string]any
	for _, tag := range []string{"landing", "relay"} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		pass := "test-" + tag
		inbound = append(inbound, map[string]any{"type": "shadowsocks", "tag": tag, "listen": "127.0.0.1", "listen_port": port, "method": "aes-128-gcm", "password": pass})
		outbound = append(outbound, map[string]any{"type": "shadowsocks", "tag": tag, "server": "127.0.0.1", "server_port": port, "method": "aes-128-gcm", "password": pass})
	}
	outbound[0]["detour"] = "first-hop"
	outbound[1]["server"] = "localhost"
	outbound[1]["domain_strategy"] = "ipv4_only"
	version, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatal(err)
	}
	policy := map[string]any{"groups": []map[string]any{{"id": "first-hop", "children": []string{"relay"}}}}
	outbound, err = render.ExitOutbounds(policy, outbound, "landing", string(version))
	if err != nil || len(outbound) != 2 || outbound[0]["detour"] != "relay" {
		t.Fatalf("group resolution: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{"inbounds": inbound, "outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}}})
	path := filepath.Join(temp, "origin.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	var logs, runnerLog bytes.Buffer
	cmd := exec.Command(bin, "run", "-c", path)
	cmd.Stderr, cmd.Stdout = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Kill()
		cmd.Wait()
		for tag, destination := range map[string]string{
			"relay":   fmt.Sprint("127.0.0.1:", inbound[0]["listen_port"]),
			"landing": strings.TrimSuffix(strings.TrimPrefix(e.Identity[0], "http://"), "/geo"),
		} {
			if !strings.Contains(logs.String(), "["+tag+"]: inbound connection to "+destination) {
				t.Errorf("no %s traffic: %s", tag, logs.String())
			}
		}
		if strings.Contains(logs.String(), "WARN") || strings.Contains(runnerLog.String(), "WARN") || strings.Contains(runnerLog.String(), "FATAL") {
			t.Errorf("unexpected logs: %s %s", logs.String(), runnerLog.String())
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for {
		c, err := net.DialTimeout("tcp4", fmt.Sprint("127.0.0.1:", inbound[1]["listen_port"]), 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	runner := Runner{Binary: bin, Endpoints: &e, log: &runnerLog}
	single, err := runner.Run(ctx, Request{TargetTag: "relay", Outbounds: outbound[1:]})
	if err != nil || single.Speedtest != nil || len(single.Path) != 1 || hits.Load() != 0 {
		t.Fatalf("single-hop check failed or downloaded a speed sample: %v %s", err, runnerLog.String())
	}
	t.Logf("single: %s AS%d, %d services, downloads=%d", single.CountryCode, single.ASN, len(single.Services), hits.Load())
	result, err := runner.Run(ctx, Request{TargetTag: "landing", Outbounds: outbound, IncludeSpeedtest: true})
	if err != nil {
		t.Fatalf("%v: %s", err, runnerLog.String())
	}
	if result.IP != "203.0.113.1" || result.ASN != 64500 || result.City != "Tokyo" || result.CountryCode != "JP" || strings.Join(result.Path, ",") != "relay,landing" ||
		len(result.Services) != 7 || result.Services[0].Status != "limited" || result.Services[1].Region != "JP" || result.Services[3].Region != "JP" || result.Services[3].Status != "available" || result.Services[4].Status != "available" ||
		result.Speedtest == nil || result.Speedtest.Bytes != 10<<20 || result.Speedtest.Mbps <= 0 || hits.Load() != 1 {
		t.Fatalf("unexpected result %+v", result)
	}
	if files, _ := filepath.Glob(filepath.Join(temp, "pg-exitprobe-*")); len(files) > 0 {
		t.Fatal("leftover config")
	}
	t.Logf("relay to landing: %s AS%d, %d services, %+v", result.CountryCode, result.ASN, len(result.Services), result.Speedtest)
}
