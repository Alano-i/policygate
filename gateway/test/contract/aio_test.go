package contract

import (
	"context"
	"debug/elf"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v: %s", args[0], err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func TestCT10AIOContainer(t *testing.T) {
	if os.Getenv("CT10_DOCKER") != "1" {
		t.Skip("set CT10_DOCKER=1 to build and exercise Docker images")
	}
	for _, target := range []struct {
		name string
		max  int
	}{{"panel", 35_000_000}, {"aio", 130_000_000}} {
		tag := "policygate:v2-" + target.name
		docker(t, "build", "--target", target.name, "-t", tag, "../../..")
		size, err := strconv.Atoi(docker(t, "image", "inspect", "-f", "{{.Size}}", tag))
		must(t, err)
		t.Logf("%s: %d bytes", tag, size)
		if size <= 0 || size >= target.max {
			t.Fatalf("%s must be below %d bytes", tag, target.max)
		}
	}

	network := docker(t, "network", "create", "policygate-ct10-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	t.Cleanup(func() { docker(t, "network", "rm", network) })
	// Serve an offline binary .srs fixture on the isolated bridge so sing-box loads a real remote rule-set.
	srsID := docker(t, "run", "-d", "--network", network, "--cap-drop=ALL", "--entrypoint", "sh", "policygate:v2-aio", "-ec", `
printf '{"version":1,"rules":[{"domain_suffix":["remote.fixture.test"]}]}\n' >/tmp/r.json
sing-box rule-set compile /tmp/r.json -o /tmp/r.srs
cat >/tmp/serve.sh <<'EOF'
#!/bin/sh
while IFS= read -r line; do
  [ -z "$(printf '%s' "$line" | tr -d '\r')" ] && break
done
len=$(wc -c < /tmp/r.srs | tr -d ' ')
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %s\r\nConnection: close\r\n\r\n' "$len"
cat /tmp/r.srs
EOF
chmod +x /tmp/serve.sh
exec nc -lk -s 0.0.0.0 -p 8080 -e /tmp/serve.sh`)
	t.Cleanup(func() { docker(t, "rm", "-fv", srsID) })
	srsIP := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", srsID)
	if srsIP == "" {
		t.Fatal("missing remote ruleset fixture IP")
	}
	id := docker(t, "run", "-d", "--network", network, "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
		"--cap-add=NET_BIND_SERVICE", "-p", "127.0.0.1::8080", "-p", "127.0.0.1::53/udp",
		"-e", "AUTO_WARMUP_RULESETS=0", "-e", "RULESET_AUTO_REFRESH=0",
		"-e", "SUB_AUTO_REFRESH=0", "-e", "TRAFFIC_COLLECTOR_ENABLED=0", "policygate:v2-aio")
	t.Cleanup(func() { docker(t, "rm", "-fv", id) })
	inspect := func(field string) string {
		return docker(t, "inspect", "-f", "{{.State."+field+"}}", id)
	}
	deadline := time.Now().Add(45 * time.Second)
	for inspect("Health.Status") != "healthy" {
		if time.Now().After(deadline) || inspect("Running") != "true" {
			t.Fatal("AIO failed to become healthy")
		}
		time.Sleep(500 * time.Millisecond)
	}
	run := func(args ...string) string {
		t.Helper()
		return docker(t, append([]string{"exec", id}, args...)...)
	}
	run("policygate", "healthcheck")
	if version, _, _ := strings.Cut(run("sing-box", "version"), "\n"); version != "sing-box version 1.14.9" {
		t.Fatalf("unexpected AIO version %q", version)
	}
	run("sh", "-ec", `for tool in python3 node git perl ssh openssl curl mihomo; do
		if command -v "$tool"; then echo "unexpected $tool" >&2; exit 1; fi
	done
	test ! -e /run/policygate/gateway-ctl.sock
	test ! -e /run/secrets/gateway-ctl/token
	test ! -e /secrets/gateway-ctl.token`)
	bin := filepath.Join(t.TempDir(), "policygate")
	docker(t, "cp", id+":/usr/local/bin/policygate", bin)
	f, err := elf.Open(bin)
	must(t, err)
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			t.Fatal("policygate must be static")
		}
	}

	// Exclude only this inspection shell. Retry for short-lived probes.
	processes := func(config string) string {
		t.Helper()
		for i := 0; i < 20; i++ {
			out := run("sh", "-ec", `for file in /proc/[0-9]*/stat; do
				read -r pid name state parent rest < "$file" || continue
				[ "$pid" = "$$" ] && continue
				printf '%s %s %s ' "$pid" "$parent" "$state"
				tr '\000' ' ' < "/proc/$pid/cmdline" || :
				echo
			done`)
			lines := strings.Split(out, "\n")
			if len(lines) == 2 {
				first, second := strings.Fields(lines[0]), strings.Fields(lines[1])
				if len(first) == 5 && first[0] == "1" && first[3] == "/usr/local/bin/policygate" && first[4] == "--role=aio" &&
					len(second) == 7 && second[1] == "1" && strings.Join(second[3:], " ") == "/usr/local/bin/sing-box run -c /var/lib/policygate-gateway/"+config {
					return second[0]
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("expected only policygate PID 1 and a sing-box child")
		return ""
	}
	before := processes(".bootstrap-none.json")
	s := &instance{url: "http://" + docker(t, "port", id, "8080/tcp")}
	spa := s.expect(t, 200, "GET", "/", "")
	if !strings.HasPrefix(spa.header.Get("Content-Type"), "text/html") || !strings.Contains(spa.body, `id="root"`) || !strings.Contains(spa.body, "/assets/") {
		t.Fatal("missing SPA entrypoint")
	}
	s.expect(t, 200, "GET", "/health", "").check(t, "status", "ok")
	gw := call(t, s, "GET", "status", nil)["gateway"].(object)
	check(t, gw, "control_endpoint", "in-process")
	check(t, gw, "control_token_configured", false)
	check(t, gw, "control_available", true)
	check(t, call(t, s, "GET", "features", nil), "gateway_driver", "native_agent")
	check(t, call(t, s, "GET", "dns/config", nil), "effective_provider", "builtin")

	// Configure the native listeners with one inline rule and one offline remote rule-set fixture.
	check(t, call(t, s, "PUT", "settings/gateway/overlay", object{"preset": "native_gateway"}), "exists", true)
	policyResp := call(t, s, "GET", "policy", nil)
	detourOpts, ok := policyResp["download_detour_options"].(object)
	if !ok {
		t.Fatalf("missing download_detour_options: %#v", policyResp["download_detour_options"])
	}
	groups, ok := detourOpts["groups"].([]any)
	if !ok || len(groups) == 0 {
		t.Fatalf("expected non-empty download_detour_options.groups, got %#v", detourOpts["groups"])
	}
	nodes, ok := detourOpts["nodes"].([]any)
	if !ok {
		t.Fatalf("expected valid download_detour_options.nodes, got %#v", detourOpts["nodes"])
	}
	for _, entry := range append(append([]any{}, groups...), nodes...) {
		if tag, ok := entry.(string); !ok || strings.TrimSpace(tag) == "" {
			t.Fatalf("invalid download_detour_options entry: %#v", entry)
		}
	}
	docker(t, "exec", srsID, "sh", "-ec", `i=0; while ! grep -q ':1F90 ' /proc/net/tcp 2>/dev/null; do i=$((i+1)); [ "$i" -lt 100 ] || exit 1; sleep 0.1; done`)
	policy := policyResp["policy"].(object)
	policy["routes"] = []object{
		{"tag": "fixture", "domain_suffix": []string{"fixture.test"}, "to": "DIRECT"},
		{"tag": "remote-fixture", "custom": object{"urls": object{
			"singbox": "http://" + srsIP + ":8080/r.srs",
			"clash":   "http://" + srsIP + ":8080/r.yaml",
			"surge":   "http://" + srsIP + ":8080/r.list",
		}}, "to": "DIRECT"},
	}
	// The hosts resolver makes the full :53 -> :1053 path deterministic offline.
	const forwarded = "forward.fixture.test"
	policy["dns"] = object{
		"servers": object{"local": object{"type": "hosts", "predefined": object{forwarded: "203.0.113.51"}}},
		"final":   "local",
	}
	check(t, call(t, s, "PUT", "policy", object{"policy": policy})["compile"].(object), "ok", true)
	resp := s.expect(t, 200, "POST", "/api/publish/apply", `{"check_remote":false,"check_router":true,"reload_gateway":true}`)
	_, line, found := strings.Cut(resp.body, "event: result\ndata: ")
	if !found {
		t.Fatal("missing publish result")
	}
	var published object
	must(t, json.Unmarshal([]byte(line), &published))
	for _, key := range []string{"passed", "applied", "gateway_reloaded"} {
		check(t, published, key, true)
	}
	after := processes("config.json")
	if before == after {
		t.Fatal("gateway child did not reload")
	}
	run("policygate", "healthcheck")
	var tokens struct{ Tokens []struct{ Token string } }
	must(t, json.Unmarshal([]byte(run("cat", "/secrets/tokens.json")), &tokens))
	if len(tokens.Tokens) != 1 || tokens.Tokens[0].Token == "" {
		t.Fatal("missing subscription token")
	}
	sub := s.expect(t, 200, "GET", "/sub?target=singbox", "", "Authorization", "Bearer "+tokens.Tokens[0].Token)
	var live object
	must(t, json.Unmarshal([]byte(run("cat", "/var/lib/policygate-gateway/config.json")), &live))
	if sub.header.Get("X-Policy-Commit") == "" || sub.header.Get("X-Policy-Commit") != published["short_sha"] ||
		!reflect.DeepEqual(sub.json(t), live) || len(live["inbounds"].([]any)) != 3 {
		t.Fatal("subscription differs from applied generation")
	}
	rsStatus := call(t, s, "GET", "rulesets/status", nil)
	gwRulesets, ok := rsStatus["gateway_rulesets"].(object)
	if !ok {
		t.Fatalf("missing gateway_rulesets: %#v", rsStatus)
	}
	check(t, gwRulesets, "available", true)
	check(t, gwRulesets, "source", "native_agent")
	if total, ok := gwRulesets["total_remote_rulesets"].(float64); !ok || total <= 0 {
		t.Fatalf("expected total_remote_rulesets > 0, got %#v", gwRulesets["total_remote_rulesets"])
	}

	const name, answer = "rewrite.fixture.test", "203.0.113.42"
	check(t, call(t, s, "POST", "dns/rewrites", object{"domain": name, "answer": answer}), "ok", true)
	addr := docker(t, "port", id, "53/udp")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", addr)
	}}
	for domain, want := range map[string]string{name: answer, forwarded: "203.0.113.51"} {
		ips, err := resolver.LookupIP(ctx, "ip4", domain+".")
		must(t, err)
		if len(ips) != 1 || ips[0].String() != want {
			t.Fatalf("unexpected DNS response for %s: %v", domain, ips)
		}
	}
	t.Logf("static ELF, SPA, two processes, in-process publish (child %s -> %s), live /sub, detour options, gateway rulesets, UDP DNS rewrite and forwarding verified", before, after)
	docker(t, "stop", "--signal=SIGTERM", "--timeout=30", id)
	if inspect("ExitCode") != "0" || inspect("OOMKilled") != "false" {
		t.Fatal("unclean shutdown")
	}
	t.Log("SIGTERM exit 0")
}
