package routetrace

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNextTraceExplicitPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexttrace")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho v1.7.7\n"), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(path))
	t.Setenv("NEXTTRACE_BIN", path+".missing")
	if NewRunner().Info.Available {
		t.Fatal("explicit path must not fall back to PATH")
	}
	t.Setenv("NEXTTRACE_BIN", path)
	if got := NewRunner(); !got.Info.Available || got.binary != path || got.Info.Version != "v1.7.7" {
		t.Fatalf("unexpected runner: %+v", got)
	}
}

func TestNextTrace177(t *testing.T) {
	// Official linux/arm64 tiny binary in a --network none container, loopback
	// only, --traceroute --json -M -C -g cn -m 2 -q 2 --fwmark 0x200.
	raw, err := os.ReadFile("testdata/nexttrace-v1.7.7.json")
	if err != nil {
		t.Fatal(err)
	}
	r, missingGeo, err := parse(raw, netip.MustParseAddr("127.0.0.1"))
	if err != nil || !r.Reached || missingGeo || len(r.Hops) != 1 || r.Hops[0].RTTMs != 0.068792 || r.Hops[0].Hostname != "localhost" || r.Hops[0].Lat != nil || r.Hops[0].Lng != nil {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestNextTrace177Offline(t *testing.T) {
	// Official binary with an address assigned to lo in a --network none
	// container. The command exits 0 despite the failed API lookup.
	raw, err := os.ReadFile("testdata/nexttrace-v1.7.7-timeout.json")
	if err != nil {
		t.Fatal(err)
	}
	result, missingGeo, err := parse(raw, netip.MustParseAddr("1.1.1.1"))
	if err != nil || !result.Reached || !missingGeo || result.Hops[0].Country != "" || result.Hops[0].Lat != nil || result.Hops[0].Lng != nil {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestSamples(t *testing.T) {
	raw := `{"Hops":[
 [{"Success":false,"TTL":1,"Address":null,"Error":{},"Geo":null}],
 [{"Success":true,"TTL":2,"Address":{"IP":"59.43.0.1"},"RTT":3000000},
  {"Success":true,"TTL":2,"Address":{"IP":"59.43.0.2"},"RTT":1500000,"Hostname":"edge.example.org"},
  {"Success":true,"TTL":2,"Address":{"IP":"59.43.0.2"},"RTT":2000000,"Geo":{"asnumber":"AS4809","isp":"电信","owner":"网络","country":"中国","prov":"广东","city":"广州"}}],
 [{"Success":true,"TTL":3,"Address":{"IP":"1.1.1.1"},"RTT":1000000,"Geo":{"asnumber":"2914"}},
  {"Success":true,"TTL":3,"Address":{"IP":"8.8.8.8"},"RTT":18000000,"Geo":{"asnumber":"58453"}}]
 ]}`
	dest := netip.MustParseAddr("8.8.8.8")
	r, missingGeo, err := parse([]byte(raw), dest)
	if err != nil || missingGeo || !r.Reached || len(r.Hops) != 3 || r.Hops[0].IP != "" || r.Hops[2].IP != "8.8.8.8" || strings.Join(r.BackboneTags, ",") != "电信 CN2 GIA,NTT,移动 CMI" {
		t.Fatalf("%+v %v", r, err)
	}
	h := r.Hops[1]
	if h.Hostname != "edge.example.org" || h.ASN != "4809" || h.RTTMs != 1.5 || h.Country+h.Province+h.City+h.ISP+h.Owner != "中国广东广州电信网络" {
		t.Fatal(h)
	}
	for _, s := range []string{"", "invalid", `{"Hops":[]}`, `{"Hops":[{}]}`} {
		if _, _, e := parse([]byte(s), dest); e == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestTarget(t *testing.T) {
	q := DefaultRequest()
	ctx := context.Background()
	for _, target := range []string{
		"", "-T", "a;id", "a b", "example.org\n", "a..org", "a-.com", "localhost", "X.local.", "a.LOCALHOST",
		"a/b", "_x.test", strings.Repeat("a", 64) + ".org", strings.Repeat("a.", 127) + "b",
		"127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "0.1.2.3", "169.254.169.254", "10.0.0.1",
		"172.16.0.0", "192.168.0.0", "100.64.0.1", "224.1.1.1", "255.255.255.255", "::", "::1",
		"fd00::1", "fe80::1%lo", "ff02::1", "2001:db8::1", "198.18.0.1", "127.1", "[::1]",
	} {
		q.Target = target
		if _, err := q.resolve(ctx, nil); err != ErrInvalid {
			t.Errorf("accepted %q", q.Target)
		}
	}
	q.Target = "edge.example.org"
	calls := 0
	lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
		calls++
		if host != q.Target {
			t.Error(host)
		}
		if network == "ip6" {
			return []netip.Addr{netip.MustParseAddr("2606:4700:4700::1111")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}, nil
	}
	if _, err := q.resolve(ctx, lookup); err != ErrInvalid {
		t.Fatal("allowed private DNS result")
	}
	q.IPVersion = "6"
	if ip, err := q.resolve(ctx, lookup); err != nil || !ip.Is6() || calls != 2 {
		t.Fatalf("%s %v", ip, err)
	}
	q.Target = "8.8.8.8"
	if _, err := q.resolve(ctx, nil); err == nil {
		t.Fatal("wrong family")
	}
	for _, data := range []string{`{"protocol":"-T"}`, `{"port":0}`, `{"port":65536}`, `{"max_hops":0}`, `{"max_hops":31}`, `{"queries":0}`, `{"queries":4}`, `{"ip_version":"5"}`} {
		v := DefaultRequest()
		v.Target = "example.org"
		if json.Unmarshal([]byte(data), &v) != nil || v.valid() {
			t.Error(data)
		}
	}
}

func TestTraceCommand(t *testing.T) {
	for _, mode := range []string{"online", "limited", "empty", "disabled", "separator", "stdout", "stars", "private"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "nexttrace")
			script := `#!/bin/sh
case "$*" in *--version*) echo "NextTrace v1.7.7"; exit 0;; esac
echo "$*" >> "$0.args"
test -z "$ADMIN_TOKEN" || exit 1
case "` + mode + `:$*" in
 stdout:*" -- "*) printf 'unknown arguments 8.8.8.8\nusage: nexttrace ...\n'; exit 0;;
 stars:*) echo '{"Hops":[[{"Success":false}]]}'; exit 0;;
 private:*) echo '{"Hops":[[{"Success":true,"Address":{"IP":"10.0.0.1"}}]]}'; exit 0;;
 separator:*" -- "*) printf 'unknown arguments 8.8.8.8\nusage: nexttrace-tiny ...\n' >&2; exit 2;;
 empty:*disable-geoip*) exec sleep 3;;
 *disable-geoip*) ;;
 limited:*) echo "429" >&2; exit 1;;
 empty:*) echo '{"Hops":[[{"Success":true,"Address":{"IP":"8.8.8.8"},"Geo":{}}]]}'; exit 0;;
esac
echo '{"Hops":[[{"Success":true,"Address":{"IP":"8.8.8.8"},"TTL":1,"RTT":1250000,"Geo":{"asnumber":"4134"}}]]}'
`
			if err := os.WriteFile(path, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", dir)
			t.Setenv("ADMIN_TOKEN", "secret-fixture")
			r := NewRunner()
			q := DefaultRequest()
			q.Target = "8.8.8.8"
			q.Protocol = "tcp"
			q.IPVersion = "4"
			q.DisableGeoIP = mode == "disabled"
			// An unnecessary offline pass for "empty" would exhaust this deadline.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result, err := r.Run(ctx, q)
			fallback := mode == "limited" || mode == "empty"
			if err != nil || result.Reached != (mode != "stars" && mode != "private") || result.GeoDegraded != fallback || r.Info.Version != "v1.7.7" {
				t.Fatalf("%+v %v", result, err)
			}
			raw, err := os.ReadFile(path + ".args")
			if err != nil {
				t.Fatal(err)
			}
			args := string(raw)
			if strings.Contains(args, "--fwmark 0x200") != (runtime.GOOS == "linux") || !strings.Contains(args, "-T -p 443 -4") || !strings.Contains(args, "-m 24 -q 2") || strings.Count(args, "-- 8.8.8.8\n") < 1 {
				t.Error(args)
			}
			calls := 1
			if mode == "limited" || mode == "separator" || mode == "stdout" {
				calls++
			}
			if strings.Contains(args, "-d disable-geoip") != (mode == "limited" || q.DisableGeoIP) || strings.Count(args, "\n") != calls {
				t.Error(args)
			}
		})
	}
	q := DefaultRequest()
	dest := netip.MustParseAddr("1.1.1.1")
	args := strings.Join(q.args(dest, false, true), " ")
	if !strings.Contains(args, " -M ") || !strings.Contains(args, "--fwmark 0x200 -- 1.1.1.1") || strings.Contains(args, "-p ") {
		t.Error(args)
	}
	q.Protocol = "udp"
	q.Port = 53
	if !strings.Contains(strings.Join(q.args(dest, true, true), " "), "-U -p 53") {
		t.Fatal("UDP port missing")
	}
}

func TestCN2Path(t *testing.T) {
	for _, tc := range []struct{ hops, want string }{
		{`[{"Success":true,"Address":{"IP":"59.43.0.1"}}]`, "电信 CN2 GIA"},
		{`[{"Success":true,"Address":{"IP":"202.97.0.1"}}],[{"Success":true,"Address":{"IP":"59.43.0.1"}}]`, "电信 CN2 GT"},
		{`[{"Success":true,"Address":{"IP":"1.1.1.1"},"Geo":{"asnumber":"AS4809"}}],[{"Success":true,"Address":{"IP":"8.8.8.8"},"Geo":{"asnumber":"4134"}}]`, "电信 CN2 GT"},
	} {
		r, _, err := parse([]byte(`{"Hops":[`+tc.hops+`]}`), netip.MustParseAddr("8.8.8.8"))
		if err != nil || strings.Join(r.BackboneTags, ",") != tc.want {
			t.Errorf("%v %v", r.BackboneTags, err)
		}
	}
}

func TestHopCoordinates(t *testing.T) {
	raw := `{"Hops":[
 [{"Success":true,"TTL":1,"Address":{"IP":"198.51.100.1"},"RTT":1000000,"Geo":{"country":"中国","city":"上海","lat":31.2304,"lng":121.4737}}],
 [{"Success":true,"TTL":2,"Address":{"IP":"198.51.100.2"},"RTT":2000000,"Geo":{"country":"美国","city":"洛杉矶","lat":34.0522,"lng":-118.2437}}],
 [{"Success":true,"TTL":3,"Address":{"IP":"198.51.100.3"},"RTT":3000000,"Geo":{"country":"英国","city":"伦敦","lat":51.5074,"lng":0}}],
 [{"Success":true,"TTL":4,"Address":{"IP":"198.51.100.4"},"RTT":4000000,"Geo":{"country":"私网","lat":0,"lng":0}}],
 [{"Success":true,"TTL":5,"Address":{"IP":"198.51.100.5"},"RTT":5000000,"Geo":{"country":"越界纬","lat":91,"lng":120}}],
 [{"Success":true,"TTL":6,"Address":{"IP":"198.51.100.6"},"RTT":6000000,"Geo":{"country":"越界经","lat":30,"lng":-181}}],
 [{"Success":true,"TTL":7,"Address":{"IP":"198.51.100.7"},"RTT":7000000,"Geo":{"country":"缺经度","lat":35.6762}}],
 [{"Success":true,"TTL":8,"Address":{"IP":"198.51.100.8"},"RTT":8000000,"Geo":{"country":"网络故障","lat":31.23,"lng":121.47,"source":"timeout"}}],
 [{"Success":true,"TTL":9,"Address":{"IP":"198.51.100.9"},"RTT":9000000,"Geo":null}]
 ]}`
	r, _, err := parse([]byte(raw), netip.MustParseAddr("198.51.100.9"))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Hops) != 9 {
		t.Fatalf("got %d hops", len(r.Hops))
	}
	wantValid := map[int][2]float64{
		0: {31.2304, 121.4737},
		1: {34.0522, -118.2437},
		2: {51.5074, 0},
	}
	for i, h := range r.Hops {
		encoded, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(encoded, &m); err != nil {
			t.Fatal(err)
		}
		if want, ok := wantValid[i]; ok {
			if h.Lat == nil || h.Lng == nil || *h.Lat != want[0] || *h.Lng != want[1] {
				t.Errorf("hop %d coords = (%v, %v), want %v", i+1, h.Lat, h.Lng, want)
			}
			if _, hasLat := m["lat"]; !hasLat {
				t.Errorf("hop %d missing lat in json: %s", i+1, encoded)
			}
			if _, hasLng := m["lng"]; !hasLng {
				t.Errorf("hop %d missing lng in json: %s", i+1, encoded)
			}
		} else {
			if h.Lat != nil || h.Lng != nil {
				t.Errorf("hop %d expected nil coords, got (%v, %v)", i+1, h.Lat, h.Lng)
			}
			if _, hasLat := m["lat"]; hasLat {
				t.Errorf("hop %d unexpectedly serialized lat: %s", i+1, encoded)
			}
			if _, hasLng := m["lng"]; hasLng {
				t.Errorf("hop %d unexpectedly serialized lng: %s", i+1, encoded)
			}
		}
	}

	nan, posInf, negInf, zero, valid := math.NaN(), math.Inf(1), math.Inf(-1), 0.0, 12.34
	for _, pair := range [][2]*float64{
		{&nan, &valid}, {&valid, &nan}, {&posInf, &valid}, {&valid, &negInf},
		{&zero, &zero}, {nil, &valid}, {&valid, nil},
	} {
		if _, _, ok := validCoords(pair[0], pair[1]); ok {
			t.Errorf("validCoords accepted invalid pair (%v, %v)", pair[0], pair[1])
		}
	}
}
