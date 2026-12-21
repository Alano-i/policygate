package gateway

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestDefaultGatewayFromProcRoute(t *testing.T) {
	routes := `Iface Destination Gateway Flags RefCnt Use Metric Mask
bad 00000000 zzzzzzzz 0003 0 0 0 00000000
down 00000000 0101A8C0 0002 0 0 0 00000000
local 00000000 0101A8C0 0001 0 0 0 00000000
other 00000001 0101A8C0 0003 0 0 0 00000000
eth0 00000000 0101A8C0 0003 0 0 100 00000000
eth1 00000000 FE01A8C0 0003 0 0 9 00000000
eth2 00000000 0101A8C0 0003 0 0 11 00000000`
	for _, tc := range []struct{ raw, iface, gw string }{{routes, "eth1", "192.168.1.254"}, {"garbage", "", ""}, {routes + "\nwan 00000000 08080808 0003 0 0 1 00000000", "wan", ""}} {
		if i, g := parseDefaultGatewayFromProcRoute(strings.NewReader(tc.raw)); i != tc.iface || g != tc.gw {
			t.Errorf("got %q %q", i, g)
		}
	}
}

func TestLANDefaultRoute(t *testing.T) {
	for _, iface := range []string{"", "eth1", "eth2"} {
		n := NetworkTopology{LANIface: iface}
		n.applyDefaultRoute("eth1", "192.168.1.1")
		if iface == "eth2" {
			if n.LANIface != iface || n.LANGatewayIP != "" {
				t.Fatal(n)
			}
		} else if n.LANIface != "eth1" || n.LANGatewayIP != "192.168.1.1" {
			t.Fatal(n)
		}
	}
}

func TestNetworkTopology(t *testing.T) {
	t.Setenv("GATEWAY_LAN_IP", "192.168.1.8")
	t.Setenv("GATEWAY_LAN_SUBNET", "192.168.1.0/25")
	t.Setenv("GATEWAY_PBR_GW", "172.28.10.5")
	cfg := Config{LANIface: "missing-test", TransitIface: "missing-test.90", NetworkMode: "pbr_return"}
	n := networkTopology(cfg)
	if n.LANIP != "192.168.1.8" || n.LANSubnet != "192.168.1.0/25" || n.TransitSubnet != "172.28.10.0/24" || n.PBRGW != "172.28.10.5" {
		t.Fatal(n)
	}
	t.Setenv("GATEWAY_PBR_GW", "8.8.8.8")
	if n := networkTopology(cfg); n.PBRGW != "" || n.TransitSubnet != "" {
		t.Fatal(n)
	}
}

func TestAutoTransitInterface(t *testing.T) {
	t.Setenv("GATEWAY_PBR_GW", "172.28.90.254")
	lan := interfacePrefix{"eth0", netip.MustParsePrefix("172.28.90.1/24")}
	transit := interfacePrefix{"eth1", netip.MustParsePrefix("172.28.90.200/26")}
	for _, tc := range []struct {
		name, setting     string
		candidates        []interfacePrefix
		iface, ip, subnet string
	}{
		{"auto", "auto", []interfacePrefix{{"eth2", netip.MustParsePrefix("172.28.90.2/24")}}, "eth2", "172.28.90.2", "172.28.90.0/24"},
		{"prefer dedicated", "", []interfacePrefix{lan, transit}, "eth1", "172.28.90.200", "172.28.90.192/26"},
		{"single arm", "auto", []interfacePrefix{lan}, "eth0", "172.28.90.1", "172.28.90.0/24"},
		{"no match", "auto", []interfacePrefix{
			{"eth1", netip.MustParsePrefix("172.28.90.2/26")},
			{"eth2", netip.MustParsePrefix("10.0.0.1/0")},
			{"eth3", netip.MustParsePrefix("172.28.10.1/24")},
		}, "", "", "172.28.90.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GATEWAY_TRANSIT_IFACE", tc.setting)
			n := NetworkTopology{LANIface: "eth0", TransitIface: LoadConfig().TransitIface}
			n.resolveTransit(func() []interfacePrefix { return tc.candidates })
			if n.PBRGW != "172.28.90.254" || n.TransitIface != tc.iface || n.TransitIP != tc.ip || n.TransitSubnet != tc.subnet {
				t.Fatalf("unexpected transit topology: %+v", n)
			}
		})
	}
}

func TestTopologyStatusRoute(t *testing.T) {
	t.Setenv("GATEWAY_LAN_IP", "192.168.1.8")
	cfg := Config{NetworkMode: "side_router", LANIface: "eth1"}
	srv := NewServer(cfg, NewSupervisor(cfg, nil, nil), nil, nil, "test")
	for _, path := range []string{"/v1/status", "/v1/info"} {
		w := httptest.NewRecorder()
		srv.DispatchLocal(w, httptest.NewRequest("GET", path, nil))
		var body struct {
			Network NetworkTopology `json:"network_topology"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Network.LANIP != "192.168.1.8" || body.Network.LANIface != "eth1" {
			t.Fatal(path, w.Code, body)
		}
	}
}
