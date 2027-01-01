package gateway

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func HACLI(command string, args []string, out, stderr io.Writer) int {
	cfg := LoadConfig()
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Bool("json", false, "JSON output")
	if command == "ha-status" {
		socket := fs.String("ctl-socket", "", "gateway control socket")
		base := fs.String("ctl-url", "", "gateway control URL")
		if fs.Parse(args) != nil || fs.NArg() != 0 || *base != "" && *socket != "" {
			return 2
		}
		if *base == "" && *socket == "" {
			*socket = cfg.SocketPath
		}
		transport := &http.Transport{}
		if *socket != "" {
			*base = "http://gateway.local"
			transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", *socket)
			}
		}
		req, e := http.NewRequest("GET", strings.TrimSuffix(*base, "/")+"/v1/ha/status", nil)
		if e != nil {
			return 2
		}
		req.Header.Set("Authorization", "Bearer "+cfg.Token)
		client := http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, e := client.Do(req)
		if e != nil {
			fmt.Fprintln(stderr, "无法连接网关控制接口")
			return 1
		}
		defer resp.Body.Close()
		var status HAStatus
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&status) != nil {
			fmt.Fprintln(stderr, "读取高可用状态失败，请检查控制令牌")
			return 1
		}
		json.NewEncoder(out).Encode(status)
		return 0
	}
	c, e := loadHA(haPath(cfg))
	if e != nil {
		fmt.Fprintln(stderr, e)
		return 1
	}
	var bindings []VIPBinding
	var witnesses []string
	fs.Func("vip", "IPv4 CIDR@interface", func(s string) error {
		cidr, name, ok := strings.Cut(s, "@")
		if !ok {
			return fmt.Errorf("需要 CIDR@网卡名")
		}
		role := "lan"
		if len(bindings) > 0 {
			role = "transit"
		}
		bindings = append(bindings, VIPBinding{name, cidr, role})
		return nil
	})
	fs.Func("witness", "witness IP", func(s string) error { witnesses = append(witnesses, s); return nil })
	fs.StringVar(&c.PeerAddr, "peer", c.PeerAddr, "host:port")
	fs.StringVar(&cfg.NetworkMode, "network-mode", cfg.NetworkMode, "pbr_return or side_router")
	if fs.Parse(args) != nil || fs.NArg() != 0 || cfg.NetworkMode != "side_router" && cfg.NetworkMode != "pbr_return" {
		return 2
	}
	if bindings != nil {
		c.VIPBindings = bindings
	}
	if witnesses != nil {
		c.WitnessIPs = witnesses
	}
	if len(c.VIPBindings) > 0 {
		if e = c.ValidateGroup(); e != nil {
			fmt.Fprintln(stderr, e)
			return 2
		}
	}
	d := newBuiltinDNS(cfg.DNS)
	d.running.Store(wildcard53("udp") && wildcard53("tcp"))
	r := haPreflight(context.Background(), c, cfg.NetworkMode, d, vipBinder{}, arpAnnouncer{}, HAStatus{})
	json.NewEncoder(out).Encode(r)
	if !r.OK {
		return 1
	}
	return 0
}
func wildcard53(proto string) bool {
	for _, suffix := range []string{"", "6"} {
		b, _ := os.ReadFile("/proc/net/" + proto + suffix)
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) > 3 && strings.TrimLeft(f[1], "0") == ":0035" && (proto != "tcp" || f[3] == "0A") {
				return true
			}
		}
	}
	return false
}
