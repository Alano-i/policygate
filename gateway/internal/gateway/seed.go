package gateway

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Only advertise gateway-local regular files. Panel cache paths are not
// necessarily mounted in the network namespace that runs sing-box.
func rulesetSeeds(dir string) map[string]string {
	if !filepath.IsAbs(dir) {
		return nil
	}
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		return nil
	}
	entries, _ := os.ReadDir(dir)
	seeds := map[string]string{}
	for _, e := range entries {
		tag, ok := strings.CutSuffix(e.Name(), ".srs")
		if !ok || tag == "" || len(tag) > 128 || !e.Type().IsRegular() {
			continue
		}
		if st, err := e.Info(); err == nil && st.Size() > 0 {
			seeds[tag] = filepath.Join(dir, e.Name())
		}
	}
	return seeds
}

func lanPrefix(cfg Config) string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	iface, err := net.InterfaceByName(resolveLANIface(ctx, cfg))
	if err != nil {
		return ""
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr().Is4() && p.Addr().IsPrivate() && p.Bits() > 0 {
			return p.Masked().String()
		}
	}
	return ""
}
