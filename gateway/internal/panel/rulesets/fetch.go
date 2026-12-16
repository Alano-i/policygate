package rulesets

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
)

const geositeURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat"

// Fetcher binds all requests in a refresh or probe to one settings snapshot.
// Transport errors are deliberately discarded at this boundary.
type Fetcher struct {
	prefix string
	proxy  *http.Transport
}

func NewFetcher(state *api.State) Fetcher {
	f := Fetcher{prefix: state.Config.GithubProxyPrefix}
	if via := state.Runtime().SubFetchProxy; via != "" {
		f.proxy = &http.Transport{
			DisableKeepAlives: true, MaxResponseHeaderBytes: 1 << 20,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				return fetchproxy.Dial(ctx, addr, via)
			},
		}
	}
	return f
}

// Head only probes fixed repository paths. Never follow redirects for probes.
func (f Fetcher) Head(ctx context.Context, raw string) int {
	_, code, _ := f.fetch(ctx, http.MethodHead, raw, nil)
	return code
}

func (f Fetcher) fetch(ctx context.Context, method, raw string, valid func([]byte) bool) ([]byte, int, bool) {
	u, err := url.Parse(raw)
	if err != nil || !redirectAllowed(u, "") || u.Port() != "" {
		return nil, 0, false
	}
	if f.proxy != nil {
		b, code := request(ctx, method, raw, "", f.proxy)
		if code == http.StatusOK && (valid == nil || valid(b)) {
			return b, code, true
		}
		// A failed tunnel has no HTTP status. A 404 here is from the
		// TLS-authenticated origin, so retrying cannot find a missing file.
		if code == http.StatusNotFound {
			return nil, code, false
		}
	}
	// Without an explicit fetch proxy, preserve the original behavior:
	// only geosite.dat uses the configured GitHub mirror.
	if f.prefix != "" && (raw == geositeURL || f.proxy != nil) {
		mirror := strings.TrimRight(f.prefix, "/") + "/" + raw
		b, code := request(ctx, method, mirror, f.prefix, nil)
		// Some mirrors support release downloads but not the catalog API.
		if u.Hostname() != "api.github.com" || code == http.StatusOK && (valid == nil || valid(b)) {
			return b, code, false
		}
	}
	b, code := request(ctx, method, raw, f.prefix, nil)
	return b, code, false
}

func request(ctx context.Context, method, raw, prefix string, transport http.RoundTripper) ([]byte, int) {
	c := http.Client{Timeout: 20 * time.Second, Transport: transport, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if method == http.MethodHead {
			return http.ErrUseLastResponse
		}
		if len(via) > 4 || !redirectAllowed(r.URL, prefix) {
			return errors.New("redirect denied")
		}
		return nil
	}}
	if method == http.MethodHead {
		c.Timeout = 10 * time.Second
	}
	req, e := http.NewRequestWithContext(ctx, method, raw, nil)
	if e != nil {
		return nil, 0
	}
	resp, e := c.Do(req)
	if e != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || method == http.MethodHead {
		return nil, resp.StatusCode
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 64<<20+1))
	if e != nil || len(b) > 64<<20 {
		return nil, 0
	}
	return b, 200
}
