package devices

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"policygate/gateway/internal/panel/fetchproxy"
)

const maxIconRedirects = 3

var (
	// Transport details are dropped on purpose: they may carry proxy credentials.
	errIconTransport = errors.New("icon upstream unreachable")
	errIconTooLarge  = errors.New("icon upstream response too large")
	errIconBlocked   = errors.New("icon upstream address not allowed")
)

// allowedIconHosts are the only public CDN hosts icons may be fetched from,
// both for the initial request and for every redirect hop.
var allowedIconHosts = map[string]bool{
	"static.ui.com":                 true,
	"cdn.jsdelivr.net":              true,
	"raw.githubusercontent.com":     true,
	"objects.githubusercontent.com": true,
}

func isAllowedIconURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Port() != "" && u.Port() != "443" {
		return false
	}
	return allowedIconHosts[strings.ToLower(u.Hostname())]
}

func isPublicIconIP(addr netip.Addr) bool {
	return fetchproxy.Allowed(addr, nil)
}

// iconHostTransport refuses any request that leaves the fixed host list.
type iconHostTransport struct{ base *http.Transport }

func (t iconHostTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !isAllowedIconURL(r.URL) {
		return nil, errIconBlocked
	}
	return t.base.RoundTrip(r)
}

func iconHostClient(timeout time.Duration, base *http.Transport) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: iconHostTransport{base},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > maxIconRedirects || !isAllowedIconURL(r.URL) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// dialPublic resolves the host itself and only connects to public addresses,
// so DNS answers cannot steer a direct fetch into the local network.
func dialPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	lastErr := errIconBlocked
	for _, ip := range ips {
		if !isPublicIconIP(ip) {
			continue
		}
		conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func newSafePublicClient(timeout time.Duration) *http.Client {
	return iconHostClient(timeout, &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext:            dialPublic,
	})
}

func validIconProxy(via string) bool {
	u, err := url.Parse(via)
	if err != nil || u.Hostname() == "" {
		return false
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return true
	}
	return false
}

// newProxyIconClient tunnels through the operator-configured fetch proxy, which
// resolves the host. The fixed host list and TLS verification still apply.
func newProxyIconClient(via string, timeout time.Duration, tlsConfig *tls.Config) *http.Client {
	return iconHostClient(timeout, &http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        tlsConfig,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return fetchproxy.Dial(ctx, addr, via)
		},
	})
}

// iconFetcher prefers the fetch proxy when one is configured and retries a
// transport failure once directly. An HTTP status always comes from the
// TLS-authenticated origin, so it is never retried.
type iconFetcher struct {
	direct    *http.Client
	timeout   time.Duration
	proxyFunc func() string
	proxyTLS  *tls.Config // tests only
}

func (f *iconFetcher) get(ctx context.Context, target, accept string, limit int64) ([]byte, int, error) {
	if f.proxyFunc != nil {
		if via := strings.TrimSpace(f.proxyFunc()); validIconProxy(via) {
			data, status, err := readIconUpstream(ctx, newProxyIconClient(via, f.timeout, f.proxyTLS), target, accept, limit)
			if !errors.Is(err, errIconTransport) || ctx.Err() != nil {
				return data, status, err
			}
		}
	}
	return readIconUpstream(ctx, f.direct, target, accept, limit)
}

func readIconUpstream(ctx context.Context, client *http.Client, target, accept string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, errIconBlocked
	}
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errIconBlocked) {
			return nil, 0, errIconBlocked
		}
		return nil, 0, errIconTransport
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, errIconTransport
	}
	if int64(len(data)) > limit {
		return nil, resp.StatusCode, errIconTooLarge
	}
	return data, resp.StatusCode, nil
}
