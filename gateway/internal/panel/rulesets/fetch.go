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
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/pkg/render"
)

const geositeURL = "https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download/geosite.dat"

// Fetcher binds all requests in a refresh or probe to one settings snapshot.
// Transport errors are deliberately discarded at this boundary.
type Fetcher struct {
	prefix string
	proxy  *http.Transport
	local  string // host:port only
	mirror string // policy mirror for existence probes only
}

func NewFetcher(state *api.State) Fetcher {
	policy, _, err := state.Policy()
	if err != nil {
		policy = nil
	}
	return ForPolicy(state, policy)
}

// ForPolicy uses the exact policy being checked, including rollback jobs.
func ForPolicy(state *api.State, policy api.M) Fetcher {
	f := Fetcher{prefix: state.Config.GithubProxyPrefix}
	rt := state.Runtime()
	if via := rt.SubFetchProxy; via != "" {
		f.proxy = &http.Transport{
			DisableKeepAlives: true, MaxResponseHeaderBytes: 1 << 20,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				return fetchproxy.Dial(ctx, addr, via)
			},
		}
		return f
	}
	settings := api.Obj(policy["settings"])
	switch api.S(settings, "ruleset_download_detour") {
	case "", "DIRECT", direct, "🎯 全球直连":
		return f
	}
	if prefix := api.S(settings, "gh_proxy"); gwdriver.ValidURL(prefix) {
		f.mirror = strings.TrimRight(prefix, "/") + "/"
	}
	if localGateway(state.Config.Embedded, rt) {
		if u := localFetchProxy(state.Config.Embedded, rt, gatewayInbounds(state)); u != nil {
			f.local = u.Host
			f.proxy = &http.Transport{
				Proxy:                  http.ProxyURL(u),
				DialContext:            (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 1 << 20,
			}
		}
	}
	return f
}

// ProbeRoute flags can be combined to describe a whole batch.
type ProbeRoute uint8

const (
	ProbeLocal ProbeRoute = 1 << iota
	ProbeMirror
	ProbeDirectFallback
)

// Probe retries only a transport failure. A CONNECT refusal has no origin
// HTTP status. Invalid or cancelled requests must never trigger a fallback.
func (f Fetcher) Probe(ctx context.Context, raw string) (int, ProbeRoute) {
	code := f.Head(ctx, raw)
	if code != 0 {
		if f.local != "" {
			return code, ProbeLocal
		}
		return code, 0
	}
	if ctx.Err() != nil || repositoryURL(raw) == nil {
		return 0, 0
	}
	if f.mirror != "" && render.GitHubRuleSource(raw) {
		_, code = request(ctx, http.MethodHead, f.mirror+raw, f.mirror, nil)
		return code, ProbeMirror
	}
	if f.local != "" {
		_, code = request(ctx, http.MethodHead, raw, "", nil)
		return code, ProbeDirectFallback
	}
	return 0, 0
}

func (f Fetcher) ProbeNotice(routes ProbeRoute) string {
	var parts []string
	if routes&ProbeLocal != 0 {
		parts = append(parts, "远端规则校验自动复用本机网关代理 "+f.local)
	}
	if routes&ProbeMirror != 0 {
		parts = append(parts, "官方源连接失败的规则集临时回退至 gh_proxy 镜像校验，渲染配置仍保留官方源走代理下载")
	}
	if routes&ProbeDirectFallback != 0 {
		parts = append(parts, "本机网关代理连接失败的规则集已回退直连校验")
	}
	return strings.Join(parts, "。")
}

// Head only probes fixed repository paths. Never follow redirects for probes.
func (f Fetcher) Head(ctx context.Context, raw string) int {
	_, code, _ := f.fetch(ctx, http.MethodHead, raw, nil)
	return code
}

func repositoryURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || !redirectAllowed(u, "") || u.Port() != "" {
		return nil
	}
	return u
}

func (f Fetcher) fetch(ctx context.Context, method, raw string, valid func([]byte) bool) ([]byte, int, bool) {
	u := repositoryURL(raw)
	if u == nil {
		return nil, 0, false
	}
	if f.proxy != nil {
		b, code := request(ctx, method, raw, "", f.proxy)
		if code == http.StatusOK && (valid == nil || valid(b)) {
			return b, code, true
		}
		// Any HTTP response came from the TLS-authenticated origin.
		// Probe owns the fallback for automatic HEAD requests.
		if code != 0 || ctx.Err() != nil || f.local != "" && method == http.MethodHead {
			return nil, code, false
		}
	}
	// Without an explicit fetch proxy, preserve the original behavior:
	// only geosite.dat uses the configured GitHub mirror.
	if f.prefix != "" && (raw == geositeURL || f.proxy != nil && f.local == "") {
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
