// Package gwdriver binds each operation to an immutable settings snapshot.
package gwdriver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"policygate/gateway/internal/exitprobe"
	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/routetrace"
)

type GatewayValidator interface {
	Validate(context.Context, []byte) error
}

type GatewayController interface {
	GatewayValidator
	Apply(context.Context, string, []byte) error
	Call(context.Context, string, string, api.M) (api.M, error)
	Metadata() api.M
}

// FallbackApplier is an optional extension implemented by drivers that support
// passing a sing-box fallback specification alongside /v1/apply.
type FallbackApplier interface {
	ApplyWithFallback(context.Context, string, []byte, *fallbackspec.Spec) error
}

type Manager struct {
	*api.State
	Local    *gateway.Server
	logs     failoverCache
	Status   PoolStatusCache
	Holder   func() string
	HAMember func(string) bool
	OnInfo   func(GatewayEntry, api.M)
	Reapply  func(context.Context, GatewayEntry) error
	SyncDNS  func(context.Context, GatewayEntry) error
	Changed  func()
	tokens   joinTokens
}

type NativeAgentDriver struct{ Runtime config.Runtime }
type InProcessDriver struct {
	Runtime config.Runtime
	Core    *gateway.Server
}

var ErrUnavailable = errors.New("gateway unavailable")
var ErrInvalid = errors.New("invalid gateway request")

func (m *Manager) Current() GatewayController {
	return m.Primary()
}

// ForCurrent resolves mounted credentials only for a saved settings snapshot.
func (m *Manager) ForCurrent(rt config.Runtime) GatewayController {
	if rt.GatewayCtlSocket != "" && (m.Local == nil || rt.GatewayCtlURL != "") {
		rt.GatewayCtlToken = m.Settings.EffectiveGatewayCtlToken(rt)
	}
	return m.For(rt)
}

func (m *Manager) For(rt config.Runtime) GatewayController {
	if rt.GatewayDriver == "legacy_ssh" {
		return &LegacySSHDriver{Runtime: rt, Root: m.SecretsDir, logs: &m.logs}
	}
	if m.Local != nil && rt.GatewayCtlURL == "" {
		return &InProcessDriver{rt, m.Local}
	}
	return &NativeAgentDriver{rt}
}

func metadata(v config.Runtime, uds, local bool) api.M {
	ssh := v.GatewayDriver == "legacy_ssh"
	enabled := v.DeploymentMode != "client_only"
	available := enabled && (ssh && v.RouterSSH != "" || !ssh && (local || uds || v.GatewayCtlURL != ""))
	endpoint := v.GatewayCtlURL
	if uds {
		endpoint = "unix://" + v.GatewayCtlSocket
	}
	if local {
		endpoint = "in-process"
	}
	out := api.M{
		"driver_name":       v.GatewayDriver,
		"deployment_mode":   v.DeploymentMode,
		"base_url":          v.GatewayAPIURL,
		"ws_base_url":       WebSocketURL(v.GatewayAPIURL),
		"control_available": available,
		"ssh_available":     enabled && ssh && v.RouterSSH != "",
		"is_uds_transport":  uds,
	}
	if !ssh {
		out["control_endpoint"] = endpoint
		out["control_token_configured"] = !local && v.GatewayCtlToken != ""
	}
	return out
}

func (d *NativeAgentDriver) Metadata() api.M {
	return metadata(d.Runtime, d.Runtime.GatewayCtlSocket != "", false)
}

func (d *InProcessDriver) Metadata() api.M { return metadata(d.Runtime, true, true) }
func (d *LegacySSHDriver) Metadata() api.M { return metadata(d.Runtime, false, false) }

// Client never follows redirects or forwards credentials through an environment proxy.
func Client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func ValidURL(raw string) bool {
	u, e := url.Parse(raw)
	return e == nil && !strings.ContainsAny(raw, " '\x60") && !u.ForceQuery && !strings.HasSuffix(u.Host, ":") && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Port() == "" || api.Int(u.Port()) > 0 && api.Int(u.Port()) <= 65535)
}

func WebSocketURL(raw string) string {
	scheme, rest, _ := strings.Cut(raw, "://")
	switch strings.ToLower(scheme) {
	case "http":
		return "ws://" + rest
	case "https":
		return "wss://" + rest
	}
	return raw
}

func Bearer(token string) http.Header {
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	return h
}

func Request(ctx context.Context, method, target string, body any) (*http.Request, error) {
	if obj, ok := body.(api.M); ok && obj == nil {
		body = nil
	}
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	r, e := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(data))
	if e != nil {
		return nil, ErrInvalid
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	return r, nil
}

func Read(resp *http.Response, err error, out any) error {
	return readResponse(resp, err, out, false)
}

func readResponse(resp *http.Response, err error, out any, health bool) error {
	if err != nil {
		return ErrUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 400, 409, 422:
		return ErrInvalid
	}
	if (resp.StatusCode < 200 || resp.StatusCode >= 300) && !(health && resp.StatusCode == http.StatusServiceUnavailable) {
		return ErrUnavailable
	}
	if out != nil && json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(out) != nil {
		return ErrUnavailable
	}
	return nil
}

func JSON(client *http.Client, r *http.Request, out any) error {
	resp, e := client.Do(r)
	return Read(resp, e, out)
}

func (d *NativeAgentDriver) Call(ctx context.Context, method, path string, b api.M) (api.M, error) {
	v := d.Runtime
	c := Client(30 * time.Second)
	if path == "/v1/probe/exit" {
		c.Timeout = 45 * time.Second
	}
	base := v.GatewayCtlURL
	if strings.TrimSpace(v.GatewayCtlToken) == "" && path != "/v1/healthz" {
		return nil, ErrUnavailable
	}
	if v.GatewayCtlSocket != "" {
		base = "http://gateway.local"
		c.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", v.GatewayCtlSocket)
		}
	} else if !ValidURL(base) || strings.TrimSpace(v.GatewayCtlToken) == "" {
		return nil, ErrUnavailable
	}
	r, e := Request(ctx, method, base+path, b)
	if e != nil {
		return nil, e
	}
	if v.GatewayCtlToken != "" {
		r.Header.Set("Authorization", "Bearer "+v.GatewayCtlToken)
	}
	resp, err := c.Do(r)
	if err != nil && (path == "/v1/apply" || path == "/v1/validate") {
		return nil, ErrOffline
	}
	return controlResult(path, resp, err, v.GatewayCtlToken, v.GatewayAPISecret)
}

func controlResult(path string, resp *http.Response, err error, secrets ...string) (api.M, error) {
	if path == "/v1/probe/trace" && err == nil && resp.StatusCode >= 400 {
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 400, 413:
			return nil, routetrace.ErrInvalid
		case 422:
			return nil, routetrace.ErrResolve
		case 404, 501:
			return nil, routetrace.ErrUnsupported
		case 429:
			return nil, routetrace.ErrBusy
		case 504:
			return nil, routetrace.ErrTimeout
		default:
			return nil, routetrace.ErrProbe
		}
	}
	if path == "/v1/probe/exit" && err == nil && resp.StatusCode >= 400 {
		defer resp.Body.Close()
		switch resp.StatusCode {
		case 429:
			return nil, exitprobe.ErrBusy
		case 400, 413:
			return nil, exitprobe.ErrInvalid
		case 404, 501:
			return nil, exitprobe.ErrUnsupported
		default:
			return nil, exitprobe.ErrProbe
		}
	}
	// A stopped process is a valid health snapshot, including on HTTP 503.
	health := path == "/v1/healthz"
	remote := strings.HasPrefix(path, "/v1/remote-access/")
	// A remote access preflight or probe may fail with a structured diagnostic.
	// Forward redacted diagnostic fields only, never the raw failure body.
	diagnostic := func(doc api.M) api.M {
		code := api.S(doc, "error_code")
		if !(strings.HasPrefix(code, "RA_") || strings.HasPrefix(code, "DDNS_")) || len(code) > 72 {
			return nil
		}
		if strings.Trim(code, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
			return nil
		}
		api.Redact(doc, secrets...)
		out := api.Copy(doc, "cert", "ports", "quic_supported", "quic_required", "singbox_version", "singbox_tags",
			"leaf_sha256", "disk_leaf_sha256", "matches_disk", "tls_version", "latency_ms", "handshake_ok",
			"endpoint_id", "protocol", "bind_address", "listen_port")
		out["ok"] = false
		out["error_code"] = code
		return out
	}
	var out api.M
	if remote && err == nil && resp.StatusCode >= 400 {
		defer resp.Body.Close()
		_ = json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&out)
		if resp.StatusCode == 400 || resp.StatusCode == 409 || resp.StatusCode == 422 {
			return diagnostic(out), ErrInvalid
		}
		return diagnostic(out), ErrUnavailable
	}
	if path == "/v1/fallback/resume" && err == nil && (resp.StatusCode == 400 || resp.StatusCode == 404 || resp.StatusCode == 409 || resp.StatusCode == 422) {
		defer resp.Body.Close()
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out)
		return nil, ErrInvalid
	}
	if path == "/v1/dns/upstreams" && err == nil && (resp.StatusCode == 400 || resp.StatusCode == 409 || resp.StatusCode == 422) {
		defer resp.Body.Close()
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out)
		api.Redact(out, secrets...)
		if msg := api.S(out, "error"); msg != "" {
			if len(msg) > 256 {
				msg = msg[:256]
			}
			return api.M{"error": msg}, ErrInvalid
		}
		return nil, ErrInvalid
	}
	if err = readResponse(resp, err, &out, health); err != nil {
		return nil, err
	}
	if out == nil || !health && path != "/v1/ha/preflight" && out["ok"] == false {
		if remote {
			return diagnostic(out), ErrUnavailable
		}
		return nil, ErrUnavailable
	}
	api.Redact(out, secrets...)
	return out, nil
}

func (d *InProcessDriver) Call(ctx context.Context, method, path string, b api.M) (api.M, error) {
	r, e := Request(ctx, method, "http://gateway.local"+path, b)
	if e != nil {
		return nil, e
	}
	w := httptest.NewRecorder()
	d.Core.DispatchLocal(w, r)
	return controlResult(path, w.Result(), nil, d.Runtime.GatewayCtlToken, d.Runtime.GatewayAPISecret)
}

func validate(ctx context.Context, d GatewayController, raw []byte) error {
	out, e := d.Call(ctx, "POST", "/v1/validate", api.M{"config_json": string(raw), "substitute_missing_certs": false})
	if errors.Is(e, ErrOffline) {
		return ErrOffline
	}
	if e != nil || out["ok"] != true {
		return ErrInvalid
	}
	return nil
}

func applyWithFallback(ctx context.Context, d GatewayController, sha string, raw []byte, spec *fallbackspec.Spec) error {
	body := api.M{"config_json": string(raw), "commit_sha": sha, "verify_timeout_sec": 10}
	if spec != nil && len(spec.Groups) > 0 {
		body["fallback_spec"] = spec.BindConfig(raw)
	}
	out, e := d.Call(ctx, "POST", "/v1/apply", body)
	if errors.Is(e, ErrOffline) {
		return ErrOffline
	}
	if e != nil || out["ok"] != true || out["applied"] == false {
		return ErrUnavailable
	}
	return nil
}

func (d *NativeAgentDriver) Validate(ctx context.Context, b []byte) error { return validate(ctx, d, b) }
func (d *InProcessDriver) Validate(ctx context.Context, b []byte) error   { return validate(ctx, d, b) }
func (d *NativeAgentDriver) Apply(ctx context.Context, sha string, b []byte) error {
	return applyWithFallback(ctx, d, sha, b, nil)
}

func (d *InProcessDriver) Apply(ctx context.Context, sha string, b []byte) error {
	return applyWithFallback(ctx, d, sha, b, nil)
}

func (d *NativeAgentDriver) ApplyWithFallback(ctx context.Context, sha string, b []byte, spec *fallbackspec.Spec) error {
	return applyWithFallback(ctx, d, sha, b, spec)
}

func (d *InProcessDriver) ApplyWithFallback(ctx context.Context, sha string, b []byte, spec *fallbackspec.Spec) error {
	return applyWithFallback(ctx, d, sha, b, spec)
}
