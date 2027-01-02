// Package exitprobe measures a single exit through a private, short-lived
// proxy. It has no access to the supervisor, published config or selectors.
package exitprobe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultMark = 0x0200
	MaxPayload  = 256 << 10
)

var (
	ErrBusy        = errors.New("已有节点正在体检中，请稍候再试")
	ErrInvalid     = errors.New("节点配置或中转路径无效")
	ErrUnsupported = errors.New("当前网关模式未连接原生探针运行时，仅支持 AIO 与原生双容器网关进行单节点隔离体检")
	ErrStart       = errors.New("隔离探针启动失败，请检查节点配置及内核版本")
	ErrProbe       = errors.New("未能获取出口信息，请检查节点和中转连接后重试")
	slot           = make(chan struct{}, 1)
)

type Request struct {
	TargetTag        string           `json:"target_tag"`
	Outbounds        []map[string]any `json:"outbounds"`
	IncludeSpeedtest bool             `json:"include_speedtest"`
	RoutingMark      uint32           `json:"routing_mark,omitempty"`
}

type Result struct {
	OK bool `json:"ok"`
	Identity
	ProbeLatencyMS int64                `json:"probe_latency_ms"`
	Timestamp      time.Time            `json:"timestamp"`
	Path           []string             `json:"path"`
	Services       []ServiceProbeResult `json:"services"`
	Speedtest      *SpeedResult         `json:"speedtest,omitempty"`
}

type Runner struct {
	Binary    string
	Endpoints *Endpoints
	log       io.Writer // Only set by local integration tests. Child logs can contain secrets.
}

// Require exactly one concrete chain. Do not admit selectors, system
// outbounds, dangling references, or a caller-supplied bypass of the node.
func (r Request) chain() ([]map[string]any, error) {
	byTag := make(map[string]map[string]any)
	needsShadowTLSDetour := make(map[string]string)
	for _, o := range r.Outbounds {
		tag, _ := o["tag"].(string)
		server, _ := o["server"].(string)
		port, ok := o["server_port"].(float64)
		if n, isInt := o["server_port"].(int); isInt {
			port, ok = float64(n), true
		}
		if strings.TrimSpace(tag) == "" || tag == "direct" || byTag[tag] != nil {
			return nil, ErrInvalid
		}
		typ, _ := o["type"].(string)
		switch typ {
		case "shadowsocks", "shadowtls", "vmess", "vless", "trojan", "hysteria2", "tuic", "anytls", "http", "socks", "snell":
		default:
			return nil, ErrInvalid
		}
		viaName := ""
		if via, hasDetour := o["detour"]; hasDetour {
			name, ok := via.(string)
			if !ok || strings.TrimSpace(name) == "" {
				return nil, ErrInvalid
			}
			viaName = name
		}
		hasEndpoint := strings.TrimSpace(server) != "" && ok && port >= 1 && port <= 65535 && float64(int(port)) == port
		if !hasEndpoint {
			// sing-box shadowsocks + shadowtls omits server/server_port on the
			// shadowsocks outbound and delegates dialing to its shadowtls detour.
			if typ == "shadowsocks" && viaName != "" && o["server"] == nil && o["server_port"] == nil {
				needsShadowTLSDetour[tag] = viaName
			} else {
				return nil, ErrInvalid
			}
		}
		byTag[tag] = o
	}
	for _, via := range needsShadowTLSDetour {
		if target := byTag[via]; target == nil || target["type"] != "shadowtls" {
			return nil, ErrInvalid
		}
	}
	if first := byTag[r.TargetTag]; first == nil || first["type"] == "shadowtls" {
		return nil, ErrInvalid
	}
	var chain []map[string]any
	for tag := r.TargetTag; tag != ""; {
		node := byTag[tag]
		if node == nil {
			return nil, ErrInvalid
		}
		delete(byTag, tag)
		node = maps.Clone(node)
		delete(node, "routing_mark")
		chain = append(chain, node)
		tag, _ = node["detour"].(string)
	}
	if len(byTag) != 0 || len(chain) == 0 || r.RoutingMark != 0 && r.RoutingMark&DefaultMark == 0 {
		return nil, ErrInvalid
	}
	return chain, nil
}

func config(chain []map[string]any, mark uint32, port int, password string) map[string]any {
	if mark == 0 {
		mark = DefaultMark
	}
	return map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{"servers": []any{map[string]any{"type": "local", "tag": "bootstrap"}}},
		"inbounds": []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": port,
			"users": []any{map[string]string{"username": "probe", "password": password}}}},
		"outbounds": append(chain, map[string]any{"type": "direct", "tag": "direct"}),
		"route":     map[string]any{"final": chain[0]["tag"], "default_mark": mark, "default_domain_resolver": "bootstrap"},
	}
}

func (runner Runner) Run(parent context.Context, r Request) (Result, error) {
	chain, err := r.chain()
	if err != nil {
		return Result{}, err
	}
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	default:
		return Result{}, ErrBusy
	}
	timeout := 25 * time.Second
	if r.IncludeSpeedtest {
		timeout = 35 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if _, err := exec.LookPath(runner.Binary); err != nil {
		return Result{}, ErrUnsupported
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Result{}, ErrStart
	}
	addr := ln.Addr().(*net.TCPAddr)
	defer ln.Close()
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return Result{}, ErrStart
	}
	proxy := socksProxy{addr.String(), hex.EncodeToString(secret[:])}
	f, err := os.CreateTemp("", "pg-exitprobe-*.json")
	if err != nil {
		return Result{}, ErrStart
	}
	defer os.Remove(f.Name())
	doc := config(chain, r.RoutingMark, addr.Port, proxy.password)
	// Non-Linux builds reject socket marks and have no nftables dataplane.
	if runtime.GOOS != "linux" {
		delete(doc["route"].(map[string]any), "default_mark")
	}
	err = json.NewEncoder(f).Encode(doc)
	if f.Close() != nil || err != nil {
		return Result{}, ErrStart
	}

	cmd := exec.CommandContext(ctx, runner.Binary, "run", "-c", f.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = sync.OnceValue(func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Stderr, cmd.Stdout = runner.log, runner.log
	ln.Close()
	if cmd.Start() != nil {
		return Result{}, ErrStart
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		// Also clean up descendants if a wrapper exits before cancellation.
		_ = cmd.Cancel()
		close(done)
	}()
	defer func() { cancel(); <-done }()
	if !proxy.ready(ctx, done) {
		return Result{}, ErrStart
	}

	transport := &http.Transport{DialContext: proxy.dial, MaxResponseHeaderBytes: 64 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: checkRedirect}
	endpoints := runner.Endpoints
	if endpoints == nil {
		endpoints = &defaults
	}
	result, err := endpoints.measure(ctx, client, r.IncludeSpeedtest)
	if err != nil {
		return Result{}, err
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if chain[i]["type"] == "shadowtls" {
			continue
		}
		result.Path = append(result.Path, chain[i]["tag"].(string))
	}
	return result, nil
}

func blockedLocation(target *url.URL) bool {
	location := strings.ToLower(target.String())
	return strings.Contains(location, "unavailable") || strings.Contains(location, "unsupported-region") || strings.Contains(location, "available_regions")
}

// Permit localized public pages only on the original HTTPS origin.
func checkRedirect(req *http.Request, via []*http.Request) error {
	first := via[0].URL
	if blockedLocation(req.URL) || len(via) > 2 || first.Scheme != "https" || req.URL.Scheme != first.Scheme || req.URL.Host != first.Host || req.URL.User != nil || net.ParseIP(req.URL.Hostname()) != nil {
		return http.ErrUseLastResponse
	}
	return nil
}

func (proxy socksProxy) ready(ctx context.Context, done <-chan struct{}) bool {
	ready := time.NewTimer(4 * time.Second)
	defer ready.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-done:
			return false
		case <-ready.C:
			return false
		case <-ticker.C:
			// Authenticate before accepting readiness on the released port.
			check, stop := context.WithTimeout(ctx, 250*time.Millisecond)
			conn, e := proxy.dial(check, "tcp", "")
			stop()
			if e != nil {
				continue
			}
			conn.Close()
			return true
		}
	}
}
