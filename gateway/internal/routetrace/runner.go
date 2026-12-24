package routetrace

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"time"
)

var (
	ErrInvalid     = errors.New("请检查公网目标、协议、端口和跳数")
	ErrUnsupported = errors.New("当前网关不支持去程追踪")
	ErrBusy        = errors.New("网关已有两项追踪任务，请稍后重试")
	ErrResolve     = errors.New("目标域名解析失败")
	ErrTimeout     = errors.New("追踪超时，请减少跳数或跳过归属地")
	ErrProbe       = errors.New("追踪失败，请检查网关网络和探测权限")
)

type Capability struct {
	Available bool   `json:"available"`
	Version   string `json:"version,omitempty"`
}

type Runner struct {
	binary string
	slots  chan struct{}
	Info   Capability
}

// NewRunner discovers the executable once, when the control server starts.
func NewRunner() *Runner {
	name := os.Getenv("NEXTTRACE_BIN")
	if name == "" {
		name = "nexttrace"
	}
	bin, err := exec.LookPath(name)
	r := &Runner{binary: bin, slots: make(chan struct{}, 2)}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, _, err := execute(ctx, bin, "-C", "--version")
		if err == nil {
			r.Info.Available = true
			r.Info.Version = regexp.MustCompile(`v?[0-9]+\.[0-9]+\.[0-9]+`).FindString(string(out))
		}
	}
	return r
}

func (q Request) args(dest netip.Addr, offline, linux bool) []string {
	a := []string{"--traceroute", "--json", "-M", "-C", "-g", "cn", "-m", strconv.Itoa(q.MaxHops), "-q", strconv.Itoa(q.Queries), "--timeout", "1000"}
	if q.Protocol != "icmp" {
		if q.Protocol == "tcp" {
			a = append(a, "-T")
		} else {
			a = append(a, "-U")
		}
		a = append(a, "-p", strconv.Itoa(q.Port))
	}
	if q.IPVersion != "auto" {
		a = append(a, "-"+q.IPVersion)
	}
	if linux {
		a = append(a, "--fwmark", "0x200")
	}
	if offline {
		a = append(a, "-d", "disable-geoip")
	}
	return append(a, "--", dest.String())
}

func (r *Runner) Run(ctx context.Context, q Request) (RouteTraceResult, error) {
	var empty RouteTraceResult
	if !q.valid() {
		return empty, ErrInvalid
	}
	if !r.Info.Available {
		return empty, ErrUnsupported
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		return empty, ErrBusy
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	dest, err := q.resolve(ctx, net.DefaultResolver.LookupNetIP)
	if err != nil {
		return empty, err
	}
	attempt := func(ctx context.Context, offline bool) (RouteTraceResult, bool, error) {
		args := q.args(dest, offline, runtime.GOOS == "linux")
		out, stderr, err := execute(ctx, r.binary, args...)
		// Official v1.7.7 argparse consumes "--" as TARGET. Only its precise
		// usage error permits a retry, still with a pinned numeric IP, never user text.
		var exit *exec.ExitError
		usagePrefix := []byte("unknown arguments " + dest.String() + "\nusage: nexttrace")
		if (errors.As(err, &exit) && exit.ExitCode() == 2 && bytes.HasPrefix(stderr, usagePrefix)) ||
			(err == nil && bytes.HasPrefix(out, usagePrefix)) {
			out, _, err = execute(ctx, r.binary, append(args[:len(args)-2], dest.String())...)
		}
		if err != nil {
			return empty, false, ErrProbe
		}
		return parse(out, dest)
	}
	// Reserve time under the same deadline for an offline pass if the API stalls.
	var result RouteTraceResult
	if !q.DisableGeoIP {
		online, stop := context.WithTimeout(ctx, 15*time.Second)
		var missingGeo bool
		result, missingGeo, err = attempt(online, false)
		stop()
		if err != nil && ctx.Err() == nil {
			result, _, err = attempt(ctx, true)
			result.GeoDegraded = true
		} else {
			result.GeoDegraded = missingGeo
		}
	} else {
		result, _, err = attempt(ctx, true)
	}
	if err != nil && ctx.Err() != nil {
		return empty, ErrTimeout
	}
	if err != nil {
		return empty, err
	}
	result.Target = q.Target
	result.Protocol = q.Protocol
	if q.Protocol != "icmp" {
		result.Port = q.Port
	}
	return result, nil
}

// Drain both pipes even on overflow, retaining only bounded output.
type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.buf.Write(p[:min(len(p), b.limit-b.buf.Len())])
	return len(p), nil
}

func execute(ctx context.Context, bin string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C"}
	isolate(cmd)
	stdout, stderr := limitedBuffer{limit: 1 << 20}, limitedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.buf.Bytes(), stderr.buf.Bytes(), err
}

func Status(err error) int {
	switch err {
	case ErrInvalid:
		return 400
	case ErrResolve:
		return 422
	case ErrBusy:
		return 429
	case ErrUnsupported:
		return 501
	case ErrTimeout:
		return 504
	default:
		return 502
	}
}
