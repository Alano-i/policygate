package gateway

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	dnsServeBackoffInitial = 5 * time.Millisecond
	dnsServeBackoffMax     = 1 * time.Second
)

type dnsUDPConn interface {
	ReadMsgUDPAddrPort(b, oob []byte) (n, oobn, flags int, addr netip.AddrPort, err error)
	WriteMsgUDPAddrPort(b, oob []byte, addr netip.AddrPort) (n, oobn int, err error)
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error)
	SetWriteDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

type builtinDNS struct {
	cfg         builtinDNSConfig
	rules       dnsRuleStore
	log         dnsQueryLog
	cache       dnsCache
	tcp         net.Listener
	udp         dnsUDPConn
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	running     atomic.Bool
	activeLoops atomic.Int32

	envUpstreams dnsUpstreamsSnapshot
	upstreams    atomic.Pointer[dnsUpstreamsSnapshot]
	upstreamsMu  sync.Mutex

	breakerMu        sync.Mutex
	breakerGen       uint64
	primaryFailures  int
	primaryOpenUntil time.Time
	probing          bool
}

func newBuiltinDNS(cfg builtinDNSConfig) *builtinDNS {
	cfg.Upstream = normalizeDNSUpstream(cfg.Upstream)
	cfg.FallbackUpstreams = normalizeFallbackUpstreams(cfg.Upstream, cfg.FallbackUpstreams)
	if cfg.UpstreamsPath == "" {
		cfg.UpstreamsPath = defaultBuiltinDNSUpstreamsPath(cfg.RewritesPath)
	}
	if cfg.FailoverThreshold <= 0 {
		cfg.FailoverThreshold = defaultBuiltinDNSFailoverThreshold
	}
	if cfg.FailoverCooldown <= 0 {
		cfg.FailoverCooldown = defaultBuiltinDNSFailoverCooldown
	}
	d := &builtinDNS{
		cfg: cfg,
		envUpstreams: dnsUpstreamsSnapshot{
			Upstream:          cfg.Upstream,
			FallbackUpstreams: cfg.FallbackUpstreams,
			Source:            "env",
		},
	}
	d.upstreams.Store(cloneUpstreamsSnapshot(d.envUpstreams))
	d.rules.path = cfg.RewritesPath
	return d
}

// Start once, before serving control requests. Choose the same ephemeral
// port for TCP and UDP when the listen port is zero.
func (d *builtinDNS) Start() error {
	if !d.cfg.Enabled {
		return nil
	}
	if err := d.rules.load(); err != nil {
		return err
	}
	if err := d.loadUpstreams(); err != nil {
		return err
	}
	attempts := 1
	if _, port, err := net.SplitHostPort(d.cfg.Listen); err == nil && port == "0" {
		attempts = 8
	}
	var tcp net.Listener
	var udp *net.UDPConn
	var bindErr error
	for i := 0; i < attempts; i++ {
		tcp, bindErr = net.Listen("tcp", d.cfg.Listen)
		if bindErr != nil {
			return bindErr
		}
		addr := tcp.Addr().(*net.TCPAddr)
		udp, bindErr = net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
		if bindErr == nil {
			break
		}
		tcp.Close()
		tcp = nil
	}
	if bindErr != nil {
		return bindErr
	}
	if err := enableDNSPacketInfo(udp); err != nil {
		tcp.Close()
		udp.Close()
		return err
	}
	d.tcp, d.udp = tcp, udp
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.log.entries = make([]dnsLogEntry, d.cfg.LogCapacity)
	d.cache.entries = make(map[string]dnsCacheEntry)
	d.activeLoops.Store(2)
	d.running.Store(true)
	d.wg.Add(2)
	go d.serveUDP()
	go d.serveTCP()
	return nil
}

func (d *builtinDNS) Shutdown(ctx context.Context) error {
	if d.cancel == nil {
		return nil
	}
	d.running.Store(false)
	d.cancel()
	if d.tcp != nil {
		d.tcp.Close()
	}
	if d.udp != nil {
		d.udp.Close()
	}
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func isTransientDNSServeError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case syscall.EINTR,
			syscall.EAGAIN,
			syscall.EMFILE,
			syscall.ENFILE,
			syscall.ENOBUFS,
			syscall.ENOMEM,
			syscall.ECONNABORTED,
			syscall.ECONNRESET:
			return true
		}
		if errno == syscall.EWOULDBLOCK {
			return true
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return true
		}
		if tempErr, ok := any(netErr).(interface{ Temporary() bool }); ok && tempErr.Temporary() {
			return true
		}
	}
	return false
}

func (d *builtinDNS) sleepServeBackoff(backoff time.Duration) (time.Duration, bool) {
	if backoff <= 0 {
		backoff = dnsServeBackoffInitial
	}
	timer := time.NewTimer(backoff)
	defer timer.Stop()
	select {
	case <-d.ctx.Done():
		return 0, false
	case <-timer.C:
		next := backoff * 2
		if next > dnsServeBackoffMax {
			next = dnsServeBackoffMax
		}
		return next, true
	}
}

func (d *builtinDNS) serveUDP() {
	defer d.wg.Done()
	defer func() {
		if d.activeLoops.Add(-1) <= 0 {
			d.running.Store(false)
		}
	}()
	slots := make(chan struct{}, 256)
	buf := make([]byte, 65535)
	oob := make([]byte, 128)
	var backoff time.Duration
	for {
		n, addr, replyOOB, err := readDNSUDP(d.udp, buf, oob)
		if err != nil {
			if d.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || !isTransientDNSServeError(err) {
				return
			}
			var ok bool
			backoff, ok = d.sleepServeBackoff(backoff)
			if !ok {
				return
			}
			continue
		}
		backoff = 0
		select {
		case slots <- struct{}{}:
			pkt := append([]byte(nil), buf[:n]...)
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-slots }()
				if out := d.resolve(pkt, addr.Addr().Unmap().String(), "udp"); out != nil {
					d.udp.SetWriteDeadline(time.Now().Add(3 * time.Second))
					writeDNSUDP(d.udp, out, replyOOB, addr)
				}
			}()
		default: // bounded overload: let the client retry
		}
	}
}

func (d *builtinDNS) serveTCP() {
	defer d.wg.Done()
	defer func() {
		if d.activeLoops.Add(-1) <= 0 {
			d.running.Store(false)
		}
	}()
	slots := make(chan struct{}, 128)
	var backoff time.Duration
	for {
		conn, err := d.tcp.Accept()
		if err != nil {
			if d.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || !isTransientDNSServeError(err) {
				return
			}
			var ok bool
			backoff, ok = d.sleepServeBackoff(backoff)
			if !ok {
				return
			}
			continue
		}
		backoff = 0
		select {
		case slots <- struct{}{}:
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(d.ctx, func() { conn.Close() })
				defer stop()
				client, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				for {
					conn.SetReadDeadline(time.Now().Add(10 * time.Second))
					pkt, err := readDNSFrame(conn)
					if err != nil {
						return
					}
					out := d.resolve(pkt, client, "tcp")
					conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
					if out == nil || writeDNSFrame(conn, out) != nil {
						return
					}
				}
			}()
		default:
			conn.Close()
		}
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := dnsBE.Uint16(prefix[:])
	if n < 12 {
		return nil, errDNSWire
	}
	pkt := make([]byte, n)
	_, err := io.ReadFull(r, pkt)
	return pkt, err
}

func writeDNSFrame(w io.Writer, pkt []byte) error {
	_, err := w.Write(append(dnsBE.AppendUint16(nil, uint16(len(pkt))), pkt...))
	return err
}

func isFailoverRCode(rcode uint16) bool {
	return rcode == 2 || rcode == 5 // SERVFAIL or REFUSED
}

func (d *builtinDNS) resetBreaker() {
	d.breakerMu.Lock()
	d.breakerGen++
	d.primaryFailures = 0
	d.primaryOpenUntil = time.Time{}
	d.probing = false
	d.breakerMu.Unlock()
}

func (d *builtinDNS) primaryDegraded() bool {
	if len(d.currentUpstreams().FallbackUpstreams) == 0 {
		return false
	}
	d.breakerMu.Lock()
	probing := d.probing
	openUntil := d.primaryOpenUntil
	d.breakerMu.Unlock()
	return probing || (!openUntil.IsZero() && time.Now().Before(openUntil))
}

func (d *builtinDNS) beginPrimaryAttempt(hasFallbacks bool) (tryPrimary, isProbe bool, breakerGen uint64) {
	if !hasFallbacks {
		return true, false, 0
	}
	now := time.Now()
	d.breakerMu.Lock()
	defer d.breakerMu.Unlock()
	breakerGen = d.breakerGen
	if d.primaryOpenUntil.IsZero() {
		return true, false, breakerGen
	}
	if now.Before(d.primaryOpenUntil) {
		return false, false, breakerGen
	}
	if d.probing {
		return false, false, breakerGen
	}
	d.probing = true
	return true, true, breakerGen
}

func (d *builtinDNS) recordPrimaryResult(hasFallbacks, ok, isProbe bool, breakerGen uint64) {
	if !hasFallbacks {
		return
	}
	now := time.Now()
	d.breakerMu.Lock()
	defer d.breakerMu.Unlock()
	if breakerGen != d.breakerGen {
		return
	}
	if isProbe {
		d.probing = false
	}
	if ok {
		d.primaryFailures = 0
		d.primaryOpenUntil = time.Time{}
		return
	}
	if isProbe {
		d.primaryFailures = d.cfg.FailoverThreshold
		d.primaryOpenUntil = now.Add(d.cfg.FailoverCooldown)
		return
	}
	if !d.primaryOpenUntil.IsZero() {
		return
	}
	d.primaryFailures++
	if d.primaryFailures >= d.cfg.FailoverThreshold {
		d.primaryOpenUntil = now.Add(d.cfg.FailoverCooldown)
	}
}

func exchangeDNS(ctx context.Context, upstream, network string, pkt []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if network == "tcp" {
		if err = writeDNSFrame(conn, pkt); err != nil {
			return nil, err
		}
		return readDNSFrame(conn)
	}
	if _, err = conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func randomDNSTXID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return dnsBE.Uint16(b[:]), nil
}

func (d *builtinDNS) forwardTo(upstream, network string, pkt []byte, q dnsMessage) ([]byte, dnsMessage, error) {
	ctx, cancel := context.WithTimeout(d.ctx, d.cfg.Timeout)
	defer cancel()
	return queryDNS(ctx, upstream, network, pkt, q)
}

func queryDNS(ctx context.Context, upstream, network string, pkt []byte, q dnsMessage) ([]byte, dnsMessage, error) {
	if len(pkt) < 12 {
		return nil, dnsMessage{}, errDNSWire
	}
	netw := network
	for {
		upID, err := randomDNSTXID()
		if err != nil {
			return nil, dnsMessage{}, err
		}
		req := append([]byte(nil), pkt...)
		dnsBE.PutUint16(req[:2], upID)

		out, err := exchangeDNS(ctx, upstream, netw, req)
		if err != nil {
			return nil, dnsMessage{}, err
		}
		if len(out) < 12 || dnsBE.Uint16(out) != upID || out[2]&0x80 == 0 {
			return nil, dnsMessage{}, errDNSWire
		}
		if netw == "udp" && out[2]&2 != 0 {
			netw = "tcp"
			continue
		}
		dnsBE.PutUint16(out[:2], q.id)
		m, err := parseDNS(out, true)
		if err != nil || m.name != q.name || m.qtype != q.qtype || m.class != q.class {
			return nil, m, errDNSWire
		}
		return out, m, nil
	}
}

type dnsForwardResult struct {
	wire     []byte
	msg      dnsMessage
	upstream string
	reason   string
	cached   bool
	failed   bool
}

func (d *builtinDNS) forward(network string, pkt []byte, q dnsMessage) dnsForwardResult {
	snap := d.currentUpstreams()
	primary := snap.Upstream
	fallbacks := snap.FallbackUpstreams

	var key string
	var generation uint64
	if network == "udp" && len(pkt) == q.end && q.class == 1 && (q.qtype == dnsA || q.qtype == dnsAAAA) {
		key = string(pkt[2:])
		var cached []byte
		var cachedUpstream, cachedReason string
		cached, cachedUpstream, cachedReason, generation = d.cache.lookup(key, q)
		if cached != nil {
			if m, err := parseDNS(cached, true); err == nil {
				if cachedUpstream == "" {
					cachedUpstream = primary
				}
				if cachedReason == "" {
					cachedReason = "Upstream"
				}
				return dnsForwardResult{
					wire:     cached,
					msg:      m,
					upstream: cachedUpstream,
					reason:   cachedReason,
					cached:   true,
				}
			}
		}
	}

	if len(fallbacks) == 0 {
		out, m, err := d.forwardTo(primary, network, pkt, q)
		if err != nil {
			return dnsForwardResult{upstream: primary, reason: "UpstreamError", failed: true}
		}
		if key != "" {
			d.cache.put(key, generation, q, m, out, primary, "Upstream")
		}
		return dnsForwardResult{wire: out, msg: m, upstream: primary, reason: "Upstream"}
	}

	tryPrimary, isProbe, breakerGen := d.beginPrimaryAttempt(true)
	var lastFailWire []byte
	var lastFailMsg dnsMessage
	var lastFailUpstream string
	lastUpstream := primary

	if tryPrimary {
		out, m, err := d.forwardTo(primary, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			d.recordPrimaryResult(true, true, isProbe, breakerGen)
			if key != "" {
				d.cache.put(key, generation, q, m, out, primary, "Upstream")
			}
			return dnsForwardResult{wire: out, msg: m, upstream: primary, reason: "Upstream"}
		}
		// Only transport/wire errors penalize the circuit breaker. A valid DNS reply
		// with SERVFAIL/REFUSED proves primary is reachable over the transport layer,
		// so release any half-open probe lock without accumulating failure count while
		// still failing over this single query to fallback upstreams.
		d.recordPrimaryResult(true, err == nil, isProbe, breakerGen)
		lastUpstream = primary
		if err == nil {
			lastFailWire, lastFailMsg, lastFailUpstream = out, m, primary
		}
	}

	for _, fb := range fallbacks {
		if d.ctx.Err() != nil {
			break
		}
		out, m, err := d.forwardTo(fb, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			// Do not write fallback answers into the built-in cache so public DNS
			// responses with long TTLs never pollute split-DNS caching once primary recovers.
			return dnsForwardResult{wire: out, msg: m, upstream: fb, reason: "Fallback"}
		}
		lastUpstream = fb
		if err == nil {
			lastFailWire, lastFailMsg, lastFailUpstream = out, m, fb
		}
	}

	if !tryPrimary && d.ctx.Err() == nil {
		out, m, err := d.forwardTo(primary, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			d.recordPrimaryResult(true, true, false, breakerGen)
			if key != "" {
				d.cache.put(key, generation, q, m, out, primary, "Upstream")
			}
			return dnsForwardResult{wire: out, msg: m, upstream: primary, reason: "Upstream"}
		}
		d.recordPrimaryResult(true, err == nil, false, breakerGen)
		lastUpstream = primary
		if err == nil {
			lastFailWire, lastFailMsg, lastFailUpstream = out, m, primary
		}
	}

	failUpstream := lastUpstream
	if lastFailWire != nil {
		failUpstream = lastFailUpstream
	}
	return dnsForwardResult{
		wire:     lastFailWire,
		msg:      lastFailMsg,
		upstream: failUpstream,
		reason:   "UpstreamError",
		failed:   true,
	}
}

func (d *builtinDNS) resolve(pkt []byte, client, network string) []byte {
	start := time.Now()
	q, err := parseDNS(pkt, false)
	if err != nil {
		return nil
	}
	entry := dnsLogEntry{Client: client, Question: q.question(), RCode: "NOERROR"}
	var out []byte
	if answers, hit := d.rules.current.Load().match(q); hit {
		entry.Reason, entry.Upstream, entry.Status = "Rewrite", "rewrite", "rewritten"
		entry.Answer = answers
		if len(answers) == 0 {
			entry.Status = "nodata"
		}
		out = q.reply(pkt, 0, answers)
	} else {
		res := d.forward(network, pkt, q)
		entry.Reason, entry.Upstream, entry.Cached = res.reason, res.upstream, res.cached
		if res.failed {
			entry.Status, entry.Reason = "servfail", "UpstreamError"
			if res.wire != nil {
				out = res.wire
				entry.RCode = dnsRCode(res.msg.flags & 15)
				if entry.RCode == "REFUSED" {
					entry.Status = "refused"
				}
			} else {
				entry.RCode = "SERVFAIL"
				out = q.reply(pkt, 2, nil)
			}
		} else {
			entry.Status = "forwarded"
			out = res.wire
			entry.RCode = dnsRCode(res.msg.flags & 15)
			entry.Answer = res.msg.answers
			switch entry.RCode {
			case "NXDOMAIN":
				entry.Status = "nxdomain"
			case "SERVFAIL":
				entry.Status = "servfail"
			case "REFUSED":
				entry.Status = "refused"
			case "NOERROR":
				if dnsBE.Uint16(out[6:]) == 0 {
					entry.Status = "nodata"
				}
			}
		}
	}
	if network == "udp" && len(out) > min(max(int(q.udpSize), 512), 65507) {
		out = q.reply(pkt, dnsTC|(dnsBE.Uint16(out[2:])&15), nil)
	}
	if entry.Answer == nil {
		entry.Answer = []dnsAnswer{}
	}
	entry.Time = time.Now().UTC()
	entry.Elapsed = float64(time.Since(start)) / float64(time.Millisecond)
	d.log.add(entry)
	return out
}
