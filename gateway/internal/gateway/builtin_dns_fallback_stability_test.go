package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

// --- Upstream TXID randomization & shared cache TTL cap ---

func TestBuiltinDNSUpstreamTXIDRandomizationAndCacheTTLCap(t *testing.T) {
	t.Run("randomizes_upstream_txid_and_restores_client_txid", func(t *testing.T) {
		var mu sync.Mutex
		seenIDs := make(map[uint16]int)
		var truncUDPSeen, truncTCPSeen uint16

		up := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
			id := dnsBE.Uint16(pkt[:2])
			mu.Lock()
			seenIDs[id]++
			if q.name == "truncated-txid.example" {
				if tcp {
					truncTCPSeen = id
				} else {
					truncUDPSeen = id
				}
			}
			mu.Unlock()

			switch q.name {
			case "truncated-txid.example":
				if !tcp {
					return q.reply(pkt, dnsTC, nil)
				}
				return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.91", 60}})
			case "mismatch-txid.example":
				out := q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.92", 60}})
				out[0] ^= 0xff // corrupt upstream TXID
				return out
			default:
				return q.reply(pkt, 0, []dnsAnswer{{"A", "192.0.2.90", 60}})
			}
		})

		s := startTestDNSWithFallbacks(t, up.addr, nil, 3, time.Minute, 500*time.Millisecond)
		d := s.dns

		const fixedClientID uint16 = 0xabcd
		for i := 0; i < 8; i++ {
			pkt := dnsTestQuery(fmt.Sprintf("txid-%d.example", i), dnsA, false)
			dnsBE.PutUint16(pkt[:2], fixedClientID)
			m := dnsExchange(t, d, "udp", pkt)
			if m.id != fixedClientID || m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.90" {
				t.Fatalf("query %d unexpected reply: %+v", i, m)
			}
		}

		// Truncated UDP -> TCP retry must also succeed and restore client TXID.
		truncPkt := dnsTestQuery("truncated-txid.example", dnsA, false)
		dnsBE.PutUint16(truncPkt[:2], fixedClientID)
		m := dnsExchange(t, d, "udp", truncPkt)
		if m.id != fixedClientID || m.flags&15 != 0 || len(m.answers) != 1 || m.answers[0].Value != "192.0.2.91" {
			t.Fatalf("truncated query unexpected reply: %+v", m)
		}

		// Mismatched upstream TXID must be rejected with SERVFAIL.
		badPkt := dnsTestQuery("mismatch-txid.example", dnsA, false)
		dnsBE.PutUint16(badPkt[:2], fixedClientID)
		m = dnsExchange(t, d, "udp", badPkt)
		if m.id != fixedClientID || m.flags&15 != 2 {
			t.Fatalf("expected SERVFAIL on upstream TXID mismatch, got %+v", m)
		}

		mu.Lock()
		distinctCount := len(seenIDs)
		udpID, tcpID := truncUDPSeen, truncTCPSeen
		mu.Unlock()
		if distinctCount < 5 {
			t.Fatalf("expected randomized upstream TXIDs across queries, only saw %d distinct IDs: %v", distinctCount, seenIDs)
		}
		if udpID == fixedClientID && tcpID == fixedClientID {
			t.Fatalf("expected UDP/TCP retry to randomize TXID away from fixed client ID %#x", fixedClientID)
		}
	})

	t.Run("caps_shared_cache_ttl_to_3600s", func(t *testing.T) {
		up := startCustomFakeDNS(t, func(q dnsMessage, pkt []byte, tcp bool) []byte {
			switch q.name {
			case "huge-ttl.example":
				return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.10", 86400}})
			case "max31-ttl.example":
				return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.11", 0x7fffffff}})
			default:
				return q.reply(pkt, 0, []dnsAnswer{{"A", "198.51.100.12", 120}})
			}
		})

		s := startTestDNSWithFallbacks(t, up.addr, nil, 3, time.Minute, 500*time.Millisecond)
		d := s.dns

		for _, name := range []string{"huge-ttl.example", "max31-ttl.example"} {
			pkt := dnsTestQuery(name, dnsA, false)
			_ = dnsExchange(t, d, "udp", pkt)

			// Second query hits cache and must observe clamped TTL <= 3600s.
			pkt[1]++
			cached := dnsExchange(t, d, "udp", pkt)
			if len(cached.answers) != 1 || cached.answers[0].TTL > maxDNSCacheTTL || cached.answers[0].TTL < maxDNSCacheTTL-10 {
				t.Fatalf("%s cached TTL = %+v, want in [%d, %d]", name, cached.answers, maxDNSCacheTTL-10, maxDNSCacheTTL)
			}
		}

		// Normal TTL below the cap must not be raised.
		normalPkt := dnsTestQuery("normal-ttl.example", dnsA, false)
		_ = dnsExchange(t, d, "udp", normalPkt)
		normalPkt[1]++
		normalCached := dnsExchange(t, d, "udp", normalPkt)
		if len(normalCached.answers) != 1 || normalCached.answers[0].TTL > 120 || normalCached.answers[0].TTL < 100 {
			t.Fatalf("normal-ttl.example cached TTL = %+v, want in [100, 120]", normalCached.answers)
		}
	})
}

// --- serveUDP / serveTCP transient backoff vs permanent socket error exit ---

type stubNetError struct {
	msg       string
	timeout   bool
	temporary bool
}

func (e stubNetError) Error() string   { return e.msg }
func (e stubNetError) Timeout() bool   { return e.timeout }
func (e stubNetError) Temporary() bool { return e.temporary }

func TestIsTransientDNSServeError(t *testing.T) {
	transientCases := []struct {
		name string
		err  error
	}{
		{"EINTR", &net.OpError{Op: "read", Net: "udp", Err: syscall.EINTR}},
		{"EAGAIN", &net.OpError{Op: "read", Net: "udp", Err: syscall.EAGAIN}},
		{"EWOULDBLOCK", &net.OpError{Op: "read", Net: "udp", Err: syscall.EWOULDBLOCK}},
		{"EMFILE", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}},
		{"ENFILE", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.ENFILE}},
		{"ENOBUFS", &net.OpError{Op: "read", Net: "udp", Err: syscall.ENOBUFS}},
		{"ENOMEM", &net.OpError{Op: "read", Net: "udp", Err: syscall.ENOMEM}},
		{"ECONNABORTED", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.ECONNABORTED}},
		{"ECONNRESET", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.ECONNRESET}},
		{"net_timeout", fmt.Errorf("wrapped: %w", stubNetError{msg: "timeout", timeout: true})},
		{"net_temporary", fmt.Errorf("wrapped: %w", stubNetError{msg: "temp", temporary: true})},
	}
	for _, tc := range transientCases {
		if !isTransientDNSServeError(tc.err) {
			t.Fatalf("%s (%v): expected transient=true", tc.name, tc.err)
		}
	}

	permanentCases := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"EBADF", &net.OpError{Op: "read", Net: "udp", Err: syscall.EBADF}},
		{"EINVAL", &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EINVAL}},
		{"EACCES", &net.OpError{Op: "read", Net: "udp", Err: syscall.EACCES}},
		{"net_ErrClosed", &net.OpError{Op: "read", Net: "udp", Err: net.ErrClosed}},
		{"non_temp_net_err", stubNetError{msg: "permanent"}},
		{"plain_err", errors.New("permanent socket failure")},
	}
	for _, tc := range permanentCases {
		if isTransientDNSServeError(tc.err) {
			t.Fatalf("%s (%v): expected transient=false", tc.name, tc.err)
		}
	}
}

type faultInjectListener struct {
	net.Listener
	mu       sync.Mutex
	errs     []error
	injected atomic.Int32
}

func (l *faultInjectListener) enqueue(err error) {
	l.mu.Lock()
	l.errs = append(l.errs, err)
	l.mu.Unlock()
}

func (l *faultInjectListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		l.injected.Add(1)
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

type faultInjectUDPConn struct {
	*net.UDPConn
	mu       sync.Mutex
	errs     []error
	injected atomic.Int32
}

func (u *faultInjectUDPConn) nextInjectedErr() (error, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.errs) == 0 {
		return nil, false
	}
	err := u.errs[0]
	u.errs = u.errs[1:]
	u.injected.Add(1)
	return err, true
}

func (u *faultInjectUDPConn) ReadMsgUDPAddrPort(b, oob []byte) (int, int, int, netip.AddrPort, error) {
	if err, ok := u.nextInjectedErr(); ok {
		return 0, 0, 0, netip.AddrPort{}, err
	}
	return u.UDPConn.ReadMsgUDPAddrPort(b, oob)
}

func (u *faultInjectUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	if err, ok := u.nextInjectedErr(); ok {
		return 0, netip.AddrPort{}, err
	}
	return u.UDPConn.ReadFromUDPAddrPort(b)
}

func TestBuiltinDNSServeLoopsSurviveTransientErrors(t *testing.T) {
	up := startFakeDNS(t)
	tcpRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tcpRaw.Addr().(*net.TCPAddr)
	udpRaw, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
	if err != nil {
		tcpRaw.Close()
		t.Fatal(err)
	}

	transientErrs := []error{
		&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE},
		&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EAGAIN},
		&net.OpError{Op: "accept", Net: "tcp", Err: syscall.ECONNABORTED},
	}
	udpTransientErrs := []error{
		&net.OpError{Op: "read", Net: "udp", Err: syscall.EMFILE},
		&net.OpError{Op: "read", Net: "udp", Err: syscall.EAGAIN},
		&net.OpError{Op: "read", Net: "udp", Err: syscall.ENOBUFS},
	}

	tcpWrap := &faultInjectListener{Listener: tcpRaw, errs: transientErrs}
	udpWrap := &faultInjectUDPConn{UDPConn: udpRaw, errs: udpTransientErrs}

	d := newBuiltinDNS(builtinDNSConfig{
		Enabled:      true,
		Listen:       addr.String(),
		Upstream:     up.addr,
		RewritesPath: filepath.Join(t.TempDir(), "rules.json"),
		LogCapacity:  100,
		Timeout:      500 * time.Millisecond,
	})
	if err := d.rules.load(); err != nil {
		t.Fatal(err)
	}
	if err := d.loadUpstreams(); err != nil {
		t.Fatal(err)
	}
	d.tcp = tcpWrap
	d.udp = udpWrap
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.log.entries = make([]dnsLogEntry, d.cfg.LogCapacity)
	d.cache.entries = make(map[string]dnsCacheEntry)
	d.activeLoops.Store(2)
	d.running.Store(true)
	d.wg.Add(2)
	go d.serveUDP()
	go d.serveTCP()
	t.Cleanup(func() { _ = d.Shutdown(context.Background()) })

	// Wait until all 3 injected transient errors on both UDP and TCP have been hit and backed off.
	waitForCondition(t, 2*time.Second, "UDP and TCP transient errors consumed", func() bool {
		return udpWrap.injected.Load() == 3 && tcpWrap.injected.Load() == 3
	})

	if !d.running.Load() {
		t.Fatal("builtinDNS.running flipped to false after transient accept/read errors")
	}

	// Both UDP and TCP loops must still serve queries normally after backoff recovery.
	udpReply := dnsExchange(t, d, "udp", dnsTestQuery("after-udp-fault.example", dnsA, false))
	if udpReply.flags&15 != 0 || len(udpReply.answers) != 1 || udpReply.answers[0].Value != "192.0.2.7" {
		t.Fatalf("UDP query failed after transient errors: %+v", udpReply)
	}
	tcpReply := dnsExchange(t, d, "tcp", dnsTestQuery("after-tcp-fault.example", dnsA, false))
	if tcpReply.flags&15 != 0 || len(tcpReply.answers) != 1 || tcpReply.answers[0].Value != "192.0.2.7" {
		t.Fatalf("TCP query failed after transient errors: %+v", tcpReply)
	}
	if !d.running.Load() {
		t.Fatal("builtinDNS.running expected true while serving after recovery")
	}

	// Explicit Shutdown exits both loops cleanly and sets running=false.
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if d.running.Load() {
		t.Fatal("builtinDNS.running expected false after Shutdown")
	}
}

func TestBuiltinDNSServeLoopsExitOnPermanentSocketError(t *testing.T) {
	up := startFakeDNS(t)
	tcpRaw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := tcpRaw.Addr().(*net.TCPAddr)
	udpRaw, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
	if err != nil {
		tcpRaw.Close()
		t.Fatal(err)
	}

	udpWrap := &faultInjectUDPConn{
		UDPConn: udpRaw,
		errs: []error{
			&net.OpError{Op: "read", Net: "udp", Err: syscall.EAGAIN},
			&net.OpError{Op: "read", Net: "udp", Err: syscall.EBADF},
		},
	}
	tcpWrap := &faultInjectListener{
		Listener: tcpRaw,
		errs: []error{
			&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE},
		},
	}

	d := newBuiltinDNS(builtinDNSConfig{
		Enabled:      true,
		Listen:       addr.String(),
		Upstream:     up.addr,
		RewritesPath: filepath.Join(t.TempDir(), "rules.json"),
		LogCapacity:  100,
		Timeout:      500 * time.Millisecond,
	})
	if err := d.rules.load(); err != nil {
		t.Fatal(err)
	}
	if err := d.loadUpstreams(); err != nil {
		t.Fatal(err)
	}
	d.tcp = tcpWrap
	d.udp = udpWrap
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.log.entries = make([]dnsLogEntry, d.cfg.LogCapacity)
	d.cache.entries = make(map[string]dnsCacheEntry)
	d.activeLoops.Store(2)
	d.running.Store(true)
	d.wg.Add(2)
	go d.serveUDP()
	go d.serveTCP()
	t.Cleanup(func() { _ = d.Shutdown(context.Background()) })

	// UDP survives transient EAGAIN, then exits promptly on permanent EBADF;
	// activeLoops decrements to 1 and running stays true because TCP is still alive.
	waitForCondition(t, 2*time.Second, "UDP permanent error exit while TCP stays active", func() bool {
		return udpWrap.injected.Load() == 2 && tcpWrap.injected.Load() == 1 && d.activeLoops.Load() == 1
	})
	if !d.running.Load() {
		t.Fatal("builtinDNS.running flipped to false while TCP loop was still serving")
	}

	tcpReply := dnsExchange(t, d, "tcp", dnsTestQuery("tcp-alive-after-udp-ebadf.example", dnsA, false))
	if tcpReply.flags&15 != 0 || len(tcpReply.answers) != 1 || tcpReply.answers[0].Value != "192.0.2.7" {
		t.Fatalf("TCP query failed while UDP loop exited: %+v", tcpReply)
	}

	// Inject permanent EINVAL into TCP Accept and wake the blocked Accept() once.
	tcpWrap.enqueue(&net.OpError{Op: "accept", Net: "tcp", Err: syscall.EINVAL})
	if conn, dialErr := net.DialTimeout("tcp", addr.String(), time.Second); dialErr == nil {
		_ = conn.Close()
	}

	// serveTCP must exit promptly without backoff spinning, bringing activeLoops to 0 and running to false.
	waitForCondition(t, 2*time.Second, "TCP permanent error exit flips running=false", func() bool {
		return tcpWrap.injected.Load() == 2 && d.activeLoops.Load() == 0 && !d.running.Load()
	})

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("serve loops did not drain promptly after permanent socket errors")
	}
}

// --- probeHub decoupled from caller cancellation / timeout ---

func TestProbeHubDecoupledFromCallerCancelAndTimeout(t *testing.T) {
	t.Run("caller_cancel_does_not_poison_follower_or_cache", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32
		var probeCtxErr atomic.Value

		hub := newProbeHub(2, time.Now, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
			calls.Add(1)
			close(started)
			select {
			case <-release:
				return 55, nil
			case <-ctx.Done():
				probeCtxErr.Store(ctx.Err())
				return 0, ctx.Err()
			}
		})

		ctx1, cancel1 := context.WithCancel(context.Background())
		err1Ch := make(chan error, 1)
		go func() {
			_, _, _, err := hub.Probe(ctx1, "node-a", "http://cp.example/generate_204", 3000, 5*time.Second)
			err1Ch <- err
		}()
		<-started

		type probeOut struct {
			ok    bool
			delay int
			seq   uint64
			err   error
		}
		out2Ch := make(chan probeOut, 1)
		go func() {
			ok, delay, seq, err := hub.Probe(context.Background(), "node-a", "http://cp.example/generate_204", 3000, 5*time.Second)
			out2Ch <- probeOut{ok, delay, seq, err}
		}()

		// Give follower a moment to attach to inflight singleflight, then cancel caller 1.
		time.Sleep(15 * time.Millisecond)
		cancel1()
		if err := <-err1Ch; !errors.Is(err, context.Canceled) {
			t.Fatalf("caller 1 expected context.Canceled, got %v", err)
		}

		// Underlying probe must still be alive; releasing it succeeds for follower & cache.
		close(release)
		out2 := <-out2Ch
		if out2.err != nil || !out2.ok || out2.delay != 55 || out2.seq == 0 {
			t.Fatalf("follower expected healthy probe result, got %+v", out2)
		}
		if v := probeCtxErr.Load(); v != nil {
			t.Fatalf("underlying doProbe context was unexpectedly cancelled: %v", v)
		}

		// Subsequent caller hits healthy cache without triggering another underlying probe.
		ok3, delay3, seq3, err3 := hub.Probe(context.Background(), "node-a", "http://cp.example/generate_204", 3000, 5*time.Second)
		if err3 != nil || !ok3 || delay3 != 55 || seq3 != out2.seq {
			t.Fatalf("cached probe expected (%v, %d, %d, nil), got (%v, %d, %d, %v)", true, 55, out2.seq, ok3, delay3, seq3, err3)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 deduplicated probe call, got %d", calls.Load())
		}
	})

	t.Run("caller_deadline_exceeded_does_not_abort_shared_probe", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32

		hub := newProbeHub(2, time.Now, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
			calls.Add(1)
			close(started)
			select {
			case <-release:
				return 77, nil
			case <-ctx.Done():
				return 0, ctx.Err()
			}
		})

		ctx1, cancel1 := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel1()
		err1Ch := make(chan error, 1)
		go func() {
			_, _, _, err := hub.Probe(ctx1, "node-b", "http://cp.example/generate_204", 3000, 5*time.Second)
			err1Ch <- err
		}()
		<-started

		type probeOut struct {
			ok    bool
			delay int
			seq   uint64
			err   error
		}
		out2Ch := make(chan probeOut, 1)
		go func() {
			ok, delay, seq, err := hub.Probe(context.Background(), "node-b", "http://cp.example/generate_204", 3000, 5*time.Second)
			out2Ch <- probeOut{ok, delay, seq, err}
		}()

		if err := <-err1Ch; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller 1 expected context.DeadlineExceeded, got %v", err)
		}
		close(release)

		out2 := <-out2Ch
		if out2.err != nil || !out2.ok || out2.delay != 77 || out2.seq == 0 {
			t.Fatalf("follower expected healthy probe after caller 1 timeout, got %+v", out2)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 deduplicated probe call, got %d", calls.Load())
		}
	})

	t.Run("generation_stop_cancels_detached_probe_without_leak", func(t *testing.T) {
		genCtx, genCancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		started := make(chan struct{})
		canceled := make(chan struct{})

		hub := newProbeHubWithContext(genCtx, &wg, 2, time.Now, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
			close(started)
			<-ctx.Done()
			close(canceled)
			return 0, ctx.Err()
		})

		callerCtx, callerCancel := context.WithCancel(context.Background())
		doneCaller := make(chan error, 1)
		go func() {
			_, _, _, err := hub.Probe(callerCtx, "node-c", "http://cp.example/generate_204", 3000, 5*time.Second)
			doneCaller <- err
		}()
		<-started
		callerCancel()
		<-doneCaller

		// Cancelling generation context cancels the detached probe and wg.Wait returns cleanly.
		genCancel()
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("detached probe was not cancelled on generation stop")
		}
		wgDone := make(chan struct{})
		go func() {
			wg.Wait()
			close(wgDone)
		}()
		select {
		case <-wgDone:
		case <-time.After(time.Second):
			t.Fatal("probeHub generation WaitGroup did not drain")
		}
	})
}

// --- reconcileInitial failure / timeout must not lock into manual_override ---

type faultClashServer struct {
	mu               sync.Mutex
	proxies          map[string]clashProxyEntry
	delays           map[string]int
	nodeWait         map[string]time.Duration
	failGetProxies   bool
	failSelectGroups map[string]bool
	probeEvents      []string
	srv              *httptest.Server
}

func newFaultClashServer(t *testing.T) *faultClashServer {
	t.Helper()
	f := &faultClashServer{
		proxies:          make(map[string]clashProxyEntry),
		delays:           make(map[string]int),
		nodeWait:         make(map[string]time.Duration),
		failSelectGroups: make(map[string]bool),
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *faultClashServer) handle(w http.ResponseWriter, r *http.Request) {
	escPath := r.URL.EscapedPath()

	if escPath == "/proxies" && r.Method == http.MethodGet {
		f.mu.Lock()
		if f.failGetProxies {
			f.mu.Unlock()
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		cp := make(map[string]clashProxyEntry, len(f.proxies))
		for k, v := range f.proxies {
			cp[k] = v
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashProxiesResp{Proxies: cp})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && strings.HasSuffix(escPath, "/delay") && r.Method == http.MethodGet {
		encName := strings.TrimSuffix(strings.TrimPrefix(escPath, "/proxies/"), "/delay")
		name, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		wait := f.nodeWait[name]
		f.probeEvents = append(f.probeEvents, "start:"+name)
		f.mu.Unlock()
		if wait > 0 {
			time.Sleep(wait)
		}
		f.mu.Lock()
		delay, ok := f.delays[name]
		f.probeEvents = append(f.probeEvents, "end:"+name)
		f.mu.Unlock()
		if !ok || delay <= 0 {
			http.Error(w, `{"message":"timeout"}`, http.StatusGatewayTimeout)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(clashDelayResp{Delay: delay})
		return
	}

	if strings.HasPrefix(escPath, "/proxies/") && r.Method == http.MethodPut {
		encName := strings.TrimPrefix(escPath, "/proxies/")
		groupName, err := url.PathUnescape(encName)
		if err != nil {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		var body struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		if f.failSelectGroups[groupName] {
			f.mu.Unlock()
			http.Error(w, "select failed", http.StatusInternalServerError)
			return
		}
		entry := f.proxies[groupName]
		entry.Name = groupName
		entry.Now = body.Name
		f.proxies[groupName] = entry
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.NotFound(w, r)
}

func (f *faultClashServer) setProxy(tag, now string) {
	f.mu.Lock()
	f.proxies[tag] = clashProxyEntry{Name: tag, Type: "Selector", Now: now}
	f.mu.Unlock()
}

func (f *faultClashServer) getNow(tag string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.proxies[tag].Now
}

func (f *faultClashServer) setDelay(node string, delay int) {
	f.mu.Lock()
	f.delays[node] = delay
	f.mu.Unlock()
}

func TestFallbackReconcileInitialFailureAndTimeoutNoFalseManualOverride(t *testing.T) {
	baseSpec := func() *fallbackspec.Spec {
		return &fallbackspec.Spec{
			Version: 1,
			Groups: []fallbackspec.GroupSpec{
				{
					Tag:                 "G",
					Kind:                "region",
					Members:             []string{"A", "B"},
					URL:                 "http://cp.example/generate_204",
					IntervalSec:         60,
					TimeoutMs:           1000,
					MaxFailedTimes:      2,
					RecoverSuccessTimes: 1,
					SwitchCooldownSec:   1,
					AutoFailback:        true,
					ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
				},
			},
		}
	}

	t.Run("reset_new_config_all_unhealthy_marks_degraded_no_manual_override", func(t *testing.T) {
		fc := newFaultClashServer(t)
		fc.setProxy("G", "B")
		fc.setDelay("A", 0)
		fc.setDelay("B", 0)

		ctrl := NewFallbackController(NewLogBuffer(100))
		t0 := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		ctrl.clock = func() time.Time { return t0.Add(time.Duration(offset.Load()) * time.Second) }

		ctx := context.Background()
		ctrl.Apply(ctx, baseSpec(), "sha-v2", clashAPIInfo{Listen: fc.srv.URL}, true)
		defer ctrl.Stop()

		waitForCondition(t, 2*time.Second, "startup reconcile all-unhealthy", func() bool {
			snap := ctrl.StatusSnapshot()
			return len(snap.Groups) == 1 && snap.Groups[0].LastReason != "initialized"
		})
		st := ctrl.StatusSnapshot().Groups[0]
		if st.Mode != fallbackModeDegraded || st.ExpectedNow != "B" || st.ActualNow != "B" {
			t.Fatalf("expected degraded with expected=B actual=B, got %+v", st)
		}

		// Next periodic tick must NOT misclassify B != A as manual_override.
		offset.Add(61)
		ctrl.runOnce(ctx, true)
		st = ctrl.StatusSnapshot().Groups[0]
		if st.Mode != fallbackModeDegraded {
			t.Fatalf("expected mode to stay degraded (not manual_override), got %+v", st)
		}

		// When primary A recovers, degraded scan switches back to A automatically.
		fc.setDelay("A", 35)
		offset.Add(61)
		ctrl.runOnce(ctx, true)
		st = ctrl.StatusSnapshot().Groups[0]
		if st.Mode != fallbackModeAuto || st.ExpectedNow != "A" || st.ActualNow != "A" || fc.getNow("G") != "A" {
			t.Fatalf("expected clean recovery to A, got status=%+v selector=%q", st, fc.getNow("G"))
		}
	})

	t.Run("reset_new_config_select_failure_keeps_actual_no_manual_override", func(t *testing.T) {
		fc := newFaultClashServer(t)
		fc.setProxy("G", "B")
		fc.setDelay("A", 20)
		fc.setDelay("B", 30)
		fc.mu.Lock()
		fc.failSelectGroups["G"] = true
		fc.mu.Unlock()

		ctrl := NewFallbackController(NewLogBuffer(100))
		t0 := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		ctrl.clock = func() time.Time { return t0.Add(time.Duration(offset.Load()) * time.Second) }

		ctx := context.Background()
		ctrl.Apply(ctx, baseSpec(), "sha-v3", clashAPIInfo{Listen: fc.srv.URL}, true)
		defer ctrl.Stop()

		waitForCondition(t, 2*time.Second, "startup reconcile select failure", func() bool {
			snap := ctrl.StatusSnapshot()
			return len(snap.Groups) == 1 && snap.Groups[0].LastReason == "startup_reset_failed"
		})
		st := ctrl.StatusSnapshot().Groups[0]
		if st.Mode != fallbackModeFailover || st.ExpectedNow != "B" || st.ActualNow != "B" {
			t.Fatalf("expected failover aligned to B after startup select failure, got %+v", st)
		}

		// Once Clash API PUT succeeds, the next periodic cycle auto-failbacks to A instead of locking manual_override.
		fc.mu.Lock()
		fc.failSelectGroups["G"] = false
		fc.mu.Unlock()
		offset.Add(61)
		ctrl.runOnce(ctx, true)
		st = ctrl.StatusSnapshot().Groups[0]
		if st.Mode != fallbackModeAuto || st.ExpectedNow != "A" || st.ActualNow != "A" || fc.getNow("G") != "A" {
			t.Fatalf("expected automatic failback to A without manual_override, got status=%+v selector=%q", st, fc.getNow("G"))
		}
	})

	t.Run("reconcile_initial_timeout_defers_reconcile_to_first_reachable_tick", func(t *testing.T) {
		fc := newFaultClashServer(t)
		fc.setProxy("G", "B")
		fc.setDelay("A", 20)
		fc.setDelay("B", 30)
		fc.mu.Lock()
		fc.failGetProxies = true
		fc.mu.Unlock()

		logs := NewLogBuffer(100)
		ctrl := NewFallbackController(logs)
		ctrl.initialReconcileTimeout = 60 * time.Millisecond
		ctrl.initialReconcilePoll = 10 * time.Millisecond

		ctx := context.Background()
		ctrl.Apply(ctx, baseSpec(), "sha-v4", clashAPIInfo{Listen: fc.srv.URL}, false)
		defer ctrl.Stop()

		// Wait until initial startup reconcile times out and logs deferral.
		waitForCondition(t, 2*time.Second, "initial reconcile deferral log", func() bool {
			for _, row := range logs.Query("", "", 20) {
				if strings.Contains(row.Message, "initial fallback reconcile deferred") {
					return true
				}
			}
			return false
		})

		// Clash API becomes reachable; first periodic tick must defer-reconcile B instead
		// of misclassifying B != A as manual_override.
		fc.mu.Lock()
		fc.failGetProxies = false
		fc.mu.Unlock()
		ctrl.runOnce(ctx, true)

		st := ctrl.StatusSnapshot().Groups[0]
		if st.Mode == fallbackModeManualOverride {
			t.Fatalf("deferred initial reconcile must not trigger false manual_override: %+v", st)
		}
		// Because AutoFailback=true, RecoverSuccessTimes=1, and A is healthy, deferred reconcile
		// aligned to B (failover) and immediately allowed failback to A on the same or next tick.
		if st.Mode != fallbackModeAuto || fc.getNow("G") != "A" {
			t.Fatalf("expected clean failback to A after deferred reconcile, got status=%+v selector=%q", st, fc.getNow("G"))
		}
	})
}

// --- Resume(ctx, "") triggers bottom-up background evaluation across gen.layers ---

func TestFallbackResumeAllRespectsTopologicalLayers(t *testing.T) {
	fc := newFaultClashServer(t)
	fc.setProxy("US", "us-1")
	fc.setProxy("AI", "JP")
	fc.setDelay("us-1", 0)
	fc.setDelay("us-2", 0)
	fc.setDelay("JP", 25)
	// Delay child probes so that if parent AI resumed concurrently with US, AI would
	// race ahead, see US still non-degraded, and erroneously switch traffic to dead US.
	fc.mu.Lock()
	fc.nodeWait["us-1"] = 45 * time.Millisecond
	fc.nodeWait["us-2"] = 45 * time.Millisecond
	fc.mu.Unlock()

	ctrl := NewFallbackController(NewLogBuffer(100))
	t0 := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	var offset atomic.Int64
	ctrl.clock = func() time.Time { return t0.Add(time.Duration(offset.Load()) * time.Second) }

	spec := &fallbackspec.Spec{
		Version: 1,
		Groups: []fallbackspec.GroupSpec{
			{
				Tag:                 "AI",
				Kind:                "service",
				Members:             []string{"US", "JP"},
				URL:                 "http://cp.example/generate_204",
				IntervalSec:         60,
				TimeoutMs:           1000,
				MaxFailedTimes:      1,
				RecoverSuccessTimes: 1,
				SwitchCooldownSec:   1,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
			{
				Tag:                 "US",
				Kind:                "region",
				Members:             []string{"us-1", "us-2"},
				URL:                 "http://cp.example/generate_204",
				IntervalSec:         60,
				TimeoutMs:           1000,
				MaxFailedTimes:      1,
				RecoverSuccessTimes: 1,
				SwitchCooldownSec:   1,
				AutoFailback:        true,
				ManualOverrideMode:  fallbackspec.ManualOverrideRescue,
			},
		},
	}

	ctx := context.Background()
	ctrl.Apply(ctx, spec, "sha-topo", clashAPIInfo{Listen: fc.srv.URL}, false)
	defer ctrl.Stop()

	waitForCondition(t, 2*time.Second, "initial reconcile nested groups", func() bool {
		snap := ctrl.StatusSnapshot()
		return len(snap.Groups) == 2 && snap.Groups[0].LastReason != "initialized" && snap.Groups[1].LastReason != "initialized"
	})

	// Place both child (US) and parent (AI) into manual_override:
	// US on dead us-1 (previously expected us-2 or manually overridden), AI on healthy JP.
	ctrl.mu.Lock()
	ctrl.groups["US"].mode = fallbackModeManualOverride
	ctrl.groups["US"].expectedNow = "us-1"
	ctrl.groups["US"].actualNow = "us-1"
	ctrl.groups["AI"].mode = fallbackModeManualOverride
	ctrl.groups["AI"].expectedNow = "JP"
	ctrl.groups["AI"].actualNow = "JP"
	ctrl.mu.Unlock()

	fc.mu.Lock()
	fc.probeEvents = nil
	fc.mu.Unlock()

	resumed, err := ctrl.Resume(ctx, "")
	if err != nil {
		t.Fatalf("Resume(all) failed: %v", err)
	}
	if resumed != 2 {
		t.Fatalf("expected 2 resumed groups, got %d", resumed)
	}

	// Background loop wakes on Resume and evaluates Layer 0 (US) before Layer 1 (AI).
	waitForCondition(t, 2*time.Second, "background layered evaluation after Resume(all)", func() bool {
		fc.mu.Lock()
		sawParentEnd := false
		for _, ev := range fc.probeEvents {
			if ev == "end:JP" {
				sawParentEnd = true
				break
			}
		}
		fc.mu.Unlock()
		if !sawParentEnd {
			return false
		}
		for _, g := range ctrl.StatusSnapshot().Groups {
			if g.Tag == "US" && g.Mode == fallbackModeDegraded {
				return true
			}
		}
		return false
	})

	snap := ctrl.StatusSnapshot()
	byTag := make(map[string]FallbackGroupStatus, len(snap.Groups))
	for _, g := range snap.Groups {
		byTag[g.Tag] = g
	}
	if byTag["US"].Mode != fallbackModeDegraded {
		t.Fatalf("expected child US to be degraded after Resume(all), got %+v", byTag["US"])
	}
	if byTag["AI"].Mode != fallbackModeFailover || byTag["AI"].ExpectedNow != "JP" || fc.getNow("AI") != "JP" {
		t.Fatalf("expected parent AI to observe US degraded and stay on JP, got status=%+v selector=%q", byTag["AI"], fc.getNow("AI"))
	}

	// Verify strict layer ordering: both child probes finished before parent probed JP.
	fc.mu.Lock()
	events := append([]string(nil), fc.probeEvents...)
	fc.mu.Unlock()
	lastChildEnd := -1
	firstParentStart := -1
	for i, ev := range events {
		if ev == "end:us-1" || ev == "end:us-2" {
			lastChildEnd = i
		}
		if ev == "start:JP" && firstParentStart == -1 {
			firstParentStart = i
		}
	}
	if lastChildEnd == -1 || firstParentStart == -1 || lastChildEnd > firstParentStart {
		t.Fatalf("expected Layer 0 (US) probes to complete before Layer 1 (AI) probes JP; events=%v", events)
	}
}
