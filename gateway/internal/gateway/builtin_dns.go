package gateway

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type builtinDNS struct {
	cfg     builtinDNSConfig
	rules   dnsRuleStore
	log     dnsQueryLog
	cache   dnsCache
	tcp     net.Listener
	udp     *net.UDPConn
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running atomic.Bool
}

func newBuiltinDNS(cfg builtinDNSConfig) *builtinDNS {
	d := &builtinDNS{cfg: cfg}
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
	if _, err := net.ResolveUDPAddr("udp", d.cfg.Upstream); err != nil {
		return err
	}
	tcp, err := net.Listen("tcp", d.cfg.Listen)
	if err != nil {
		return err
	}
	addr := tcp.Addr().(*net.TCPAddr)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
	if err != nil {
		tcp.Close()
		return err
	}
	d.tcp, d.udp = tcp, udp
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.log.entries = make([]dnsLogEntry, d.cfg.LogCapacity)
	d.cache.entries = make(map[string]dnsCacheEntry)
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
	d.tcp.Close()
	d.udp.Close()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *builtinDNS) serveUDP() {
	defer d.wg.Done()
	defer d.running.Store(false)
	slots := make(chan struct{}, 256)
	buf := make([]byte, 65535)
	for {
		n, addr, err := d.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			pkt := append([]byte(nil), buf[:n]...)
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-slots }()
				if out := d.resolve(pkt, addr.Addr().Unmap().String(), "udp"); out != nil {
					d.udp.SetWriteDeadline(time.Now().Add(3 * time.Second))
					d.udp.WriteToUDPAddrPort(out, addr)
				}
			}()
		default: // bounded overload: let the client retry
		}
	}
}

func (d *builtinDNS) serveTCP() {
	defer d.wg.Done()
	defer d.running.Store(false)
	slots := make(chan struct{}, 128)
	for {
		conn, err := d.tcp.Accept()
		if err != nil {
			return
		}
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

func (d *builtinDNS) exchange(ctx context.Context, network string, pkt []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, d.cfg.Upstream)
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

func (d *builtinDNS) forward(network string, pkt []byte, q dnsMessage) ([]byte, dnsMessage, bool, error) {
	var key string
	var generation uint64
	if network == "udp" && len(pkt) == q.end && q.class == 1 && (q.qtype == dnsA || q.qtype == dnsAAAA) {
		key = string(pkt[2:])
		var cached []byte
		cached, generation = d.cache.lookup(key, q)
		if cached != nil {
			m, err := parseDNS(cached, true)
			return cached, m, true, err
		}
	}
	ctx, cancel := context.WithTimeout(d.ctx, d.cfg.Timeout)
	defer cancel()
	for {
		out, err := d.exchange(ctx, network, pkt)
		if err != nil {
			return nil, dnsMessage{}, false, err
		}
		if len(out) < 12 || dnsBE.Uint16(out) != q.id || out[2]&0x80 == 0 {
			return nil, dnsMessage{}, false, errDNSWire
		}
		if network == "udp" && out[2]&2 != 0 {
			network = "tcp"
			continue
		}
		m, err := parseDNS(out, true)
		if err != nil || m.name != q.name || m.qtype != q.qtype || m.class != q.class {
			return nil, m, false, errDNSWire
		}
		if key != "" {
			d.cache.put(key, generation, q, m, out)
		}
		return out, m, false, nil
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
		entry.Reason, entry.Upstream, entry.Status = "Upstream", d.cfg.Upstream, "forwarded"
		var m dnsMessage
		out, m, entry.Cached, err = d.forward(network, pkt, q)
		if err != nil {
			entry.Status, entry.RCode, entry.Reason = "servfail", "SERVFAIL", "UpstreamError"
			out = q.reply(pkt, 2, nil)
		} else {
			entry.RCode = dnsRCode(m.flags & 15)
			entry.Answer = m.answers
			switch entry.RCode {
			case "NXDOMAIN":
				entry.Status = "nxdomain"
			case "SERVFAIL":
				entry.Status = "servfail"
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
