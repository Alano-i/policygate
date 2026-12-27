package devices

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func generateTestEd25519Key(t *testing.T, passphrase string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var block *pem.Block
	if passphrase != "" {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test-openwrt", []byte(passphrase))
	} else {
		block, err = ssh.MarshalPrivateKey(priv, "test-openwrt")
	}
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), sshPub
}

func generateTestHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func generateTestRSAHostSigner(t *testing.T) ssh.Signer {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type mockOpenWrtSSHOpts struct {
	user          string
	pubKey        ssh.PublicKey
	password      string
	keyboardInter bool
	hostSigners   []ssh.Signer
	output        string
	delay         time.Duration
	onExec        func(cmd string) string
}

type mockOpenWrtSSHServer struct {
	host        string
	port        int
	listenAddr  string
	calls       atomic.Int32
	mu          sync.Mutex
	hostSigners []ssh.Signer
	closeFn     func()
}

func (s *mockOpenWrtSSHServer) dialContext(ctx context.Context, network, _ string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, network, s.listenAddr)
}

func startMockOpenWrtSSH(t *testing.T, opts mockOpenWrtSSHOpts) *mockOpenWrtSSHServer {
	t.Helper()
	if opts.user == "" {
		opts.user = "root"
	}
	signers := opts.hostSigners
	if len(signers) == 0 {
		signers = []ssh.Signer{generateTestHostSigner(t)}
	}

	srv := &mockOpenWrtSSHServer{hostSigners: append([]ssh.Signer(nil), signers...)}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	srv.host = host
	srv.port = port
	srv.listenAddr = ln.Addr().String()

	stopCh := make(chan struct{})
	srv.closeFn = func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
		_ = ln.Close()
	}
	t.Cleanup(srv.closeFn)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.calls.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				cfg := &ssh.ServerConfig{}
				if opts.pubKey != nil {
					cfg.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
						if meta.User() != opts.user {
							return nil, fmt.Errorf("bad user")
						}
						if !bytes.Equal(key.Marshal(), opts.pubKey.Marshal()) {
							return nil, fmt.Errorf("bad key")
						}
						return nil, nil
					}
				}
				if opts.password != "" && !opts.keyboardInter {
					cfg.PasswordCallback = func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
						if meta.User() == opts.user && string(pass) == opts.password {
							return nil, nil
						}
						return nil, fmt.Errorf("bad password")
					}
				}
				if opts.password != "" && opts.keyboardInter {
					cfg.KeyboardInteractiveCallback = func(meta ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
						if meta.User() != opts.user {
							return nil, fmt.Errorf("bad user")
						}
						ans, err := client(meta.User(), "", []string{"Password: "}, []bool{false})
						if err != nil || len(ans) != 1 || ans[0] != opts.password {
							return nil, fmt.Errorf("bad kbd-interactive")
						}
						return nil, nil
					}
				}
				srv.mu.Lock()
				curSigners := append([]ssh.Signer(nil), srv.hostSigners...)
				srv.mu.Unlock()
				for _, s := range curSigners {
					cfg.AddHostKey(s)
				}

				sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "session" {
						_ = ch.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					channel, creqs, err := ch.Accept()
					if err != nil {
						return
					}
					for req := range creqs {
						if req.Type != "exec" {
							_ = req.Reply(false, nil)
							continue
						}
						var payload struct{ Command string }
						if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
							_ = req.Reply(false, nil)
							return
						}
						_ = req.Reply(true, nil)
						if opts.delay > 0 {
							select {
							case <-time.After(opts.delay):
							case <-stopCh:
								channel.Close()
								return
							}
						}
						out := opts.output
						if opts.onExec != nil {
							out = opts.onExec(payload.Command)
						}
						_, _ = io.WriteString(channel, out)
						_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						channel.Close()
						return
					}
				}
			}(conn)
		}
	}()

	return srv
}

func formatOpenWrtCollectFixture(motd string, leases, arp, uci *string) string {
	var b strings.Builder
	if motd != "" {
		b.WriteString(motd)
		if !strings.HasSuffix(motd, "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString(owrtMarkBegin + "\n")
	b.WriteString(owrtMarkLeases + "\n")
	if leases != nil {
		b.WriteString(owrtMarkPresent + "\n")
		b.WriteString(*leases)
		b.WriteByte('\n')
	}
	b.WriteString(owrtMarkARP + "\n")
	if arp != nil {
		b.WriteString(owrtMarkPresent + "\n")
		b.WriteString(*arp)
		b.WriteByte('\n')
	}
	b.WriteString(owrtMarkUCIDHCP + "\n")
	if uci != nil {
		b.WriteString(owrtMarkPresent + "\n")
		b.WriteString(*uci)
		b.WriteByte('\n')
	}
	b.WriteString(owrtMarkEnd + "\n")
	return b.String()
}

func strPtr(s string) *string { return &s }

func TestParseOpenWrtEndpoint(t *testing.T) {
	cases := []struct {
		rawHost, rawUser string
		rawPort          int
		wantHost, wantU  string
		wantPort         int
		wantErr          bool
	}{
		{"192.168.1.1", "", 0, "192.168.1.1", "root", 22, false},
		{"router.lan", "admin", 2222, "router.lan", "admin", 2222, false},
		{"[fd00::1]", "", 0, "fd00::1", "root", 22, false},
		{"fd00::1", "", 2200, "fd00::1", "root", 2200, false},
		{"[fd00::1]:2222", "", 0, "fd00::1", "root", 2222, false},
		{"192.0.2.1:2222", "", 22, "192.0.2.1", "root", 2222, false},
		{"ops@192.0.2.1:2222", "root", 22, "192.0.2.1", "ops", 2222, false},
		{"http://192.168.1.1", "", 22, "", "", 0, true},
		{"192.168.1.1/path", "", 22, "", "", 0, true},
		{"192.168.1.1", "bad user", 22, "", "", 0, true},
		{"192.168.1.1", "root", 70000, "", "", 0, true},
		{"192.0.2.1:2222", "root", 2200, "", "", 0, true},
		{"127.0.0.1", "root", 22, "", "", 0, true},
		{"::1", "root", 22, "", "", 0, true},
		{"[::1]:22", "root", 22, "", "", 0, true},
		{"::ffff:127.0.0.1", "root", 22, "", "", 0, true},
		{"[::ffff:127.0.0.1]:22", "root", 22, "", "", 0, true},
		{"169.254.169.254", "root", 22, "", "", 0, true},
		{"fe80::1", "root", 22, "", "", 0, true},
		{"0.0.0.0", "root", 22, "", "", 0, true},
		{"::", "root", 22, "", "", 0, true},
		{"224.0.0.1", "root", 22, "", "", 0, true},
		{"fd00:ec2::254", "root", 22, "", "", 0, true},
		{"localhost", "root", 22, "", "", 0, true},
		{"10.0.0.1", "root", 22, "10.0.0.1", "root", 22, false},
	}
	for _, tc := range cases {
		h, p, u, err := ParseOpenWrtEndpoint(tc.rawHost, tc.rawPort, tc.rawUser)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for (%q, %d, %q), got (%q, %d, %q)", tc.rawHost, tc.rawPort, tc.rawUser, h, p, u)
			}
			continue
		}
		if err != nil || h != tc.wantHost || p != tc.wantPort || u != tc.wantU {
			t.Fatalf("ParseOpenWrtEndpoint(%q, %d, %q) = (%q, %d, %q, %v), want (%q, %d, %q)", tc.rawHost, tc.rawPort, tc.rawUser, h, p, u, err, tc.wantHost, tc.wantPort, tc.wantU)
		}
	}
}

func TestOpenWrtThreeSourceParserAndEdgeCases(t *testing.T) {
	leases := strings.Join([]string{
		"# comment line",
		"1735200000 AA:BB:CC:DD:EE:01 192.0.2.10 dhcp-tv 01:aa:bb:cc:dd:ee:01",
		"0 aa-bb-cc-dd-ee-02 192.0.2.11 * *",
		"1735200000 000100012a3b4c5d6e7f 2001:db8::25 ipv6-laptop *",
		"1735200000 aa:bb:cc:dd:ee:03 192.0.2.12 phone-old *",
		"1735200000 aa:bb:cc:dd:ee:03 192.0.2.12 phone-dup *",
		"badline not-a-timestamp aa:bb:cc:dd:ee:09 192.0.2.99 invalid",
		"1735200000 aa:bb:cc:dd:ee:04 127.0.0.1 loopback-ignored *",
	}, "\n")

	arp := strings.Join([]string{
		"IP address       HW type     Flags       HW address            Mask     Device",
		"192.0.2.10       0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan",
		"192.0.2.11       0x1         0x6         aa:bb:cc:dd:ee:02     *        br-lan",
		"192.0.2.13       0x1         0x2         aa:bb:cc:dd:ee:05     *        br-iot",
		"192.0.2.14       0x1         0x2         aa:bb:cc:dd:ee:06     *        br-lan",
		"192.0.2.15       0x1         0x0         aa:bb:cc:dd:ee:07     *        br-lan",
		"192.0.2.16       0x1         0x2         00:00:00:00:00:00     *        br-lan",
		"192.0.2.17       0x1         0x2         aa:bb:cc:dd:ee:31     *        br-lan",
		"192.0.2.18       0x1         0x2         aa:bb:cc:dd:ee:32     *        br-lan",
	}, "\n")

	uci := strings.Join([]string{
		"config dnsmasq",
		"    option domain 'lan'",
		"config dhcp 'lan'",
		"    option interface 'lan'",
		"config host",
		"    option name '客厅 Apple TV #1' # inline comment",
		"    option ip '192.0.2.10'",
		"    option mac 'AA:BB:CC:DD:EE:01'",
		"config 'host' 'maconly'",
		"    option name \"书房 MacBook\"",
		"    option mac 'aa:bb:cc:dd:ee:02 aa-bb-cc-dd-ee-05'",
		"    list mac 'aa:bb:cc:dd:ee:99'",
		"config host 'commamacs'",
		"    option name '双网卡工作站'",
		"    option mac 'aa:bb:cc:dd:ee:31,AA-BB-CC-DD-EE-32'",
		"config host",
		"    option name 'NAS-Offline'",
		"    option ip '192.0.2.20'",
		"    option mac 'aa:bb:cc:dd:ee:20'",
		"config host",
		"    option name 'Ignored-IP'",
		"    option ip 'ignore'",
	}, "\n")

	ow := OpenWrt{}
	raw := formatOpenWrtCollectFixture("BusyBox MOTD banner\nWelcome to OpenWrt", strPtr(leases), strPtr(arp), strPtr(uci))
	clients, sources, err := ow.parseCollectOutput(raw)
	if err != nil {
		t.Fatalf("parseCollectOutput failed: %v", err)
	}
	if sources["dhcp_leases"] != true || sources["arp"] != true || sources["uci_dhcp"] != true {
		t.Fatalf("unexpected sources_present: %+v", sources)
	}

	// 192.0.2.10: UCI static name overrides DHCP hostname while preserving hostname, network, online
	c10 := clients["192.0.2.10"]
	if api.S(c10, "name") != "客厅 Apple TV #1" || api.S(c10, "hostname") != "dhcp-tv" || api.S(c10, "mac") != "aa:bb:cc:dd:ee:01" || api.S(c10, "network") != "br-lan" || c10["online"] != true {
		t.Fatalf("unexpected 192.0.2.10 entry: %+v", c10)
	}
	// 192.0.2.11: hostname '*' skipped, enriched by staticByMAC, flags 0x6 kept online
	c11 := clients["192.0.2.11"]
	if api.S(c11, "name") != "书房 MacBook" || api.S(c11, "hostname") != "" || c11["online"] != true {
		t.Fatalf("unexpected 192.0.2.11 entry: %+v", c11)
	}
	// 2001:db8::25: IPv6 odhcpd DUID lease kept with empty mac
	cV6 := clients["2001:db8::25"]
	if api.S(cV6, "name") != "ipv6-laptop" || api.S(cV6, "mac") != "" {
		t.Fatalf("unexpected IPv6 entry: %+v", cV6)
	}
	// 192.0.2.13: ARP-only IP enriched by multi-MAC staticByMAC
	c13 := clients["192.0.2.13"]
	if api.S(c13, "name") != "书房 MacBook" || api.S(c13, "network") != "br-iot" || c13["online"] != true {
		t.Fatalf("unexpected 192.0.2.13 entry: %+v", c13)
	}
	// 192.0.2.14: pure unnamed ARP entry kept with mac/network/online
	c14 := clients["192.0.2.14"]
	if api.S(c14, "name") != "" || api.S(c14, "hostname") != "" || api.S(c14, "mac") != "aa:bb:cc:dd:ee:06" || c14["online"] != true {
		t.Fatalf("unexpected 192.0.2.14 entry: %+v", c14)
	}
	// 192.0.2.15 (flags 0x0) and 192.0.2.16 (00:00:00:00:00:00) and 127.0.0.1 must be filtered
	for _, excluded := range []string{"192.0.2.15", "192.0.2.16", "127.0.0.1", "192.0.2.99"} {
		if clients[excluded] != nil {
			t.Fatalf("expected %s to be filtered, got %+v", excluded, clients[excluded])
		}
	}
	// 192.0.2.20: offline UCI static host
	c20 := clients["192.0.2.20"]
	if api.S(c20, "name") != "NAS-Offline" || api.S(c20, "source") != "openwrt-uci-host" || c20["online"] != false {
		t.Fatalf("unexpected 192.0.2.20 entry: %+v", c20)
	}
	// 192.0.2.17 & 192.0.2.18: comma-separated UCI option mac maps both NICs to static name
	for _, ip := range []string{"192.0.2.17", "192.0.2.18"} {
		if api.S(clients[ip], "name") != "双网卡工作站" {
			t.Fatalf("expected comma-separated MAC device %s to get name '双网卡工作站', got %+v", ip, clients[ip])
		}
	}
}

func TestOpenWrtMissingSourcesAndTruncation(t *testing.T) {
	ow := OpenWrt{}
	arpOnly := "IP address HW type Flags HW address Mask Device\n192.0.2.50 0x1 0x2 aa:bb:cc:dd:ee:50 * br-lan"
	uciOnly := "config host\n option name 'Printer'\n option ip '192.0.2.51'\n option mac 'aa:bb:cc:dd:ee:51'"
	leasesOnly := "1735200000 aa:bb:cc:dd:ee:52 192.0.2.52 tablet *"

	// Missing dhcp.leases (ARP + UCI)
	clients, src, err := ow.parseCollectOutput(formatOpenWrtCollectFixture("", nil, strPtr(arpOnly), strPtr(uciOnly)))
	if err != nil || src["dhcp_leases"] != false || src["arp"] != true || src["uci_dhcp"] != true || len(clients) != 2 {
		t.Fatalf("ARP+UCI degradation failed: err=%v src=%+v clients=%+v", err, src, clients)
	}

	// Missing /etc/config/dhcp (leases + ARP)
	clients, src, err = ow.parseCollectOutput(formatOpenWrtCollectFixture("", strPtr(leasesOnly), strPtr(arpOnly), nil))
	if err != nil || src["uci_dhcp"] != false || len(clients) != 2 {
		t.Fatalf("leases+ARP degradation failed: err=%v src=%+v", err, src)
	}

	// ARP only
	clients, src, err = ow.parseCollectOutput(formatOpenWrtCollectFixture("", nil, strPtr(arpOnly), nil))
	if err != nil || len(clients) != 1 {
		t.Fatalf("ARP-only degradation failed: err=%v clients=%+v", err, clients)
	}

	// All 3 missing -> error
	if _, _, err := ow.parseCollectOutput(formatOpenWrtCollectFixture("", nil, nil, nil)); err == nil {
		t.Fatal("expected error when all 3 files are missing")
	}

	// Truncated output missing __PG_OWRT_END__ -> error
	trunc := owrtMarkBegin + "\n" + owrtMarkLeases + "\n" + owrtMarkPresent + "\n" + leasesOnly + "\n" + owrtMarkARP + "\n" + owrtMarkUCIDHCP + "\n"
	if _, _, err := ow.parseCollectOutput(trunc); err == nil {
		t.Fatal("expected error for truncated output missing end marker")
	}
}

func TestOpenWrtSSHLoopbackAuthTOFUAndSamples(t *testing.T) {
	privPEM, pubKey := generateTestEd25519Key(t, "")
	encPEM, _ := generateTestEd25519Key(t, "passphrase-not-supported")

	// Encrypted passphrase key rejected with clear Chinese hint
	if _, _, err := ValidatePrivateKey(encPEM); err == nil || !strings.Contains(err.Error(), "带口令") {
		t.Fatalf("expected passphrase rejection error, got %v", err)
	}

	leases := strings.Join([]string{
		"1735200000 aa:bb:cc:dd:ee:01 192.0.2.31 tv-box *",
		"1735200000 aa:bb:cc:dd:ee:02 192.0.2.32 macbook *",
		"1735200000 aa:bb:cc:dd:ee:03 192.0.2.33 ipad *",
		"1735200000 aa:bb:cc:dd:ee:04 192.0.2.34 watch *",
		"1735200000 aa:bb:cc:dd:ee:05 192.0.2.35 switch *",
		"1735200000 aa:bb:cc:dd:ee:06 192.0.2.36 speaker *",
	}, "\n")
	arp := strings.Join([]string{
		"IP address HW type Flags HW address Mask Device",
		"192.0.2.31 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan",
		"192.0.2.35 0x1 0x2 aa:bb:cc:dd:ee:05 * br-lan",
		"192.0.2.39 0x1 0x2 aa:bb:cc:dd:ee:09 * br-lan",
	}, "\n")
	fixture := formatOpenWrtCollectFixture("", strPtr(leases), strPtr(arp), nil)

	// 1. Key auth (pasted + managed + path) + Dropbear multi-algorithm (Ed25519 + RSA)
	hostEd := generateTestHostSigner(t)
	hostRSA := generateTestRSAHostSigner(t)
	var seenCmd string
	var cmdMu sync.Mutex
	srv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:        "root",
		pubKey:      pubKey,
		hostSigners: []ssh.Signer{hostEd, hostRSA},
		onExec: func(cmd string) string {
			cmdMu.Lock()
			seenCmd = cmd
			cmdMu.Unlock()
			return fixture
		},
	})

	secDir := t.TempDir()
	khPath := filepath.Join(secDir, "openwrt_known_hosts")
	ow := OpenWrt{
		Host:           "192.0.2.30",
		Port:           22,
		Username:       "root",
		AuthMode:       OpenWrtAuthModeKey,
		KeySource:      OpenWrtKeySourcePasted,
		PrivateKey:     privPEM,
		SecretsDir:     secDir,
		KnownHostsPath: khPath,
		DialContext:    srv.dialContext,
	}

	// First contact with trustUnknown=false fails
	if _, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err == nil {
		t.Fatal("expected untrusted host error when trustUnknown=false")
	}

	// First contact with trustUnknown=true enrolls TOFU key at 0600
	res, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
	if err != nil {
		t.Fatalf("key probe failed: %v", err)
	}
	if !res.HostKeySaved || res.HostKeyMismatch || len(res.Clients) != 7 || res.NamedCount != 6 || len(res.SampleDevices) != 5 {
		t.Fatalf("unexpected probe result: %+v", res)
	}
	cmdMu.Lock()
	if seenCmd != openwrtCollectCmd {
		cmdMu.Unlock()
		t.Fatalf("remote command deviated from compile-time constant")
	}
	cmdMu.Unlock()
	// Sample preview must place named+online first (192.0.2.31, 192.0.2.35)
	if res.SampleDevices[0]["ip"] != "192.0.2.31" || res.SampleDevices[1]["ip"] != "192.0.2.35" {
		t.Fatalf("unexpected sample ordering: %+v", res.SampleDevices)
	}
	if fi, err := os.Stat(khPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 openwrt_known_hosts, err=%v mode=%v", err, fi.Mode())
	}

	// Second contact passes without re-saving
	res2, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false})
	if err != nil || res2.HostKeySaved {
		t.Fatalf("second verified probe failed: res=%+v err=%v", res2, err)
	}

	// Managed key source test
	if err := os.MkdirAll(filepath.Join(secDir, "ssh"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(filepath.Join(secDir, "ssh/id_ed25519"), []byte(privPEM)); err != nil {
		t.Fatal(err)
	}
	owManaged := OpenWrt{
		Host: "192.0.2.30", Port: 22, Username: "root",
		AuthMode: OpenWrtAuthModeKey, KeySource: OpenWrtKeySourceManaged,
		SecretsDir: secDir, KnownHostsPath: khPath,
		DialContext: srv.dialContext,
	}
	if _, err := owManaged.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil {
		t.Fatalf("managed key probe failed: %v", err)
	}

	// Path key source test (and symlink rejection)
	keyPath := filepath.Join(secDir, "custom_id")
	if err := store.AtomicWrite(keyPath, []byte(privPEM)); err != nil {
		t.Fatal(err)
	}
	owPath := OpenWrt{
		Host: "192.0.2.30", Port: 22, Username: "root",
		AuthMode: OpenWrtAuthModeKey, KeySource: OpenWrtKeySourcePath, KeyPath: keyPath,
		SecretsDir: secDir, KnownHostsPath: khPath,
		DialContext: srv.dialContext,
	}
	if _, err := owPath.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil {
		t.Fatalf("path key probe failed: %v", err)
	}
	symPath := filepath.Join(secDir, "sym_id")
	if err := os.Symlink(keyPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ReadAndValidateOpenWrtKeyPath(symPath); err == nil {
		t.Fatal("expected symlink key_path to be rejected")
	}

	// Host key rotated (MITM / reflashed router) -> strictly rejected with HostKeyMismatch=true
	newHostSigner := generateTestHostSigner(t)
	newFP := ssh.FingerprintSHA256(newHostSigner.PublicKey())
	srv.mu.Lock()
	srv.hostSigners = []ssh.Signer{newHostSigner}
	srv.mu.Unlock()
	mismatchRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
	if err == nil || !mismatchRes.HostKeyMismatch || mismatchRes.HostKeyFingerprint != newFP {
		t.Fatalf("expected host key mismatch with new fp %s, got res=%+v err=%v", newFP, mismatchRes, err)
	}

	// Explicit reset_host_key=true with matching expected fingerprint re-trusts and updates known_hosts
	retrustRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{
		TrustUnknown:               true,
		ResetHostKey:               true,
		ExpectedHostKeyFingerprint: newFP,
	})
	if err != nil || !retrustRes.HostKeySaved || retrustRes.HostKeyMismatch || retrustRes.HostKeyFingerprint != newFP {
		t.Fatalf("re-trust failed: res=%+v err=%v", retrustRes, err)
	}
	trusted, storedFP := ow.HostKeyStatus()
	if !trusted || storedFP != newFP {
		t.Fatalf("expected stored fp %s, got trusted=%v fp=%s", newFP, trusted, storedFP)
	}

	// 2. Password auth
	const testPass = "OwrtPass!2026#Secret"
	pwSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:     "root",
		password: testPass,
		output:   fixture,
	})
	owPass := OpenWrt{
		Host: "192.0.2.31", Port: 22, Username: "root",
		AuthMode: OpenWrtAuthModePassword, Password: testPass,
		SecretsDir: secDir, KnownHostsPath: khPath,
		DialContext: pwSrv.dialContext,
	}
	if r, err := owPass.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || len(r.Clients) != 7 {
		t.Fatalf("password probe failed: res=%+v err=%v", r, err)
	}

	// 3. keyboard-interactive auth
	kiSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:          "root",
		password:      testPass,
		keyboardInter: true,
		output:        fixture,
	})
	owKI := OpenWrt{
		Host: "192.0.2.32", Port: 22, Username: "root",
		AuthMode: OpenWrtAuthModePassword, Password: testPass,
		SecretsDir: secDir, KnownHostsPath: khPath,
		DialContext: kiSrv.dialContext,
	}
	if r, err := owKI.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || len(r.Clients) != 7 {
		t.Fatalf("keyboard-interactive probe failed: res=%+v err=%v", r, err)
	}
}

func TestOpenWrtTimeoutPreservesCacheAndRedaction(t *testing.T) {
	const secretPass = "OwrtRedactionSecret!99"
	privPEM, pubKey := generateTestEd25519Key(t, "")
	var pemFragment string
	for _, line := range strings.Split(privPEM, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "-----") && len(line) >= 16 {
			pemFragment = line
			break
		}
	}

	// First server leaks password & PEM fragment inside device names to test redaction
	leaksLeases := fmt.Sprintf("1735200000 aa:bb:cc:dd:ee:11 192.0.2.60 dev-%s *\n1735200000 aa:bb:cc:dd:ee:12 192.0.2.61 key-%s *", secretPass, pemFragment)
	goodSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:     "root",
		password: secretPass,
		output:   formatOpenWrtCollectFixture("", strPtr(leaksLeases), nil, nil),
	})

	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	owEnvPath := filepath.Join(st.SecretsDir, "openwrt.env")
	if err := config.WriteEnv(owEnvPath,
		"OPENWRT_AUTH_MODE=password",
		"OPENWRT_HOST=192.0.2.40",
		"OPENWRT_PORT=22",
		"OPENWRT_USERNAME=root",
		"OPENWRT_PASSWORD="+secretPass,
	); err != nil {
		t.Fatal(err)
	}

	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, OpenWrtEnvPath: owEnvPath}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := New(state)
	reg.OpenWrtDialContext = goodSrv.dialContext

	syncRes := reg.SyncOpenWrt(context.Background(), true)
	if syncRes["ok"] != true || api.Int(syncRes["synced_count"]) != 2 {
		t.Fatalf("initial SyncOpenWrt failed: %+v", syncRes)
	}
	// Disk cache and memory must never contain secretPass
	rawCache, err := os.ReadFile(filepath.Join(st.DataDir, openwrtClientsFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCache), secretPass) {
		t.Fatalf("password leaked into openwrt cache file: %s", string(rawCache))
	}
	name, src := reg.Snapshot().Resolve("192.0.2.60")
	if src != "openwrt" || strings.Contains(name, secretPass) || !strings.Contains(name, "***") {
		t.Fatalf("password not redacted in memory snapshot: name=%q src=%q", name, src)
	}

	// Verify PEM redaction in key mode too
	keySrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:   "root",
		pubKey: pubKey,
		output: formatOpenWrtCollectFixture("", strPtr(leaksLeases), nil, nil),
	})
	owKey := OpenWrt{
		Host: "192.0.2.41", Port: 22, Username: "root",
		AuthMode: OpenWrtAuthModeKey, KeySource: OpenWrtKeySourcePasted, PrivateKey: privPEM,
		SecretsDir: st.SecretsDir, KnownHostsPath: filepath.Join(st.SecretsDir, "openwrt_known_hosts"),
		DialContext: keySrv.dialContext,
	}
	keyRes, err := owKey.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
	if err != nil {
		t.Fatalf("key redaction probe failed: %v", err)
	}
	if strings.Contains(api.S(keyRes.Clients["192.0.2.61"], "name"), pemFragment) {
		t.Fatalf("PEM fragment leaked into client name: %+v", keyRes.Clients["192.0.2.61"])
	}

	// Disk TTL check: reload registry and sync with force=false -> cached=true, SSH calls unchanged
	callsBefore := goodSrv.calls.Load()
	regReloaded := New(state)
	regReloaded.OpenWrtDialContext = goodSrv.dialContext
	ttlRes := regReloaded.SyncOpenWrt(context.Background(), false)
	if ttlRes["ok"] != true || ttlRes["cached"] != true || goodSrv.calls.Load() != callsBefore {
		t.Fatalf("expected 600s disk TTL hit, got res=%+v calls=%d/%d", ttlRes, goodSrv.calls.Load(), callsBefore)
	}

	// Slow/hanging SSH server must abort cleanly within timeout, NOT block Snapshot(), and preserve old cache!
	slowSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:     "root",
		password: secretPass,
		delay:    15 * time.Second,
		output:   formatOpenWrtCollectFixture("", strPtr(leaksLeases), nil, nil),
	})
	if err := config.WriteEnv(owEnvPath,
		"OPENWRT_AUTH_MODE=password",
		"OPENWRT_HOST=192.0.2.42",
		"OPENWRT_PORT=22",
		"OPENWRT_USERNAME=root",
		"OPENWRT_PASSWORD="+secretPass,
	); err != nil {
		t.Fatal(err)
	}
	regReloaded.OpenWrtDialContext = slowSrv.dialContext

	shortCtx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()
	doneCh := make(chan M, 1)
	go func() {
		doneCh <- regReloaded.SyncOpenWrt(shortCtx, true)
	}()

	// Snapshot() must remain immediately non-blocking while SSH sync is in flight
	snapStart := time.Now()
	snap := regReloaded.Snapshot()
	if time.Since(snapStart) > 100*time.Millisecond {
		t.Fatalf("Snapshot blocked during in-flight OpenWrt sync: %v", time.Since(snapStart))
	}
	if _, src := snap.Resolve("192.0.2.60"); src != "openwrt" {
		t.Fatalf("old cache missing while sync in flight")
	}

	failRes := <-doneCh
	if failRes["ok"] != false || failRes["error"] == nil {
		t.Fatalf("expected timeout failure, got %+v", failRes)
	}
	// Old memory cache MUST survive sync failure
	if _, src := regReloaded.Snapshot().Resolve("192.0.2.60"); src != "openwrt" {
		t.Fatalf("expected old cache to be preserved after failed sync")
	}

	// ClearOpenWrt wipes memory & removes cache file
	regReloaded.ClearOpenWrt()
	if _, err := os.Stat(filepath.Join(st.DataDir, openwrtClientsFile)); !os.IsNotExist(err) {
		t.Fatalf("expected openwrt cache file to be deleted")
	}
	if _, src := regReloaded.Snapshot().Resolve("192.0.2.60"); src == "openwrt" {
		t.Fatalf("expected cleared openwrt cache")
	}
}

func TestOpenWrtMultiSourcePriorityOverviewAndEnvIsolation(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(filepath.Join(st.SecretsDir, "home-wg.json"), M{
		"devices": M{
			"wg-peer":   M{"ip": "192.0.2.70"},
			"wg-arp":    M{"ip": "192.0.2.74"},
			"wg-only":   M{"ip": "192.0.2.75"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, OpenWrtEnvPath: filepath.Join(st.SecretsDir, "openwrt.env")}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	reg := New(state)

	now := time.Now()
	freshTS := float64(now.Add(-5*time.Minute).UnixMicro()) / 1e6
	reg.mu.Lock()
	reg.aliases["192.0.2.70"] = M{"alias": "Manual-70"}
	reg.clients["192.0.2.70"] = M{"name": "UniFi-70", "mac": "aa:00:00:00:00:70"}
	reg.ikuaiClients["192.0.2.70"] = M{"name": "Ikuai-70", "mac": "bb:00:00:00:00:70"}
	reg.openwrtClients["192.0.2.70"] = M{"name": "OpenWrt-70", "mac": "cc:00:00:00:00:70", "online": true}

	reg.clients["192.0.2.71"] = M{"name": "UniFi-71"}
	reg.ikuaiClients["192.0.2.71"] = M{"name": "Ikuai-71"}
	reg.openwrtClients["192.0.2.71"] = M{"name": "OpenWrt-71"}

	reg.ikuaiClients["192.0.2.72"] = M{"name": "Ikuai-72"}
	reg.openwrtClients["192.0.2.72"] = M{"name": "OpenWrt-72"}

	reg.openwrtClients["192.0.2.73"] = M{"name": "OpenWrt-73", "mac": "cc:00:00:00:00:73", "network": "br-lan", "online": true}
	// ARP-only unnamed device must NOT hijack Resolve() from wireguard/ip, yet overview gets MAC/network/online
	reg.openwrtClients["192.0.2.74"] = M{"name": "", "hostname": "", "mac": "cc:00:00:00:00:74", "network": "br-lan", "online": true, "source": "openwrt-arp"}
	reg.openwrtClients["192.0.2.76"] = M{"name": "", "hostname": "", "mac": "cc:00:00:00:00:76", "network": "br-iot", "online": true, "source": "openwrt-arp"}
	reg.openwrtTimestamp = freshTS
	reg.openwrtLastErr = nil
	reg.mu.Unlock()

	snap := reg.Snapshot()
	expectResolve := func(ip, wantName, wantSrc string) {
		t.Helper()
		gotName, gotSrc := snap.Resolve(ip)
		if gotName != wantName || gotSrc != wantSrc {
			t.Fatalf("Resolve(%s) = (%q, %q), want (%q, %q)", ip, gotName, gotSrc, wantName, wantSrc)
		}
	}
	expectResolve("192.0.2.70", "Manual-70", "manual")
	expectResolve("192.0.2.71", "UniFi-71", "unifi")
	expectResolve("192.0.2.72", "Ikuai-72", "ikuai")
	expectResolve("192.0.2.73", "OpenWrt-73", "openwrt")
	expectResolve("192.0.2.74", "wg-arp (WG)", "wireguard")
	expectResolve("192.0.2.75", "wg-only (WG)", "wireguard")
	expectResolve("192.0.2.76", "192.0.2.76", "ip")

	// DeviceCenter overview verifies MAC, Network, Online & 25-minute freshness window
	center := &Center{DeviceRegistry: reg}
	rows := center.rows(nil, nil, nil, nil, now)
	findRow := func(list []*row, ip string) *row {
		for _, r := range list {
			if r.IP == ip {
				return r
			}
		}
		return nil
	}
	r73 := findRow(rows, "192.0.2.73")
	if r73 == nil || r73.Name != "OpenWrt-73" || r73.MAC != "cc:00:00:00:00:73" || r73.Network != "br-lan" || !r73.Online {
		t.Fatalf("unexpected fresh overview row for 192.0.2.73: %+v", r73)
	}
	r76 := findRow(rows, "192.0.2.76")
	if r76 == nil || r76.Name != "192.0.2.76" || r76.MAC != "cc:00:00:00:00:76" || r76.Network != "br-iot" || !r76.Online {
		t.Fatalf("unexpected fresh overview row for unnamed ARP 192.0.2.76: %+v", r76)
	}

	// After 25 minutes -> online downgraded to false while row stays
	staleRows := center.rows(nil, nil, nil, nil, now.Add(30*time.Minute))
	if r := findRow(staleRows, "192.0.2.73"); r == nil || r.Online {
		t.Fatalf("expected stale OpenWrt row to downgrade online=false: %+v", r)
	}

	// When last sync failed -> online downgraded to false immediately
	reg.mu.Lock()
	reg.openwrtLastErr = "ssh timeout"
	reg.mu.Unlock()
	errRows := center.rows(nil, nil, nil, nil, now)
	if r := findRow(errRows, "192.0.2.73"); r == nil || r.Online {
		t.Fatalf("expected failed-sync OpenWrt row to downgrade online=false: %+v", r)
	}

	// Env credentials must NOT pair with a different host in openwrt.env
	t.Setenv("OPENWRT_HOST", "192.0.2.1")
	t.Setenv("OPENWRT_PASSWORD", "env-secret-pw")
	if err := config.WriteEnv(cfg.OpenWrtEnvPath, "OPENWRT_AUTH_MODE=password", "OPENWRT_HOST=198.51.100.2"); err != nil {
		t.Fatal(err)
	}
	if LoadOpenWrt(cfg.OpenWrtEnvPath, st.SecretsDir).Configured() {
		t.Fatal("env password was paired with a different host from openwrt.env")
	}
}

func TestOpenWrtRetrustMixedAlgorithmsAndExpectedFingerprint(t *testing.T) {
	privPEM, pubKey := generateTestEd25519Key(t, "")
	leases := "1735200000 aa:bb:cc:dd:ee:01 192.0.2.80 router-client *"
	fixture := formatOpenWrtCollectFixture("", strPtr(leases), nil, nil)

	ed1 := generateTestHostSigner(t)
	ed1FP := ssh.FingerprintSHA256(ed1.PublicKey())
	ed2 := generateTestHostSigner(t)
	ed2FP := ssh.FingerprintSHA256(ed2.PublicKey())
	rsa2 := generateTestRSAHostSigner(t)
	rsa2FP := ssh.FingerprintSHA256(rsa2.PublicKey())

	srv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:        "root",
		pubKey:      pubKey,
		hostSigners: []ssh.Signer{ed1},
		output:      fixture,
	})

	secDir := t.TempDir()
	khPath := filepath.Join(secDir, "openwrt_known_hosts")
	ow := OpenWrt{
		Host:           "192.0.2.81",
		Port:           22,
		Username:       "root",
		AuthMode:       OpenWrtAuthModeKey,
		KeySource:      OpenWrtKeySourcePasted,
		PrivateKey:     privPEM,
		SecretsDir:     secDir,
		KnownHostsPath: khPath,
		DialContext:    srv.dialContext,
	}

	// 1. Initial TOFU enrolls Ed25519 (ed1)
	if res, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || !res.HostKeySaved || res.HostKeyFingerprint != ed1FP {
		t.Fatalf("initial Ed25519 TOFU failed: res=%+v err=%v", res, err)
	}

	// 2. Reflash router: now offers BOTH RSA (rsa2) and NEW Ed25519 (ed2)
	srv.mu.Lock()
	srv.hostSigners = []ssh.Signer{rsa2, ed2}
	srv.mu.Unlock()

	// Normal probe preserves Ed25519 preference -> previews ed2 (NOT rsa2)
	previewRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
	if err == nil || !previewRes.HostKeyMismatch || previewRes.HostKeyFingerprint != ed2FP || previewRes.OldHostKeyFingerprint != ed1FP {
		t.Fatalf("expected Ed25519 mismatch preview (%s vs old %s), got res=%+v err=%v", ed2FP, ed1FP, previewRes, err)
	}

	// 3. Re-trust with wrong expected fingerprint (e.g. rsa2FP) MUST fail & keep ed1 untouched
	wrongRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{
		TrustUnknown:               true,
		ResetHostKey:               true,
		ExpectedHostKeyFingerprint: rsa2FP,
	})
	if err == nil || !wrongRes.HostKeyMismatch || wrongRes.HostKeyFingerprint != ed2FP || wrongRes.OldHostKeyFingerprint != ed1FP {
		t.Fatalf("expected mismatch on wrong expected fingerprint, got res=%+v err=%v", wrongRes, err)
	}
	if trusted, fp := ow.HostKeyStatus(); !trusted || fp != ed1FP {
		t.Fatalf("old ed1 host key must be preserved after rejected re-trust, got trusted=%v fp=%s", trusted, fp)
	}

	// 4. Re-trust with empty expected fingerprint MUST fail & keep ed1 untouched
	if _, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true, ResetHostKey: true}); err == nil {
		t.Fatal("expected error when ResetHostKey=true without ExpectedHostKeyFingerprint")
	}
	if trusted, fp := ow.HostKeyStatus(); !trusted || fp != ed1FP {
		t.Fatalf("old ed1 host key must be preserved after empty expected fingerprint, got trusted=%v fp=%s", trusted, fp)
	}

	// 5. Re-trust with matching preview fingerprint ed2FP atomically saves ed2 (NOT rsa2)
	retrustRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{
		TrustUnknown:               true,
		ResetHostKey:               true,
		ExpectedHostKeyFingerprint: previewRes.HostKeyFingerprint,
	})
	if err != nil || !retrustRes.HostKeySaved || retrustRes.HostKeyFingerprint != ed2FP {
		t.Fatalf("re-trust with matching ed2FP failed: res=%+v err=%v", retrustRes, err)
	}
	trusted, storedFP := ow.HostKeyStatus()
	if !trusted || storedFP != ed2FP || storedFP != previewRes.HostKeyFingerprint {
		t.Fatalf("savedMatchesPreview violated: stored=%s preview=%s trusted=%v", storedFP, previewRes.HostKeyFingerprint, trusted)
	}
	rawKH, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawKH), ssh.KeyAlgoED25519) || strings.Contains(string(rawKH), ssh.KeyAlgoRSA) {
		t.Fatalf("expected known_hosts to record Ed25519 (not RSA): %s", string(rawKH))
	}

	// 6. Follow-up regular probe succeeds cleanly
	if followRes, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil || followRes.HostKeySaved {
		t.Fatalf("follow-up verified probe failed: res=%+v err=%v", followRes, err)
	}
}

func TestOpenWrtIPv6DefaultPortKnownHostsAndRepair(t *testing.T) {
	privPEM, pubKey := generateTestEd25519Key(t, "")
	leases := "1735200000 aa:bb:cc:dd:ee:01 192.0.2.90 v6-device *"
	fixture := formatOpenWrtCollectFixture("", strPtr(leases), nil, nil)

	v6HostKey1 := generateTestHostSigner(t)
	v6HostKey2 := generateTestHostSigner(t)
	v4HostKey := generateTestHostSigner(t)
	domainHostKey := generateTestHostSigner(t)
	v6AltPortKey := generateTestHostSigner(t)

	v6Srv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{user: "root", pubKey: pubKey, hostSigners: []ssh.Signer{v6HostKey1}, output: fixture})
	v4Srv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{user: "root", pubKey: pubKey, hostSigners: []ssh.Signer{v4HostKey}, output: fixture})
	domSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{user: "root", pubKey: pubKey, hostSigners: []ssh.Signer{domainHostKey}, output: fixture})
	v6AltSrv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{user: "root", pubKey: pubKey, hostSigners: []ssh.Signer{v6AltPortKey}, output: fixture})

	secDir := t.TempDir()
	khPath := filepath.Join(secDir, "openwrt_known_hosts")

	makeOW := func(host string, port int, srv *mockOpenWrtSSHServer) OpenWrt {
		return OpenWrt{
			Host:           host,
			Port:           port,
			Username:       "root",
			AuthMode:       OpenWrtAuthModeKey,
			KeySource:      OpenWrtKeySourcePasted,
			PrivateKey:     privPEM,
			SecretsDir:     secDir,
			KnownHostsPath: khPath,
			DialContext:    srv.dialContext,
		}
	}

	owV6 := makeOW("fd00::1", 22, v6Srv)
	owV4 := makeOW("192.168.1.1", 22, v4Srv)
	owDom := makeOW("router.lan", 22, domSrv)
	owV6Alt := makeOW("fd00::1", 2222, v6AltSrv)

	// 1. First TOFU for [fd00::1]:22 writes parseable [fd00::1]:22
	if res, err := owV6.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || !res.HostKeySaved {
		t.Fatalf("IPv6 default port TOFU failed: res=%+v err=%v", res, err)
	}
	rawKH, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawKH), "[fd00::1]:22 ") {
		t.Fatalf("expected explicit [fd00::1]:22 entry in known_hosts, got:\n%s", string(rawKH))
	}

	// 2. Second verification for [fd00::1]:22 succeeds
	if res, err := owV6.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil || res.HostKeySaved {
		t.Fatalf("IPv6 default port second verify failed: res=%+v err=%v", res, err)
	}

	// 3. Coexist with IPv4:22, router.lan:22, and [fd00::1]:2222
	for name, ow := range map[string]OpenWrt{"v4": owV4, "domain": owDom, "v6-2222": owV6Alt} {
		if res, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || !res.HostKeySaved {
			t.Fatalf("TOFU for %s failed: res=%+v err=%v", name, res, err)
		}
		if res, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil || res.HostKeySaved {
			t.Fatalf("second verify for %s failed: res=%+v err=%v", name, res, err)
		}
	}

	// 4. Rotate key on [fd00::1]:22 -> mismatch -> re-trust succeeds without disturbing other hosts
	v6FP2 := ssh.FingerprintSHA256(v6HostKey2.PublicKey())
	v6Srv.mu.Lock()
	v6Srv.hostSigners = []ssh.Signer{v6HostKey2}
	v6Srv.mu.Unlock()

	if res, err := owV6.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err == nil || !res.HostKeyMismatch || res.HostKeyFingerprint != v6FP2 {
		t.Fatalf("expected IPv6 host key mismatch with %s, got res=%+v err=%v", v6FP2, res, err)
	}
	if res, err := owV6.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true, ResetHostKey: true, ExpectedHostKeyFingerprint: v6FP2}); err != nil || !res.HostKeySaved {
		t.Fatalf("IPv6 re-trust failed: res=%+v err=%v", res, err)
	}
	for name, ow := range map[string]OpenWrt{"v6": owV6, "v4": owV4, "domain": owDom, "v6-2222": owV6Alt} {
		if _, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: false}); err != nil {
			t.Fatalf("post-retrust verify for %s failed: %v", name, err)
		}
	}

	// 5. Auto-repair legacy bare [IPv6] line while strictly preserving other entries
	legacyKey := generateTestHostSigner(t)
	legacyLine := "[fd00::9] " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(legacyKey.PublicKey()))) + "\n"
	existing, err := os.ReadFile(khPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AtomicWrite(khPath, append(existing, []byte(legacyLine)...)); err != nil {
		t.Fatal(err)
	}
	// Reading any host triggers automatic repair of [fd00::9] -> [fd00::9]:22 and preserves all hosts
	if trusted, fp := owV4.HostKeyStatus(); !trusted || fp != ssh.FingerprintSHA256(v4HostKey.PublicKey()) {
		t.Fatalf("existing IPv4 entry lost during legacy IPv6 repair: trusted=%v fp=%s", trusted, fp)
	}
	owLegacy := OpenWrt{Host: "fd00::9", Port: 22, KnownHostsPath: khPath}
	if trusted, fp := owLegacy.HostKeyStatus(); !trusted || fp != ssh.FingerprintSHA256(legacyKey.PublicKey()) {
		t.Fatalf("repaired legacy IPv6 entry did not verify: trusted=%v fp=%s", trusted, fp)
	}
	repairedRaw, _ := os.ReadFile(khPath)
	if !strings.Contains(string(repairedRaw), "[fd00::9]:22 ") {
		t.Fatalf("expected repaired [fd00::9]:22 in known_hosts, got:\n%s", string(repairedRaw))
	}
}

func TestOpenWrtOutboundTargetPolicyAndDNSRebinding(t *testing.T) {
	privPEM, pubKey := generateTestEd25519Key(t, "")
	leases := "1735200000 aa:bb:cc:dd:ee:01 192.0.2.95 lan-box *"
	srv := startMockOpenWrtSSH(t, mockOpenWrtSSHOpts{
		user:   "root",
		pubKey: pubKey,
		output: formatOpenWrtCollectFixture("", strPtr(leases), nil, nil),
	})

	// 1. Default production dial path (DialContext == nil) MUST reject restricted literals without dialing
	blockedHosts := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"fe80::1",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"fd00:ec2::254",
		"localhost",
	}
	for _, h := range blockedHosts {
		ow := OpenWrt{
			Host:       h,
			Port:       srv.port,
			Username:   "root",
			AuthMode:   OpenWrtAuthModeKey,
			KeySource:  OpenWrtKeySourcePasted,
			PrivateKey: privPEM,
		}
		_, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
		if err == nil || !strings.Contains(err.Error(), "受限地址") {
			t.Fatalf("expected production dialer to block %q, got err=%v", h, err)
		}
	}
	if srv.calls.Load() != 0 {
		t.Fatalf("loopback mock SSH server was reached %d times despite outbound guard", srv.calls.Load())
	}

	// 2. DNS rebinding / mixed resolved IPs: if ANY resolved IP is restricted, reject before dialing
	rebindCases := [][]netip.Addr{
		{netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("169.254.169.254")},
		{netip.MustParseAddr("::ffff:127.0.0.1")},
		{netip.MustParseAddr("fe80::1")},
		{netip.MustParseAddr("fd00:ec2::254")},
	}
	for _, addrs := range rebindCases {
		dialed := false
		ow := OpenWrt{
			Host:       "rebind.lan",
			Port:       22,
			Username:   "root",
			AuthMode:   OpenWrtAuthModeKey,
			KeySource:  OpenWrtKeySourcePasted,
			PrivateKey: privPEM,
			lookupNetIP: func(_ context.Context, _, _ string) ([]netip.Addr, error) {
				return addrs, nil
			},
			dialIP: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed = true
				return srv.dialContext(ctx, network, addr)
			},
		}
		_, err := ow.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true})
		if err == nil || !strings.Contains(err.Error(), "受限地址") || dialed {
			t.Fatalf("expected DNS rebinding block for %v (dialed=%v), got err=%v", addrs, dialed, err)
		}
	}

	// 3. Valid LAN hostname resolves to 192.168.1.1 -> dials validated IP directly while known_hosts records router.lan
	secDir := t.TempDir()
	khPath := filepath.Join(secDir, "openwrt_known_hosts")
	var dialedTarget string
	owGood := OpenWrt{
		Host:           "router.lan",
		Port:           22,
		Username:       "root",
		AuthMode:       OpenWrtAuthModeKey,
		KeySource:      OpenWrtKeySourcePasted,
		PrivateKey:     privPEM,
		SecretsDir:     secDir,
		KnownHostsPath: khPath,
		lookupNetIP: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if host != "router.lan" {
				t.Fatalf("unexpected DNS lookup host: %q", host)
			}
			return []netip.Addr{netip.MustParseAddr("192.168.1.1")}, nil
		},
		dialIP: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialedTarget = addr
			return srv.dialContext(ctx, network, addr)
		},
	}
	if res, err := owGood.Probe(context.Background(), OpenWrtProbeOptions{TrustUnknown: true}); err != nil || len(res.Clients) != 1 {
		t.Fatalf("validated hostname probe failed: res=%+v err=%v", res, err)
	}
	if dialedTarget != "192.168.1.1:22" {
		t.Fatalf("expected pinned validated IP 192.168.1.1:22, got %q", dialedTarget)
	}
	rawKH, _ := os.ReadFile(khPath)
	if !strings.HasPrefix(string(rawKH), "router.lan ") {
		t.Fatalf("expected known_hosts to record original hostname router.lan, got:\n%s", string(rawKH))
	}
}

func TestOpenWrtStartupSkipsStaleCacheWhenUnconfigured(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(st.DataDir, openwrtClientsFile)
	if err := os.MkdirAll(filepath.Dir(cachePath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := store.WriteJSON(cachePath, M{
		"updated_at":    api.Now(),
		"updated_at_ts": float64(time.Now().Add(-24*time.Hour).UnixMicro()) / 1e6,
		"clients": M{
			"192.0.2.88": M{"name": "Stale-Router-Device", "hostname": "stale-dev", "source": "openwrt-uci-host", "online": false},
		},
	}); err != nil {
		t.Fatal(err)
	}

	owEnvPath := filepath.Join(st.SecretsDir, "openwrt.env")
	cfg := config.Settings{DataDir: st.DataDir, SecretsDir: st.SecretsDir, OpenWrtEnvPath: owEnvPath}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}

	// 1. Unconfigured OpenWrt: startup MUST skip stale disk cache
	regUnconfigured := New(state)
	if name, src := regUnconfigured.Snapshot().Resolve("192.0.2.88"); src != "ip" || name != "192.0.2.88" {
		t.Fatalf("unconfigured OpenWrt loaded stale cache: (%q, %q)", name, src)
	}
	if api.Int(regUnconfigured.OpenWrtView()["synced_count"]) != 0 {
		t.Fatalf("expected synced_count=0 when unconfigured")
	}

	// 2. Configured OpenWrt (even if router is offline at startup): preserves cached names
	if err := config.WriteEnv(owEnvPath,
		"OPENWRT_AUTH_MODE=password",
		"OPENWRT_HOST=192.0.2.1",
		"OPENWRT_PORT=22",
		"OPENWRT_USERNAME=root",
		"OPENWRT_PASSWORD=offline-router-pass",
	); err != nil {
		t.Fatal(err)
	}
	regConfigured := New(state)
	if name, src := regConfigured.Snapshot().Resolve("192.0.2.88"); src != "openwrt" || name != "Stale-Router-Device" {
		t.Fatalf("configured OpenWrt failed to retain cached name while offline: (%q, %q)", name, src)
	}
}
