package gwdriver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

type LegacySSHDriver struct {
	Runtime   config.Runtime
	Root      string
	legacyDir string
	logsOnce  sync.Once
	logs      *failoverCache
}

var sshFiles sync.Mutex
var targetRE = regexp.MustCompile("^(?:([A-Za-z0-9_][A-Za-z0-9._-]{0,63})@)?(\\[[0-9a-fA-F:]+\\]|[A-Za-z0-9][A-Za-z0-9.-]{0,252})(?::([0-9]{1,5}))?$")
var ReloadCommand = regexp.MustCompile("^(?:/etc/init[.]d/(?:momo|sing-box|mihomo) (?:reload|restart)|systemctl (?:reload|restart) (?:sing-box|mihomo)(?:[.]service)?|/usr/local/bin/gateway-reload)$")

func Target(raw string) (user, addr string) {
	p := targetRE.FindStringSubmatch(raw)
	if p == nil {
		return
	}
	host := strings.Trim(p[2], "[]")
	if host != p[2] && (net.ParseIP(host) == nil || !strings.Contains(host, ":")) {
		return
	}
	port := api.Or(p[3], "22")
	if api.Int(port) < 1 || api.Int(port) > 65535 {
		return
	}
	return api.Or(p[1], "root"), net.JoinHostPort(host, port)
}

func (d *LegacySSHDriver) dir() string    { return filepath.Join(d.Root, "ssh") }
func (d *LegacySSHDriver) legacy() string { return api.Or(d.legacyDir, "/root/.ssh") }
func (d *LegacySSHDriver) load() ([]byte, bool, bool) {
	b, e := store.ReadFile(d.Root, "ssh/id_ed25519")
	managed := e == nil
	for _, name := range []string{"id_ed25519", "id_rsa", "id_ecdsa"} {
		if old, err := store.ReadFile(d.legacy(), name); err == nil {
			if !managed {
				b = old
			}
			return b, managed, true
		}
	}
	return b, managed, false
}

func (d *LegacySSHDriver) Status() api.M {
	_, managed, legacy := d.load()
	source := "none"
	if managed {
		source = "managed"
	} else if legacy {
		source = "legacy"
	}
	pub, _ := store.ReadFile(d.Root, "ssh/id_ed25519.pub")
	key, fp, drop, open := "", "", "", ""
	if k, _, _, _, err := ssh.ParseAuthorizedKey(pub); err == nil {
		key = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " policygate-panel"
		fp = ssh.FingerprintSHA256(k)
		drop = fmt.Sprintf("mkdir -p /etc/dropbear && echo '%s' >> /etc/dropbear/authorized_keys && chmod 600 /etc/dropbear/authorized_keys", key)
		open = fmt.Sprintf("mkdir -p ~/.ssh && chmod 700 ~/.ssh && echo '%s' >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys", key)
	}
	count := 0
	lines, _ := store.ReadFile(d.Root, "ssh/known_hosts")
	for _, l := range strings.Split(string(lines), "\n") {
		if s := strings.TrimSpace(l); s != "" && !strings.HasPrefix(s, "#") {
			count++
		}
	}
	return api.M{
		"has_managed_key":         managed,
		"has_legacy_key":          legacy,
		"active_key_source":       source,
		"public_key":              key,
		"fingerprint":             fp,
		"known_hosts_count":       count,
		"router_ssh":              d.Runtime.RouterSSH,
		"gateway_reload_cmd":      d.Runtime.GatewayReloadCmd,
		"gateway_local_check_url": d.Runtime.GatewayLocalCheckURL,
		"install_cmd_dropbear":    drop,
		"install_cmd_openssh":     open,
	}
}

func (d *LegacySSHDriver) Generate(rotate bool) error {
	sshFiles.Lock()
	defer sshFiles.Unlock()
	if !rotate && d.Status()["has_managed_key"] == true {
		return nil
	}
	if e := os.MkdirAll(d.dir(), 0700); e != nil {
		return e
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return e
	}
	block, e := ssh.MarshalPrivateKey(key, "policygate")
	if e != nil {
		return e
	}
	pk, e := ssh.NewPublicKey(pub)
	if e != nil {
		return e
	}
	if e = store.AtomicWrite(filepath.Join(d.dir(), "id_ed25519"), pem.EncodeToMemory(block)); e != nil {
		return e
	}
	return store.AtomicWriteMode(filepath.Join(d.dir(), "id_ed25519.pub"), append(bytes.TrimSpace(ssh.MarshalAuthorizedKey(pk)), []byte(" policygate-panel\n")...), 0644)
}

// Only an unknown host may fall back to the read-only legacy file. A
// mismatch or revocation in the managed file always takes precedence.
func (d *LegacySSHDriver) checkHost(addr string, remote net.Addr, key ssh.PublicKey) error {
	for _, file := range []struct{ root, name string }{
		{d.Root, "ssh/known_hosts"}, {d.legacy(), "known_hosts"},
	} {
		f, err := store.OpenFile(file.root, file.name)
		if errors.Is(err, os.ErrNotExist) || file.name == "known_hosts" && errors.Is(err, os.ErrPermission) {
			continue
		}
		if err != nil {
			return err
		}
		f.Close()
		check, err := knownhosts.New(filepath.Join(file.root, file.name))
		if err != nil {
			return err
		}
		err = check(addr, remote, key)
		var mismatch *knownhosts.KeyError
		if !errors.As(err, &mismatch) || len(mismatch.Want) > 0 {
			return err
		}
	}
	return &knownhosts.KeyError{}
}

// Query the knownhosts matcher with a placeholder key so hashed entries
// and patterns select the same algorithms as the subsequent verification.
func (d *LegacySSHDriver) hostAlgorithms(addr string, remote net.Addr) []string {
	placeholder, _ := ssh.NewPublicKey(make(ed25519.PublicKey, ed25519.PublicKeySize))
	var mismatch *knownhosts.KeyError
	if !errors.As(d.checkHost(addr, remote, placeholder), &mismatch) || len(mismatch.Want) == 0 {
		return nil
	}
	var algs []string
	for _, known := range mismatch.Want {
		if known.Key.Type() == ssh.KeyAlgoRSA {
			algs = append(algs, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
		}
		algs = append(algs, known.Key.Type())
	}
	return api.Unique(algs)
}

// Recheck under the enrollment lock so simultaneous first contacts cannot
// enroll different keys. Only explicit scans may write the managed file.
func (d *LegacySSHDriver) verify(addr string, remote net.Addr, key ssh.PublicKey, scan bool, saved *bool) error {
	sshFiles.Lock()
	defer sshFiles.Unlock()
	err := d.checkHost(addr, remote, key)
	if err == nil {
		return nil
	}
	var mismatch *knownhosts.KeyError
	if !scan || !errors.As(err, &mismatch) || len(mismatch.Want) != 0 {
		return ErrInvalid
	}
	path := filepath.Join(d.dir(), "known_hosts")
	b, err := store.ReadFile(d.Root, "ssh/known_hosts")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	line := knownhosts.Line([]string{addr}, key)
	if len(b) > 0 && b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	if err = os.MkdirAll(d.dir(), 0700); err != nil {
		return err
	}
	err = store.AtomicWriteMode(path, append(b, []byte(line+"\n")...), 0644)
	*saved = err == nil
	return err
}

type output struct{ buf bytes.Buffer }

func (o *output) Write(p []byte) (int, error) {
	if o.buf.Len()+len(p) > 8<<20 {
		return 0, ErrInvalid
	}
	return o.buf.Write(p)
}

func (d *LegacySSHDriver) run(ctx context.Context, cmd string, input []byte, scan bool) ([]byte, bool, error) {
	return d.runTimeout(ctx, cmd, input, scan, 25*time.Second)
}

func (d *LegacySSHDriver) runTimeout(ctx context.Context, cmd string, input []byte, scan bool, timeout time.Duration) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	user, addr := Target(d.Runtime.RouterSSH)
	if addr == "" {
		return nil, false, ErrInvalid
	}
	b, _, _ := d.load()
	signer, e := ssh.ParsePrivateKey(b)
	if e != nil {
		return nil, false, ErrUnavailable
	}
	saved := false
	cfg := ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: func(a string, r net.Addr, k ssh.PublicKey) error { return d.verify(a, r, k, scan, &saved) }}
	conn, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if e != nil {
		return nil, false, ErrUnavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	cfg.HostKeyAlgorithms = d.hostAlgorithms(addr, conn.RemoteAddr())
	cc, ch, rq, e := ssh.NewClientConn(conn, addr, &cfg)
	if e != nil {
		return nil, saved, ErrUnavailable
	}
	client := ssh.NewClient(cc, ch, rq)
	defer client.Close()
	s, e := client.NewSession()
	if e != nil {
		return nil, saved, ErrUnavailable
	}
	defer s.Close()
	var out output
	s.Stdout = &out
	s.Stdin = bytes.NewReader(input)
	if s.Run(cmd) != nil {
		return nil, saved, ErrUnavailable
	}
	return out.buf.Bytes(), saved, nil
}

const findSingBox = `SINGBOX_BIN=$(command -v sing-box 2>/dev/null || true)
if [ -z "$SINGBOX_BIN" ]; then
  for p in /usr/bin/sing-box /usr/local/bin/sing-box /opt/bin/sing-box; do
    if [ -x "$p" ]; then SINGBOX_BIN="$p"; break; fi
  done
fi
`

func (d *LegacySSHDriver) Validate(ctx context.Context, b []byte) error {
	_, _, e := d.run(ctx, findSingBox+`umask 077; tmp=$(mktemp) || exit 1; trap 'rm -f "$tmp"' EXIT; cat > "$tmp" || exit 1; "$SINGBOX_BIN" check -c "$tmp"`, b, false)
	return e
}

func (d *LegacySSHDriver) Apply(ctx context.Context, sha string, b []byte) error {
	cmd := d.Runtime.GatewayReloadCmd
	if !ReloadCommand.MatchString(cmd) {
		return ErrInvalid
	}
	// The remote service pulls its published config on reload. Supply the
	// health URL and any loopback credential over stdin, never in argv.
	var input []byte
	if health := d.Runtime.GatewayLocalCheckURL; health != "" {
		if !ValidURL(health) || strings.ContainsAny(d.Runtime.GatewayAPISecret, "\r\n") {
			return ErrInvalid
		}
		read := "IFS= read -r url || exit 1; "
		curl := `curl --noproxy '*' -fsS`
		input = []byte(health + "\n")
		if base, err := url.Parse(d.Runtime.GatewayAPIURL); err == nil && base.Port() != "" && health == "http://127.0.0.1:"+base.Port()+"/version" && d.Runtime.GatewayAPISecret != "" {
			read += "IFS= read -r header || exit 1; "
			curl = `printf '%s\n' "$header" | ` + curl + " -H @-"
			input = append(input, "Authorization: Bearer "+d.Runtime.GatewayAPISecret+"\n"...)
		}
		cmd = read + cmd + ` >/dev/null 2>&1 || exit 1
 i=0
 while [ "$i" -lt 40 ]; do
 code=$(` + curl + ` -m2 -o /dev/null -w '%{http_code}' -- "$url") && case "$code" in 2??) exit 0;; esac
 i=$((i + 1))
 sleep 1
 done
 exit 1`
	}
	_, _, e := d.runTimeout(ctx, cmd, input, false, 50*time.Second)
	return e
}

func (d *LegacySSHDriver) Probe(ctx context.Context, scan bool) api.M {
	start := time.Now()
	b, saved, e := d.run(ctx, "echo SSH_OK && (\n"+findSingBox+`if [ -n "$SINGBOX_BIN" ]; then "$SINGBOX_BIN" version 2>&1; fi || true)`, nil, scan)
	_, versionOutput, marker := strings.Cut("\n"+strings.ReplaceAll(string(b), "\r\n", "\n")+"\n", "\nSSH_OK\n")
	connected := e == nil && marker
	out := api.M{
		"ok":                connected,
		"ssh_ok":            connected,
		"host_key_saved":    saved,
		"singbox_version":   nil,
		"singbox_semver":    nil,
		"singbox_tags":      []string{},
		"tags_known":        false,
		"latency_ms":        time.Since(start).Milliseconds(),
		"active_key_source": d.Status()["active_key_source"],
		"error":             nil,
	}
	if !connected {
		out["error"] = "SSH 连接失败"
		return out
	}
	v := gateway.ParseSingBoxVersionOutput(versionOutput)
	if v.Version != "unknown" {
		out["singbox_version"] = "sing-box version " + v.Version
		out["singbox_semver"] = v.Version
		tags := []string{}
		for _, tag := range v.Tags {
			if validTag.MatchString(tag) {
				tags = append(tags, tag)
			}
		}
		out["singbox_tags"] = tags
		out["tags_known"] = strings.Contains(strings.ToLower(v.Raw), "tags:")
	}
	return out
}

var validTag = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")

func (d *LegacySSHDriver) Call(ctx context.Context, method, path string, b api.M) (api.M, error) {
	switch path {
	case "/v1/info":
		p := d.Probe(ctx, false)
		if p["ok"] != true || p["singbox_semver"] == nil {
			return nil, ErrUnavailable
		}
		return api.M{"singbox": api.M{"version": p["singbox_semver"], "tags": p["singbox_tags"], "tags_known": p["tags_known"]}}, nil
	case "/overlay":
		raw, _, e := d.run(ctx, `for p in /etc/momo/run/config.json /var/lib/sing-box/config.json /etc/sing-box/config.json /etc/homeproxy/sing-box-c.json; do if [ -r "$p" ]; then echo "POLICYGATE_CFG_PATH=$p"; cat "$p"; exit; fi; done; exit 1`, nil, false)
		if e != nil {
			return nil, e
		}
		_, rest, _ := strings.Cut(string(raw), "POLICYGATE_CFG_PATH=")
		file, data, _ := strings.Cut(rest, "\n")
		if !json.Valid([]byte(data)) {
			return nil, ErrInvalid
		}
		ov, _ := gateway.ParseConfigOverlay([]byte(data))
		enc, _ := json.Marshal(ov)
		var obj api.M
		json.Unmarshal(enc, &obj)
		return api.M{"active_config": api.M{"path": file, "overlay": obj}}, nil
	case "/v1/diagnostics/pbr-return", "/v1/diagnostics":
		return d.pbr(ctx)
	case "/v1/logs?source=all&tail=30":
		return d.failover(ctx)
	}
	return nil, ErrUnavailable
}
