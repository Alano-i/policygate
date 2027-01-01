// Package backup handles portable draft snapshots. Published generations,
// revocations, sessions, timers, databases and download caches stay local.
package backup

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/ha"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
)

const limit = 5 << 20
const draft = "secrets/remote-access/draft.json"
const creds = "secrets/remote-access/credentials/"
const tokens = "secrets/tokens.json"
const runtimeFile = "secrets/runtime_settings.json"

var paths = []string{
	"data/policy.yaml", "data/quota_guard.json", "data/dns_rewrites.json", "data/dns_upstreams.json", "secrets/gateways.json", "secrets/ha_cluster.json",
	"secrets/nodes.json", "secrets/subscriptions.json", runtimeFile, tokens,
	"secrets/notifications.json", "secrets/vps_monitors.json", "secrets/home-wg.json",
	"secrets/client-overlay.json", "secrets/singbox-overlay.json", "secrets/singbox-momo-overlay.json",
	draft, "secrets/remote-access/dns_credentials.json", "secrets/remote-access/tailscale.json",
	"secrets/unifi.env", "secrets/ikuai.env", "secrets/openwrt.env", "secrets/openwrt_id",
	"secrets/asus.env", "secrets/asus_id",
}

var routerEnvAllowlist = map[string]map[string]bool{
	"secrets/unifi.env": {
		"UNIFI_HOST": true, "UNIFI_URL": true, "UNIFI_API_KEY": true, "UNIFI_SITE": true, "UNIFI_VERIFY_SSL": true,
	},
	"secrets/ikuai.env": {
		"IKUAI_AUTH_MODE": true, "IKUAI_HOST": true, "IKUAI_URL": true,
		"IKUAI_API_TOKEN": true, "IKUAI_TOKEN": true,
		"IKUAI_USERNAME": true, "IKUAI_PASSWORD": true, "IKUAI_VERIFY_SSL": true,
	},
	"secrets/openwrt.env": {
		"OPENWRT_AUTH_MODE": true, "OPENWRT_HOST": true, "OPENWRT_PORT": true,
		"OPENWRT_USERNAME": true, "OPENWRT_PASSWORD": true,
		"OPENWRT_KEY_SOURCE": true, "OPENWRT_KEY_PATH": true,
	},
	"secrets/asus.env": {
		"ASUS_AUTH_MODE": true, "ASUS_HOST": true, "ASUS_PORT": true,
		"ASUS_USERNAME": true, "ASUS_PASSWORD": true,
		"ASUS_KEY_SOURCE": true, "ASUS_KEY_PATH": true,
		"ASUS_VERIFY_SSL": true,
	},
}

func validateRouterEnv(name string, raw []byte) error {
	allow := routerEnvAllowlist[name]
	if allow == nil || !utf8.Valid(raw) {
		return invalid
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			return invalid
		}
		k = strings.TrimSpace(k)
		if !allow[k] {
			return invalid
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		if strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return invalid
		}
	}
	return nil
}

func parseRouterEnvMap(raw []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		k, v, ok := strings.Cut(trimmed, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out
}

func routerEnvAllowsPastedKey(raw []byte, prefix string) bool {
	kv := parseRouterEnvMap(raw)
	if strings.TrimSpace(kv[prefix+"_HOST"]) == "" {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(kv[prefix+"_AUTH_MODE"]))
	if mode == "" {
		if kv[prefix+"_PASSWORD"] != "" && strings.TrimSpace(kv[prefix+"_KEY_SOURCE"]) == "" && strings.TrimSpace(kv[prefix+"_KEY_PATH"]) == "" {
			return false
		}
		mode = "key"
	}
	if mode != "key" {
		return false
	}
	ks := strings.ToLower(strings.TrimSpace(kv[prefix+"_KEY_SOURCE"]))
	if ks == "" {
		if strings.TrimSpace(kv[prefix+"_KEY_PATH"]) != "" {
			return false
		}
		ks = "pasted"
	}
	return ks == "pasted" && strings.TrimSpace(kv[prefix+"_KEY_PATH"]) == ""
}

func openWrtEnvAllowsPastedKey(raw []byte) bool {
	return routerEnvAllowsPastedKey(raw, "OPENWRT")
}

func asusEnvAllowsPastedKey(raw []byte) bool {
	return routerEnvAllowsPastedKey(raw, "ASUS")
}

func validateOpenWrtPrivateKey(raw []byte) error {
	if len(raw) == 0 || len(raw) > 64<<10 || !utf8.Valid(raw) {
		return invalid
	}
	for _, r := range string(raw) {
		if r == 0 || (unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t') {
			return invalid
		}
	}
	if _, err := ssh.ParsePrivateKey(raw); err != nil {
		return invalid
	}
	return nil
}

var ref = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
var invalid = errors.New("invalid snapshot")

type Bundle struct {
	Schema   int               `json:"schema_version"`
	Product  string            `json:"product"`
	Version  string            `json:"policygate_version"`
	Exported time.Time         `json:"exported_at"`
	Secrets  bool              `json:"include_secrets"`
	Hash     string            `json:"sha256"`
	Files    map[string]string `json:"files"`
}

func checksum(files map[string]string) string {
	// encoding/json sorts string keys, independent of request or filesystem order.
	b, _ := json.Marshal(files)
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

func secret(name string) bool { return strings.HasPrefix(name, "secrets/") }

// Only credentials referenced by this very draft are portable. In particular,
// never enumerate or accept the active generation's independent credential set.
func credentials(files map[string]string) ([]string, error) {
	raw, ok := files[draft]
	if !ok {
		return nil, nil
	}
	var d struct {
		Grants []struct {
			Ref string `json:"credential_ref"`
		} `json:"grants"`
	}
	if json.Unmarshal([]byte(raw), &d) != nil {
		return nil, invalid
	}
	var names []string
	for _, g := range d.Grants {
		if !ref.MatchString(g.Ref) {
			return nil, invalid
		}
		names = append(names, creds+g.Ref+".json")
	}
	return names, nil
}

func (s *Service) location(name string) (string, string) {
	_, rel, _ := strings.Cut(name, "/")
	if secret(name) {
		return s.SecretsDir, rel
	}
	return s.DataDir, rel
}

func (s *Service) read(name string) ([]byte, fs.FileMode, error) {
	root, rel := s.location(name)
	f, e := store.OpenFile(root, rel)
	if e != nil {
		return nil, 0, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || st.Size() > limit {
		return nil, 0, invalid
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || len(raw) > limit {
		return nil, 0, invalid
	}
	return raw, st.Mode().Perm(), nil
}

func (s *Service) export(withSecrets bool) (Bundle, error) {
	// Match restore's lock order so related files come from one snapshot.
	s.ConfigWrite.RLock()
	defer s.ConfigWrite.RUnlock()
	s.Draft.RLock()
	defer s.Draft.RUnlock()
	s.Nodes.RLock()
	defer s.Nodes.RUnlock()
	s.Subs.RLock()
	defer s.Subs.RUnlock()
	s.Remote.RLock()
	defer s.Remote.RUnlock()

	b := Bundle{Schema: 1, Product: "policygate", Version: s.Version, Exported: time.Now().UTC(), Secrets: withSecrets, Files: map[string]string{}}
	remaining := limit
	read := func(name string) error {
		raw, _, err := s.read(name)
		if err != nil {
			return err
		}
		if name == "data/policy.yaml" {
			if canonical, cerr := store.CanonicalYAML(raw); cerr == nil {
				raw = canonical
			}
		}
		remaining -= len(raw)
		if remaining < 0 || !utf8.Valid(raw) {
			return invalid
		}
		b.Files[name] = string(raw)
		return nil
	}
	for _, name := range paths {
		if !withSecrets && secret(name) {
			continue
		}
		if name == "secrets/openwrt_id" {
			envRaw, hasEnv := b.Files["secrets/openwrt.env"]
			if !hasEnv || !openWrtEnvAllowsPastedKey([]byte(envRaw)) {
				continue
			}
		}
		if name == "secrets/asus_id" {
			envRaw, hasEnv := b.Files["secrets/asus.env"]
			if !hasEnv || !asusEnvAllowsPastedKey([]byte(envRaw)) {
				continue
			}
		}
		if e := read(name); e != nil && !errors.Is(e, os.ErrNotExist) {
			return b, e
		}
	}
	names, e := credentials(b.Files)
	if e != nil {
		return b, e
	}
	for _, name := range names {
		if e = read(name); e != nil {
			return b, e
		}
	}
	b.Hash = checksum(b.Files)
	return b, nil
}

// marshalSnapshotJSON serializes a backup bundle with readable 2-space
// indentation and unescaped HTML characters so embedded YAML and regexes stay legible.
func marshalSnapshotJSON(b Bundle) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ExportSnapshot 导出序列化后的策略配置快照，供系统升级前自动归档复用。
func (s *Service) ExportSnapshot(withSecrets bool) ([]byte, error) {
	b, err := s.export(withSecrets)
	if err != nil {
		return nil, err
	}
	return marshalSnapshotJSON(b)
}

func (s *Service) validate(b Bundle) (api.M, error) {
	if b.Schema != 1 || b.Product != "policygate" || b.Exported.IsZero() || b.Version == "" || len(b.Files) == 0 || checksum(b.Files) != b.Hash {
		return nil, invalid
	}
	credentialNames, e := credentials(b.Files)
	if e != nil {
		return nil, e
	}
	allowed := map[string]bool{}
	for _, name := range paths {
		allowed[name] = true
	}
	for _, name := range credentialNames {
		allowed[name] = true
		if _, ok := b.Files[name]; !ok {
			return nil, invalid
		}
	}
	summary := api.M{"rules": 0, "groups": 0, "nodes": 0, "subscriptions": 0, "dns_rewrites": 0}
	var files []api.M
	for _, name := range slices.Sorted(maps.Keys(b.Files)) {
		if !allowed[name] || secret(name) && !b.Secrets {
			return nil, invalid
		}
		raw := []byte(b.Files[name])
		if name == "data/policy.yaml" {
			var p api.M
			if _, e := store.CanonicalYAML(raw); e != nil || yaml.Unmarshal(raw, &p) != nil {
				return nil, invalid
			}
			summary["rules"] = len(api.Arr(api.Default(p["routes"], p["rules"])))
			summary["groups"] = len(api.Arr(api.Default(p["scenes"], p["groups"])))
		} else if _, isRouterEnv := routerEnvAllowlist[name]; isRouterEnv {
			if validateRouterEnv(name, raw) != nil {
				return nil, invalid
			}
		} else if name == "secrets/openwrt_id" {
			envRaw, hasEnv := b.Files["secrets/openwrt.env"]
			if !hasEnv || !openWrtEnvAllowsPastedKey([]byte(envRaw)) || validateOpenWrtPrivateKey(raw) != nil {
				return nil, invalid
			}
		} else if name == "secrets/asus_id" {
			envRaw, hasEnv := b.Files["secrets/asus.env"]
			if !hasEnv || !asusEnvAllowsPastedKey([]byte(envRaw)) || validateOpenWrtPrivateKey(raw) != nil {
				return nil, invalid
			}
		} else {
			var doc any
			if json.Unmarshal(raw, &doc) != nil || doc == nil {
				return nil, invalid
			}
			m := api.Obj(doc)
			switch name {
			case "secrets/ha_cluster.json":
				if !ha.Validate(raw) {
					return nil, invalid
				}
			case "secrets/gateways.json":
				if !gwdriver.ValidatePool(raw) {
					return nil, invalid
				}
			case "data/dns_upstreams.json":
				var u gateway.DNSUpstreams
				if json.Unmarshal(raw, &u) != nil || u.Validate() != nil {
					return nil, invalid
				}
			case "data/dns_rewrites.json", "data/quota_guard.json", "secrets/nodes.json", "secrets/subscriptions.json", tokens, "secrets/vps_monitors.json":
				key := strings.TrimSuffix(filepath.Base(name), ".json")
				if key == "vps_monitors" {
					key = "monitors"
				}
				if key == "dns_rewrites" {
					key = "rewrites"
				}
				list := api.Arr(doc)
				if m != nil {
					list = api.Arr(m[key])
				}
				if list == nil {
					return nil, invalid
				}
				for _, item := range list {
					if api.Obj(item) == nil {
						return nil, invalid
					}
				}
				switch key {
				case "nodes", "subscriptions":
					summary[key] = len(list)
				case "rewrites":
					summary["dns_rewrites"] = len(list)
				}
			default:
				if m == nil {
					return nil, invalid
				}
				switch name {
				case runtimeFile:
					if _, e := s.Settings.Preview(m); e != nil || config.Unsafe(m) {
						return nil, invalid
					}
				case "secrets/remote-access/tailscale.json":
					if _, e := remoteaccess.ParseTailscale(raw); e != nil {
						return nil, invalid
					}
				}
				if strings.HasPrefix(name, creds) && (name != creds+api.S(m, "credential_ref")+".json" || api.S(m, "secret") == "") {
					return nil, invalid
				}
			}
		}
		root, rel := s.location(name)
		f, e := store.OpenFile(root, rel)
		if e == nil {
			f.Close()
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, invalid
		}
		files = append(files, api.M{"path": name, "size_bytes": len(raw), "is_secret": secret(name), "exists_locally": e == nil})
	}
	return api.M{"valid": true, "exported_at": b.Exported, "policygate_version": b.Version, "include_secrets": b.Secrets, "file_count": len(files), "files": files, "summary": summary}, nil
}
