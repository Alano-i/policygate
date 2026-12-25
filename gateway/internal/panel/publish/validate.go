package publish

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/compiler"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func validRefs(graph map[string][]string, known map[string]bool) bool {
	for _, a := range graph {
		for _, k := range a {
			if !known[k] {
				return false
			}
		}
	}
	return !compiler.Cycle(graph)
}

func builtins() map[string]bool {
	return map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true, "REJECT-TINYGIF": true, "REJECT-NO-DROP": true, "PASS": true}
}

func clash(raw, ip string) bool {
	d := yaml.NewDecoder(strings.NewReader(raw))
	var m api.M
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF || api.Arr(m["proxies"]) == nil || api.Arr(m["proxy-groups"]) == nil || len(api.Arr(m["rules"])) == 0 {
		return false
	}
	graph := map[string][]string{}
	known := builtins()
	wg := ip == ""
	for _, k := range []string{"proxies", "proxy-groups"} {
		for _, x := range api.Arr(m[k]) {
			p := api.Obj(x)
			n := api.S(p, "name")
			if n == "" || known[n] || api.S(p, "type") == "" {
				return false
			}
			known[n] = true
			if k == "proxy-groups" {
				a := api.Strings(p["proxies"])
				dynamic := len(api.Strings(p["use"])) > 0 || p["include-all"] == true
				if len(a) == 0 && !dynamic || len(a) != len(api.Arr(p["proxies"])) || p["proxies"] != nil && api.Arr(p["proxies"]) == nil {
					return false
				}
				graph[n] = a
			} else {
				if d := api.S(p, "dialer-proxy"); d != "" {
					graph[n] = []string{d}
				}
				if n == "🏠 WG" && api.S(p, "ip") == ip && p["type"] == "wireguard" {
					wg = true
				}
			}
		}
	}
	providers := api.Obj(m["rule-providers"])
	if providers == nil && m["rule-providers"] != nil {
		return false
	}
	for _, raw := range providers {
		provider := api.Obj(raw)
		if provider == nil {
			return false
		}
		if v, ok := provider["proxy"]; ok {
			name, ok := v.(string)
			if !ok || !known[name] || (name != "DIRECT" && builtins()[name]) {
				return false
			}
		}
	}
	for _, v := range api.Arr(m["rules"]) {
		p := strings.Split(api.Str(v), ",")
		for len(p) > 1 {
			flag := strings.TrimSpace(p[len(p)-1])
			if flag != "no-resolve" && flag != "src" {
				break
			}
			p = p[:len(p)-1]
		}
		if len(p) > 0 && p[0] == "RULE-SET" && (len(p) < 3 || providers[strings.TrimSpace(p[1])] == nil) {
			return false
		}
		if len(p) < 2 || !known[strings.TrimSpace(p[len(p)-1])] {
			return false
		}
	}
	return wg && validRefs(graph, known)
}

func surgeValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[0] == v[len(v)-1] {
		return v[1 : len(v)-1]
	}
	return v
}

func surge(raw, ip string) bool {
	sec := ""
	sections := map[string]bool{}
	known := builtins()
	graph := map[string][]string{}
	known["COMPATIBLE"] = true
	final := false
	wg, selfIP := false, false
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		if strings.HasPrefix(l, "# [no surge source]") {
			return false
		}
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			sec = strings.TrimSpace(l[1 : len(l)-1])
			sections[sec] = true
			continue
		}
		if sec == "Rule" {
			key, v, ok := strings.Cut(l, ",")
			if !ok || key == "" || v == "" {
				return false
			}
			if key == "FINAL" {
				final = true
			}
			continue
		}
		name, v, ok := render.CutSurgeField(l, '=')
		name = surgeValue(name)
		if !ok || name == "" || strings.TrimSpace(v) == "" {
			if sec == "Proxy" || sec == "Proxy Group" || sec == "General" {
				return false
			}
			continue
		}
		if sec == "WireGuard HomeWG" && strings.EqualFold(name, "self-ip") && ip != "" {
			if strings.TrimSpace(v) != ip {
				return false
			}
			selfIP = true
		}
		if sec != "Proxy" && sec != "Proxy Group" {
			continue
		}
		if sec == "Proxy" && name == "🏠 WG" {
			wg = true
		}
		known[name] = true
		kind, rest, _ := render.CutSurgeField(v, ',')
		if sec == "Proxy Group" && strings.EqualFold(strings.TrimSpace(kind), "subnet") {
			continue
		}
		for rest != "" {
			field, tail, _ := render.CutSurgeField(rest, ',')
			rest = tail
			k, y, option := render.CutSurgeField(field, '=')
			if sec == "Proxy" && option && strings.EqualFold(strings.TrimSpace(k), "underlying-proxy") {
				target := surgeValue(y)
				switch strings.ToLower(target) {
				case "", "direct", "reject", "reject-drop", "reject-tinygif", "reject-no-drop", "block", "compatible", "全球直连", "🎯 全球直连":
					return false
				}
				graph[name] = append(graph[name], target)
			} else if sec == "Proxy Group" && !option && strings.TrimSpace(field) != "" {
				graph[name] = append(graph[name], surgeValue(field))
			}
		}
	}
	return sections["General"] && sections["Proxy"] && sections["Proxy Group"] && sections["Rule"] && final && validRefs(graph, known) && (ip == "" || wg && selfIP)
}

func singbox(raw string, compat api.M) api.M {
	var m api.M
	if json.Unmarshal([]byte(raw), &m) != nil || api.Obj(m["route"]) == nil || len(api.Arr(m["outbounds"])) == 0 {
		return nil
	}
	graph := map[string][]string{}
	known := map[string]bool{}
	for _, v := range api.Arr(m["outbounds"]) {
		o := api.Obj(v)
		t, tag := api.S(o, "type"), api.S(o, "tag")
		if t == "" || tag == "" || known[tag] {
			return nil
		}
		known[tag] = true
		if api.Int(compat["minor"]) >= 14 && (t == "dns" || o["domain_strategy"] != nil) {
			return nil
		}
		if t == "selector" || t == "urltest" {
			graph[tag] = api.Strings(o["outbounds"])
			if len(graph[tag]) == 0 {
				return nil
			}
		}
		if d := api.S(o, "detour"); d != "" {
			graph[tag] = append(graph[tag], d)
		}
		if compat["tags_known"] == true {
			tags := api.Strings(compat["tags"])
			tls := api.Obj(o["tls"])
			if (t == "tuic" || t == "hysteria2") && !slices.Contains(tags, "with_quic") || api.Obj(tls["utls"])["enabled"] == true && !slices.Contains(tags, "with_utls") {
				return nil
			}
		}
	}
	if !validRuleSetRefs(m, known) || !validRefs(graph, known) {
		return nil
	}
	return m
}

func validRuleSetRefs(doc api.M, outbounds map[string]bool) bool {
	validDetour := func(m api.M, key string) bool {
		v, present := m[key]
		tag, ok := v.(string)
		return !present || ok && outbounds[tag] && tag != "REJECT"
	}
	clients := map[string]bool{}
	if v, present := doc["http_clients"]; present && api.Arr(v) == nil {
		return false
	}
	for _, v := range api.Arr(doc["http_clients"]) {
		client := api.Obj(v)
		tag, _ := client["tag"].(string)
		if strings.TrimSpace(tag) == "" || clients[tag] || !validDetour(client, "detour") {
			return false
		}
		clients[tag] = true
	}
	validClient := func(m api.M, key string) bool {
		v, present := m[key]
		tag, _ := v.(string)
		return !present || clients[tag]
	}
	route := api.Obj(doc["route"])
	sets := route["rule_set"]
	if !validClient(route, "default_http_client") || sets != nil && api.Arr(sets) == nil {
		return false
	}
	for _, raw := range api.Arr(sets) {
		set := api.Obj(raw)
		if set == nil || !validDetour(set, "download_detour") || !validClient(set, "http_client") {
			return false
		}
		if set["download_detour"] != nil && set["http_client"] != nil {
			return false
		}
	}
	return true
}

func (s *Service) validate(ctx context.Context, target, raw, ip string, compat api.M, router bool) string {
	var doc api.M
	var bin string
	switch target {
	case "singbox":
		doc = singbox(raw, compat)
		if doc == nil {
			return "error"
		}
		if router && s.Validator != nil {
			if s.Validator.Validate(ctx, []byte(raw)) != nil {
				return "error"
			}
			return "ok"
		}
		bin = s.Config.SingBoxBin
	case "clash":
		if !clash(raw, ip) {
			return "error"
		}
		bin = s.Config.MihomoBin
	case "surge":
		if !surge(raw, ip) {
			return "error"
		}
		return "ok"
	default:
		return "error"
	}
	path, e := exec.LookPath(bin)
	if e != nil {
		return "static-only"
	}
	dir, e := os.MkdirTemp(filepath.Join(s.SecretsDir, "tmp"), "check-")
	if e != nil {
		return "error"
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "config.yaml")
	args := []string{"-t", "-d", dir, "-f", file}
	var mounted map[string]bool
	if doc != nil {
		file = filepath.Join(dir, "config.json")
		args = []string{"check", "-c", file}
		b, e := gateway.PrepareCheckCertificates(doc, dir)
		if e != nil {
			return "error"
		}
		if b != nil {
			raw = string(b)
		}
	} else {
		mounted = prepareMihomoGeoFiles(s.DataDir, dir)
	}
	if store.AtomicWrite(file, []byte(raw)) != nil {
		return "error"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = dir
	if doc != nil {
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
	} else {
		cmd.Env = s.mihomoEnv(dir)
	}
	// Discard validator output: diagnostics may echo proxy credentials.
	if cmd.Run() != nil {
		return "error"
	}
	if doc == nil {
		persistMihomoGeoCache(s.DataDir, dir, mounted)
	}
	return "ok"
}

const maxMihomoGeoFileBytes = 64 << 20

type geoFileSpec struct {
	name    string
	aliases []string
}

var (
	mihomoGeoCacheMu  sync.Mutex
	mihomoUserHomeDir = os.UserHomeDir
	mihomoGeoFiles    = []geoFileSpec{
		{name: "geoip.metadb"},
		{name: "Country.mmdb"},
		{name: "GeoIP.dat", aliases: []string{"geoip.dat"}},
		{name: "geoip.dat", aliases: []string{"GeoIP.dat"}},
		{name: "geosite.dat", aliases: []string{"GeoSite.dat"}},
		{name: "GeoSite.dat", aliases: []string{"geosite.dat"}},
	}
	mihomoPresetGeoDirs = []string{
		"/usr/share/mihomo",
		"/etc/mihomo",
		"/root/.config/mihomo",
	}
	mihomoProxyEnvKeys = []string{
		"HTTP_PROXY",
		"HTTPS_PROXY",
		"ALL_PROXY",
		"NO_PROXY",
		"http_proxy",
		"https_proxy",
		"all_proxy",
		"no_proxy",
	}
)

func mihomoGeoSearchDirs(dataDir string) []string {
	dirs := make([]string, 0, 3+len(mihomoPresetGeoDirs))
	seen := make(map[string]bool, 3+len(mihomoPresetGeoDirs))
	add := func(dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		dir = filepath.Clean(dir)
		if seen[dir] {
			return
		}
		seen[dir] = true
		dirs = append(dirs, dir)
	}
	if dataDir != "" {
		add(filepath.Join(dataDir, "cache"))
		add(dataDir)
	}
	if mihomoUserHomeDir != nil {
		if home, err := mihomoUserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
			add(filepath.Join(home, ".config", "mihomo"))
		}
	}
	for _, dir := range mihomoPresetGeoDirs {
		add(dir)
	}
	return dirs
}

func prepareMihomoGeoFiles(dataDir, dir string) map[string]bool {
	mounted := map[string]bool{}
	searchDirs := mihomoGeoSearchDirs(dataDir)
	for _, spec := range mihomoGeoFiles {
		dst := filepath.Join(dir, spec.name)
		// On case-insensitive filesystems, an already-mounted alias satisfies this name.
		if _, err := os.Lstat(dst); err == nil {
			mounted[spec.name] = true
			continue
		}
		src := findGeoFile(searchDirs, spec)
		if src == "" {
			continue
		}
		if mountReadOnlyFile(src, dst) == nil {
			mounted[spec.name] = true
		}
	}
	return mounted
}

func findGeoFile(searchDirs []string, spec geoFileSpec) string {
	names := make([]string, 0, 1+len(spec.aliases))
	names = append(names, spec.name)
	names = append(names, spec.aliases...)
	for _, base := range searchDirs {
		if base == "" {
			continue
		}
		for _, name := range names {
			path := filepath.Join(base, name)
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMihomoGeoFileBytes {
				continue
			}
			return path
		}
	}
	return ""
}

func mountReadOnlyFile(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMihomoGeoFileBytes {
		return os.ErrInvalid
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxMihomoGeoFileBytes+1))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || n == 0 || n > maxMihomoGeoFileBytes {
		os.Remove(dst)
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		return os.ErrInvalid
	}
	return nil
}

func persistMihomoGeoCache(dataDir, dir string, mounted map[string]bool) {
	if dataDir == "" {
		return
	}
	cacheDir := filepath.Join(dataDir, "cache")
	if info, err := os.Lstat(cacheDir); errors.Is(err, fs.ErrNotExist) {
		if os.MkdirAll(cacheDir, 0700) != nil {
			return
		}
	} else if err != nil || !info.IsDir() {
		return
	}
	for _, spec := range mihomoGeoFiles {
		if mounted[spec.name] {
			continue
		}
		dst := filepath.Join(cacheDir, spec.name)
		if dstInfo, err := os.Lstat(dst); err == nil {
			if !dstInfo.Mode().IsRegular() || dstInfo.Size() > 0 {
				continue
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		src := filepath.Join(dir, spec.name)
		info, err := os.Lstat(src)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxMihomoGeoFileBytes {
			continue
		}
		data, err := readRegularBounded(src, maxMihomoGeoFileBytes)
		if err != nil || len(data) == 0 {
			continue
		}
		_ = installGeoCacheFile(cacheDir, spec.name, data)
	}
}

func installGeoCacheFile(cacheDir, name string, data []byte) error {
	if len(data) == 0 || int64(len(data)) > maxMihomoGeoFileBytes {
		return os.ErrInvalid
	}
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return fs.ErrInvalid
	}
	parent, err := os.OpenFile(cacheDir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer parent.Close()

	tmp, err := os.CreateTemp(cacheDir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	mihomoGeoCacheMu.Lock()
	defer mihomoGeoCacheMu.Unlock()

	dst := filepath.Join(cacheDir, name)
	err = os.Link(tmpPath, dst)
	if errors.Is(err, fs.ErrExist) {
		if !removeZeroByteRegularFile(dst) {
			return err
		}
		err = os.Link(tmpPath, dst)
	}
	if err != nil {
		return err
	}
	_ = os.Remove(tmpPath)
	return parent.Sync()
}

func removeZeroByteRegularFile(dst string) bool {
	f, err := os.OpenFile(dst, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	fdInfo, err := f.Stat()
	if err != nil || !fdInfo.Mode().IsRegular() || fdInfo.Size() != 0 {
		return false
	}
	pathInfo, err := os.Lstat(dst)
	if err != nil || !pathInfo.Mode().IsRegular() || pathInfo.Size() != 0 || !os.SameFile(fdInfo, pathInfo) {
		return false
	}
	return os.Remove(dst) == nil
}

func readRegularBounded(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, os.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		return nil, os.ErrInvalid
	}
	return data, nil
}

func (s *Service) fetchProxy() string {
	var via string
	if s.Settings != nil {
		via = s.Runtime().SubFetchProxy
	} else {
		via = s.Config.SubFetchProxy
	}
	return validProxyEnv(via)
}

func (s *Service) mihomoEnv(dir string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TMPDIR=" + dir}
	if via := s.fetchProxy(); via != "" {
		env = append(env,
			"HTTP_PROXY="+via,
			"HTTPS_PROXY="+via,
			"ALL_PROXY="+via,
			"http_proxy="+via,
			"https_proxy="+via,
			"all_proxy="+via,
		)
		for _, k := range []string{"NO_PROXY", "no_proxy"} {
			if v := sanitizeEnvValue(os.Getenv(k)); v != "" {
				env = append(env, k+"="+v)
			}
		}
		return env
	}
	for _, k := range mihomoProxyEnvKeys {
		if v := sanitizeEnvValue(os.Getenv(k)); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func sanitizeEnvValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "\r\n\x00") {
		return ""
	}
	return raw
}

func validProxyEnv(raw string) string {
	raw = sanitizeEnvValue(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return raw
	default:
		return ""
	}
}
