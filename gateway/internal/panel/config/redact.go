package config

import (
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

var (
	joinToken = regexp.MustCompile(`pgj_[A-Za-z0-9_-]{43}`)
	tsKey     = regexp.MustCompile(`tskey-[a-zA-Z0-9_-]+`)
	sensitive = regexp.MustCompile(`(?i)token|secret|password|key|uuid|auth|legacy_prefix|api_hash|credential|psk`)
	pem       = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
	bearer    = regexp.MustCompile(`(?i)(\bbearer\s+)[^\s&"',}\];]+`)
	inline    = regexp.MustCompile(`(?i)(\b(?:pg_session|auth_key|token|device_token|sentinel_token|token_hash|secret|password|pass|key|uuid|auth|authorization|private[_-]key|key_pem|api_key|api_hash|api_token|access_key_id|access_key_secret|secret_id|secret_key|signature|cluster_psk|psk|userkey)["']?\s*[:=]\s*["']?)[^\s&"',}\];]+`)
	userInfo  = regexp.MustCompile(`(://)[^/@\s]+@`)
)

// CollectSecrets returns an in-memory redactor for a single snapshot. Never
// serialize this list into the settings view or cache it on a data volume.
func (s Settings) CollectSecrets(extra ...any) func(string) string {
	seen := make(map[string]bool)
	var values []string
	add := func(v string) {
		if !seen[v] && utf8.RuneCountInString(v) >= 4 {
			seen[v] = true
			values = append(values, v)
		}
	}
	for _, v := range []string{s.AdminToken, s.GatewayCtlToken, s.LegacySubPrefix, s.GatewayAPISecret, env("GATEWAY_CTL_TOKEN_PREV"), env("AGH_PASSWORD"), env("UNIFI_API_KEY"), env("IKUAI_PASSWORD"), env("IKUAI_API_TOKEN"), env("IKUAI_TOKEN"), env("OPENWRT_PASSWORD"), env("OPENWRT_PRIVATE_KEY"), env("ASUS_PASSWORD"), env("ASUS_PRIVATE_KEY")} {
		add(v)
	}
	for _, envKey := range []string{env("OPENWRT_PRIVATE_KEY"), env("ASUS_PRIVATE_KEY")} {
		if envKey != "" {
			addPrivateKeyFragments(envKey, add)
		}
	}
	var visit func(string, any)
	visit = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				visit(k, val)
			}
		case []any:
			for _, val := range x {
				visit(key, val)
			}
		case string:
			if sensitive.MatchString(key) || key == "sub_fetch_proxy" {
				add(x)
			}
			if strings.EqualFold(key, "plugin_opts") {
				if spec := render.ParseShadowTLSPluginOpts(x); spec.Password != "" {
					add(spec.Password)
				}
				for _, part := range strings.Split(x, ";") {
					if k, v, ok := strings.Cut(strings.TrimSpace(part), "="); ok {
						kk := strings.TrimSpace(k)
						if sensitive.MatchString(kk) || strings.EqualFold(kk, "passwd") {
							add(strings.TrimSpace(v))
						}
					}
				}
			}
			if strings.Contains(x, "://") {
				if u, err := url.Parse(x); err == nil {
					if pw, ok := u.User.Password(); ok {
						add(pw)
					}
					for k, vs := range u.Query() {
						if sensitive.MatchString(k) {
							for _, val := range vs {
								add(val)
							}
						}
					}
				}
			}
		}
	}
	visit("sub_fetch_proxy", s.SubFetchProxy)
	add(env("CONN_AGENT_TOKEN"))
	for _, agent := range s.ConnAgents {
		for _, secret := range agent.Secrets() {
			add(secret)
		}
	}
	for _, v := range extra {
		visit("", v)
	}
	for _, name := range []string{"session_state.json", "tokens.json", "nodes.json", "subscriptions.json", "notifications.json", "runtime_settings.json", "gateways.json", "ha_cluster.json", "home-wg.json", "vps_monitors.json", "singbox-overlay.json", "singbox-momo-overlay.json", "client-overlay.json", "remote-access/tailscale.json", "remote-access/draft.json", "remote-access/active.json", "remote-access/dns_credentials.json", "remote-access/credentials.json", "remote-access/tokens.json", "remote-access/revocations.json"} {
		var obj any
		if store.ReadJSON(s.SecretsDir, name, &obj) == nil {
			if name == "subscriptions.json" {
				items, _ := object(obj)["subscriptions"].([]any)
				for _, item := range items {
					add(str(object(item)["url"]))
				}
			}
			if name == "notifications.json" {
				channels := object(obj)
				add(str(object(channels["feishu"])["webhook_url"]))
				add(str(object(channels["webhook"])["url"]))
			}
			if name == "runtime_settings.json" {
				agents, _ := object(obj)["conn_agents"].([]any)
				for _, v := range agents {
					a := Agent{URL: str(object(v)["url"]), Token: str(object(v)["token"])}
					for _, secret := range a.Secrets() {
						add(secret)
					}
				}
			}
			visit("", obj)
		}
	}
	var visitDir func(string)
	visitDir = func(dir string) {
		files, _ := store.ReadDir(s.SecretsDir, dir)
		for _, file := range files {
			name := filepath.Join(dir, file.Name())
			if file.IsDir() {
				visitDir(name)
				continue
			}
			var value any
			if file.Type().IsRegular() && filepath.Ext(file.Name()) == ".json" &&
				store.ReadJSON(s.SecretsDir, name, &value) == nil {
				visit("", value)
			}
		}
	}
	visitDir("subscriptions_cache")
	visitDir("remote-access/credentials")
	collectPrivateKeys(s.SecretsDir, add)
	if s.OpenWrtEnvPath != "" {
		if dir := filepath.Dir(s.OpenWrtEnvPath); dir != "" && dir != s.SecretsDir {
			if raw, err := store.ReadFile(dir, "openwrt_id"); err == nil {
				addPrivateKeyFragments(string(raw), add)
			}
		}
	}
	if s.ASUSEnvPath != "" {
		if dir := filepath.Dir(s.ASUSEnvPath); dir != "" && dir != s.SecretsDir {
			if raw, err := store.ReadFile(dir, "asus_id"); err == nil {
				addPrivateKeyFragments(string(raw), add)
			}
		}
	}
	emergency, _ := store.ReadFile(s.SecretsDir, "remote-access/emergency_disable.token")
	add(strings.TrimSpace(string(emergency)))
	for _, path := range []string{s.UnifiEnvPath, s.IkuaiEnvPath, s.OpenWrtEnvPath, s.ASUSEnvPath, s.AGHEnvPath} {
		data, _ := store.ReadFile(filepath.Dir(path), filepath.Base(path))
		for _, line := range strings.Split(string(data), "\n") {
			k, v, _ := strings.Cut(line, "=")
			visit(k, strings.Trim(strings.TrimSpace(v), "'\""))
		}
	}
	for _, path := range []string{s.GatewayCtlTokenFile, env("GATEWAY_CTL_TOKEN_PREV_FILE"), filepath.Join(s.SecretsDir, "gateway-ctl.token")} {
		data, _ := store.ReadFile(filepath.Dir(path), filepath.Base(path))
		add(strings.TrimSpace(string(data)))
	}
	sort.Slice(values, func(i, j int) bool { return len(values[i]) > len(values[j]) })
	return func(text string) string {
		text = pem.ReplaceAllString(text, "***")
		for _, secret := range values {
			text = strings.ReplaceAll(text, secret, "***")
		}
		return RedactText(text)
	}
}

// RedactText masks inline credentials without scanning the private store.
func RedactText(text string) string {
	text = joinToken.ReplaceAllString(text, "***")
	text = tsKey.ReplaceAllString(text, "***")
	text = userInfo.ReplaceAllString(text, "${1}***@")
	text = bearer.ReplaceAllString(text, "${1}***")
	return inline.ReplaceAllString(text, "${1}***")
}

func addPrivateKeyFragments(raw string, add func(string)) {
	key := strings.TrimSpace(raw)
	if key == "" {
		return
	}
	add(key)
	var body strings.Builder
	for _, line := range strings.Split(key, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "-----") {
			continue
		}
		body.WriteString(line)
		if len(line) >= 16 {
			add(line)
		}
	}
	if body.Len() >= 16 {
		add(body.String())
	}
}

// A log entry can contain only the body of a PEM key or a single line.
func collectPrivateKeys(root string, add func(string)) {
	collect := func(name string) {
		raw, err := store.ReadFile(root, name)
		if err != nil {
			return
		}
		addPrivateKeyFragments(string(raw), add)
	}
	collect("ssh/id_ed25519")
	collect("openwrt_id")
	collect("asus_id")
	for _, env := range []string{"staging", "production"} {
		base := filepath.Join("remote-access/acme", env)
		collect(filepath.Join(base, "account_key.pem"))
		for dir, name := range map[string]string{"certs": "key.pem", "orders": "pending_key.pem"} {
			parent := filepath.Join(base, dir)
			entries, _ := store.ReadDir(root, parent)
			for _, entry := range entries {
				if entry.IsDir() {
					collect(filepath.Join(parent, entry.Name(), name))
				}
			}
		}
	}
}

func (a Agent) PublicURL() string {
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
func (a Agent) Secrets() []string {
	values := []string{a.Token}
	if u, e := url.Parse(a.URL); e == nil {
		if u.User != nil {
			pw, _ := u.User.Password()
			values = append(values, pw, u.User.Username())
		}
		for _, vs := range u.Query() {
			values = append(values, vs...)
		}
	}
	return values
}
