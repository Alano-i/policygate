package api

import (
	"regexp"
	"strings"
)

var sessionCookie = regexp.MustCompile(`(?i)(\bpg_session\s*=\s*"?)[^\s";,]+`)

// Redact walks decoded upstream JSON, including strings containing JSON escapes.
func Redact(v any, secrets ...string) any {
	cleaned, _ := RedactChanged(v, secrets...)
	return cleaned
}

// RedactChanged lets a proxy forward the original frame when nothing was masked.
func RedactChanged(v any, secrets ...string) (any, bool) {
	changed := false
	switch x := v.(type) {
	case string:
		if strings.Contains(x, "PRIVATE KEY-----") {
			return "[redacted]", true
		}
		if strings.Contains(x, "pg_session") {
			cleaned := sessionCookie.ReplaceAllString(x, "${1}[redacted]")
			changed = cleaned != x
			x = cleaned
		}
		for _, sec := range secrets {
			if sec != "" && strings.Contains(x, sec) {
				x = strings.ReplaceAll(x, sec, "[redacted]")
				changed = true
			}
		}
		return x, changed
	case M:
		for key, value := range x {
			sensitive := false
			switch strings.ToLower(key) {
			case "cluster_psk", "pg_session", "auth_key", "secret", "token", "password", "api_key", "api_hash", "private_key", "key_pem", "authorization", "gateway_ctl_token", "gateway_api_secret":
				sensitive = true
			}
			for _, sec := range secrets {
				if sec != "" && (key == sec || len(sec) >= 4 && strings.Contains(key, sec)) {
					sensitive = true
				}
			}
			if sensitive {
				delete(x, key)
				changed = true
				continue
			}
			cleaned, masked := RedactChanged(value, secrets...)
			if masked {
				x[key] = cleaned
				changed = true
			}
		}
	case []any:
		for i, value := range x {
			cleaned, masked := RedactChanged(value, secrets...)
			if masked {
				x[i] = cleaned
				changed = true
			}
		}
	}
	return v, changed
}
