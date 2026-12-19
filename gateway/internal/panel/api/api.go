// Package api provides the shared panel state and JSON request boundary.
package api

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/idna"

	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

// ASCIIHost normalizes a user-supplied host name before domain-specific validation.
func ASCIIHost(input string) (string, error) { return idna.Lookup.ToASCII(input) }

type M = map[string]any
type State struct {
	*store.PolicyStore
	Config                    config.Settings
	Settings                  *config.RuntimeSettingsStore
	Draft, Nodes, ConfigWrite sync.RWMutex
	Subs                      sync.RWMutex
	Live                      sync.RWMutex
	// When nested, acquire Live before Remote. Neither protects network I/O.
	Remote sync.RWMutex
}

func (s *State) Runtime() config.Runtime {
	v, e := s.Settings.Snapshot()
	if e != nil {
		return s.Config.Runtime
	}
	return v
}

func (s *State) Policy() (M, string, error) {
	b, e := s.ReadPolicy()
	var m M
	if e == nil {
		e = yaml.Unmarshal(b, &m)
	}
	return m, string(b), e
}

func (s *State) Manifest() M { var m M; store.ReadJSON(s.DataDir, "live/manifest.json", &m); return m }

// AdminLocked also covers unpublished credentials and drafts. Those markers
// require authentication but do not imply a private live generation.
func (s *State) AdminLocked() bool {
	return s.Config.AdminToken == "" && auth.Locked(s.SecretsDir)
}

type enabledMarker struct {
	Enabled bool
	Config  struct{ Enabled bool }
}

// Missing state is normal before remote access is configured. A present but
// unreadable record (including JSON null) must fail closed.
func unreadable[T any](root, path string, v *T) bool {
	err := store.ReadJSON(root, path, &v)
	return v == nil || err != nil && !errors.Is(err, os.ErrNotExist)
}

func (s *State) RemoteAccessEnabled() bool {
	var active enabledMarker
	return unreadable(s.SecretsDir, "remote-access/active.json", &active) ||
		active.Enabled || active.Config.Enabled
}

func (s *State) PrivateIsolation() bool {
	var active struct {
		enabledMarker
		Migrated          bool
		EverEnabled       bool `json:"ever_enabled"`
		EmergencyDisabled bool `json:"emergency_disabled"`
	}
	var intent struct{ Status string }
	var manifest struct {
		Storage      string                 `json:"artifact_storage"`
		Generation   string                 `json:"private_generation"`
		RemoteAccess struct{ Enabled bool } `json:"remote_access"`
	}
	if unreadable(s.SecretsDir, "remote-access/active.json", &active) ||
		active.Enabled || active.Config.Enabled || active.Migrated || active.EverEnabled || active.EmergencyDisabled ||
		unreadable(s.SecretsDir, "remote-access/intent.json", &intent) {
		return true
	}
	switch intent.Status {
	case "pending", "gateway_applied", "uncertain":
		return true
	}
	return unreadable(s.DataDir, "live/manifest.json", &manifest) ||
		manifest.Storage == "private" || manifest.Generation != "" || manifest.RemoteAccess.Enabled
}

func Obj(v any) M { x, _ := v.(M); return x }

func Arr(v any) []any { x, _ := v.([]any); return x }

func Str(v any) string { x, _ := v.(string); return strings.TrimSpace(x) }

func S(m M, k string) string { return Str(m[k]) }

func Or(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func Default(v, d any) any {
	if v == nil {
		return d
	}
	return v
}

func Int(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case string:
		n, _ := strconv.Atoi(x)
		return n
	}
	return 0
}

func Strings(v any) []string {
	if a, ok := v.([]string); ok {
		return a
	}
	if x := Str(v); x != "" {
		return []string{x}
	}
	a := []string{}
	for _, v := range Arr(v) {
		if s := Str(v); s != "" {
			a = append(a, s)
		}
	}
	return a
}

func Unique(a []string) []string {
	out := []string{}
	for _, s := range a {
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func Copy(m M, fields ...string) M {
	out := M{}
	for _, k := range fields {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

func ID() string { var b [6]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

func Now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000-07:00") }

var device = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

func Device(d string) bool { return device.MatchString(d) && !strings.Contains(d, "..") }

type Failure struct {
	Status int
	Detail any
}

func Fail(code int, msg any) (M, *Failure) { return nil, &Failure{code, msg} }

func Bad(msg string) (M, *Failure) { return Fail(400, msg) }

func Body(w http.ResponseWriter, r *http.Request) (M, bool) {
	b := M{}
	if r.Method != "GET" && r.Body != nil {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
		if e := d.Decode(&b); (e != nil && e != io.EOF) || b == nil || d.Decode(new(any)) != io.EOF {
			auth.WriteJSON(w, 422, M{"detail": "Invalid JSON"})
			return nil, false
		}
	}
	return b, true
}

// Validation contains only field locations and static schema messages.
// Never include rejected input values, which can contain credentials.
type Validation []M

func (v *Validation) Add(kind, msg string, loc ...string) {
	*v = append(*v, M{"loc": loc, "type": kind, "msg": msg})
}

func (v *Validation) String(b M, k string, required bool, minimum, maximum int) {
	raw, ok := b[k]
	if !ok {
		if required {
			v.Add("missing", "Field required", "body", k)
		}
		return
	}
	text, ok := raw.(string)
	switch {
	case !ok:
		v.Add("string_type", "Input should be a valid string", "body", k)
	case utf8.RuneCountInString(text) < minimum:
		v.Add("string_too_short", "String should have at least 1 character", "body", k)
	case maximum > 0 && utf8.RuneCountInString(text) > maximum:
		v.Add("string_too_long", "String should have at most "+strconv.Itoa(maximum)+" characters", "body", k)
	}
}

type Endpoint func(*http.Request, M) (M, *Failure)

func Bind(m *http.ServeMux, pattern string, f Endpoint) {
	m.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		b, ok := Body(w, r)
		if !ok {
			return
		}
		v, e := f(r, b)
		w.Header().Set("Cache-Control", "no-store")
		if e != nil {
			out := M{"detail": e.Detail}
			if _, ok := e.Detail.(Validation); ok {
				out["code"] = "REQUEST_VALIDATION_FAILED"
			}
			auth.WriteJSON(w, e.Status, out)
			return
		}
		auth.WriteJSON(w, 200, v)
	})
}
