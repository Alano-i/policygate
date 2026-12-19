// Package remoteaccess manages private subscription generations and their credentials.
package remoteaccess

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/store"
)

type M = api.M

var str = api.S
var obj = api.Obj
var arr = api.Arr
var num = api.Int
var now = api.Now
var genRE = regexp.MustCompile("^gen-[0-9]{14}-[a-f0-9]{8}$")
var refRE = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")

type Service struct {
	*api.State
	Kernel                        *kernelcaps.Resolver
	Drivers                       *gwdriver.Manager
	CertAlert                     func(fq string, failed bool)
	Install                       func(M, M, M) (M, error)
	SaveSync                      func(M) error
	Nodes                         func(*api.State) ([]api.M, error)
	publishing, syncing, cleaning atomic.Bool
	client                        *http.Client
}

func New(s *api.State, d *gwdriver.Manager) (*Service, error) {
	a := &Service{State: s, Drivers: d, client: gwdriver.Client(20 * time.Second)}
	return a, a.init()
}

func (a *Service) path(name string) string { return filepath.Join(a.SecretsDir, "remote-access", name) }
func (a *Service) mkdir(dir string) error {
	if dir != "" && !fs.ValidPath(dir) {
		return os.ErrInvalid
	}
	p := a.SecretsDir
	for _, v := range strings.Split("remote-access/"+dir, "/") {
		if v == "" {
			continue
		}
		p = filepath.Join(p, v)
		if err := os.Mkdir(p, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if st, e := os.Lstat(p); e != nil || !st.IsDir() {
			return os.ErrInvalid
		}
		if e := os.Chmod(p, 0700); e != nil {
			return e
		}
	}
	return nil
}

func (a *Service) read(name string) []byte {
	b, _ := store.ReadFile(a.SecretsDir, "remote-access/"+name)
	return b
}

func (a *Service) load(name string) M {
	var m M
	if json.Unmarshal(a.read(name+".json"), &m) != nil {
		return nil
	}
	return m
}

func (a *Service) save(name string, m M) error {
	if !fs.ValidPath(name) {
		return os.ErrInvalid
	}
	return store.WriteJSON(a.path(name+".json"), m)
}

func (a *Service) init() error {
	for _, d := range []string{"generations", "credentials"} {
		if e := a.mkdir(d); e != nil {
			return e
		}
	}
	for k, m := range map[string]M{
		"draft":       defaults(),
		"active":      {"config": defaults(), "active_generation": "", "active_sha256": "", "activated_at": nil, "migrated": false, "ever_enabled": false, "emergency_disabled": false},
		"intent":      {"status": "clean"},
		"tokens":      {"schema_version": 1, "tokens": []any{}},
		"revocations": {"schema_version": 1, "revocation_version": 0, "opaque_user_ids": M{}, "credential_refs": M{}, "token_ids": M{}, "grant_ids": M{}},
	} {
		if _, e := os.Lstat(a.path(k + ".json")); errors.Is(e, os.ErrNotExist) {
			if e = a.save(k, m); e != nil {
				return e
			}
		} else if e != nil {
			return e
		}
	}
	return nil
}

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func canonical(x any) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(x)
	return strings.TrimSpace(b.String())
}

func hashToken(t string) string { return digest([]byte("policygate:ra:device-token:v1:" + t)) }
func secret() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func find(c M, key, id string) M {
	for _, v := range arr(c[key]) {
		if str(obj(v), "id") == id {
			return obj(v)
		}
	}
	return nil
}

func validRev(r M) bool {
	for _, k := range []string{"token_ids", "grant_ids", "opaque_user_ids", "credential_refs"} {
		if obj(r[k]) == nil {
			return false
		}
	}
	return true
}

func revoked(g, r M) bool {
	return !validRev(r) || obj(r["grant_ids"])[str(g, "id")] != nil || obj(r["opaque_user_ids"])[str(g, "opaque_user_id")] != nil || obj(r["credential_refs"])[str(g, "credential_ref")] != nil
}

func date(x any) time.Time { t, _ := time.Parse(time.RFC3339Nano, api.Str(x)); return t }
func eligible(g, r M) bool {
	return g["enabled"] == true && !revoked(g, r) && (g["expires_at"] == nil || date(g["expires_at"]).After(time.Now()))
}

func pending(i M) bool {
	return i == nil || slices.Contains([]string{"pending", "gateway_applied", "uncertain"}, str(i, "status"))
}

func failure(status int, code string) (M, *api.Failure) {
	return api.Fail(status, M{"code": code, "detail": Message(code)})
}

func invalid() (M, *api.Failure) { return failure(422, "RA_VALIDATION_FAILED") }
func storage() (M, *api.Failure) { return failure(503, "RA_PUBLISH_UNCERTAIN_LOCKED") }
func (a *Service) issue(id string, b M) (M, *api.Failure) {
	a.Remote.Lock()
	defer a.Remote.Unlock()
	target := str(b, "target")
	days := num(api.Default(b["expires_in_days"], 90))
	policy := api.Or(str(b, "generation_policy"), "active")
	if (target != "clash" && target != "surge") || days < 1 || days > 365 || policy != "active" && !genRE.MatchString(policy) {
		return invalid()
	}
	g := find(obj(a.load("active")["config"]), "grants", id)
	if g == nil {
		g = find(a.load("draft"), "grants", id)
	}
	if g == nil {
		return failure(404, "RA_GRANT_NOT_FOUND")
	}
	if !eligible(g, a.load("revocations")) {
		return failure(403, "RA_GRANT_REVOKED_OR_INACTIVE")
	}
	if !slices.Contains(api.Strings(g["targets"]), target) {
		return failure(400, "RA_DEVICE_TOKEN_SCOPE_MISMATCH")
	}
	expiry := time.Now().UTC().AddDate(0, 0, days)
	if exp := date(g["expires_at"]); !exp.IsZero() && exp.Before(expiry) {
		expiry = exp
	}
	raw := secret()
	t := M{
		"token_id":          "rat-" + api.ID() + api.ID()[:4],
		"grant_id":          id,
		"device_id":         g["device_id"],
		"target":            target,
		"generation_policy": policy,
		"created_at":        now(),
		"expires_at":        expiry.Format(time.RFC3339Nano),
	}
	rec := maps.Clone(t)
	rec["token_hash"] = hashToken(raw)
	rec["revoked"] = false
	rec["revoked_at"] = nil
	doc := a.load("tokens")
	if doc == nil {
		return storage()
	}
	doc["tokens"] = append(arr(doc["tokens"]), rec)
	if a.save("tokens", doc) != nil {
		return storage()
	}
	t["token"] = raw
	return t, nil
}

func (a *Service) verify(raw, dev, target, gen string, c, rev M) string {
	hash := hashToken(raw)
	var t M
	for _, v := range arr(a.load("tokens")["tokens"]) {
		if subtle.ConstantTimeCompare([]byte(hash), []byte(str(obj(v), "token_hash"))) == 1 {
			t = obj(v)
		}
	}
	if t == nil {
		return "RA_DEVICE_TOKEN_INVALID"
	}
	if t["revoked"] == true || obj(rev["token_ids"])[str(t, "token_id")] != nil {
		return "RA_DEVICE_TOKEN_REVOKED"
	}
	if !date(t["expires_at"]).After(time.Now()) {
		return "RA_DEVICE_TOKEN_EXPIRED"
	}
	if t["device_id"] != dev || t["target"] != target || t["generation_policy"] != "active" && t["generation_policy"] != gen {
		return "RA_DEVICE_TOKEN_SCOPE_MISMATCH"
	}
	g := find(c, "grants", str(t, "grant_id"))
	if c["enabled"] != true || !eligible(g, rev) {
		return "RA_GRANT_REVOKED_OR_INACTIVE"
	}
	if g["device_id"] != dev || !slices.Contains(api.Strings(g["targets"]), target) {
		return "RA_DEVICE_TOKEN_SCOPE_MISMATCH"
	}
	return ""
}

// Revoke persists the deny list first. Partial writes cannot restore access.
func (a *Service) revoke(grant, token, reason string, emergency bool) (M, *api.Failure) {
	rev, doc, d, active := a.load("revocations"), a.load("tokens"), a.load("draft"), a.load("active")
	c := obj(active["config"])
	if !validRev(rev) || doc == nil || d == nil || c == nil {
		return storage()
	}
	stamp := now()
	entry := M{"revoked_at": stamp, "reason": reason}
	out := M{"ok": true, "revoked_at": stamp}
	dg, ag := find(d, "grants", grant), find(c, "grants", grant)
	if grant != "" {
		if ag == nil && dg == nil {
			return failure(404, "RA_GRANT_NOT_FOUND")
		}
		for _, g := range []M{dg, ag} {
			if g == nil {
				continue
			}
			g["enabled"] = false
			out["opaque_user_id"] = g["opaque_user_id"]
			obj(rev["grant_ids"])[grant] = entry
			obj(rev["credential_refs"])[str(g, "credential_ref")] = entry
			obj(rev["opaque_user_ids"])[str(g, "opaque_user_id")] = entry
		}
		out["grant_id"] = grant
	}
	count := 0
	for _, v := range arr(doc["tokens"]) {
		t := obj(v)
		id := str(t, "token_id")
		if id == "" {
			return storage()
		}
		if emergency && t["revoked"] == true {
			continue
		}
		if !emergency && (token != "" && id != token || grant != "" && t["grant_id"] != grant) {
			continue
		}
		t["revoked"] = true
		t["revoked_at"] = api.Default(t["revoked_at"], stamp)
		obj(rev["token_ids"])[id] = entry
		count++
		if token != "" {
			maps.Copy(out, api.Copy(t, "grant_id", "device_id", "target", "revoked", "revoked_at"))
		}
	}
	if token != "" {
		if count == 0 {
			return failure(404, "RA_TOKEN_NOT_FOUND")
		}
		out["token_id"] = token
	} else {
		out["revoked_token_count"] = count
	}
	if emergency {
		d["enabled"] = false
		c["enabled"] = false
		active["active_generation"] = ""
		active["active_sha256"] = ""
		active["migrated"] = true
		active["ever_enabled"] = true
		active["emergency_disabled"] = true
		if a.save("active", active) != nil {
			return storage()
		}
		i := a.load("intent")
		if pending(i) {
			if i == nil {
				i = M{}
			}
			i["status"] = "emergency_superseded"
			i["superseded_at"] = stamp
			i["last_reconcile_error"] = "RA_EMERGENCY_DISABLED_LOCKED"
			if a.save("intent", i) != nil {
				return storage()
			}
		}
		os.RemoveAll(a.path("base_fallback"))
		out = M{
			"ok":                  true,
			"revoked_token_count": count,
			"draft_revision":      num(d["revision"]) + 1,
			"emergency_disabled":  true,
			"enabled":             false,
			"note":                "请恢复管理员认证并重新发布洁净配置",
		}
	}
	rev["revocation_version"] = num(rev["revocation_version"]) + 1
	if a.save("revocations", rev) != nil || a.save("tokens", doc) != nil {
		return storage()
	}
	if dg != nil || emergency {
		d["revision"] = num(d["revision"]) + 1
		if a.save("draft", d) != nil {
			return storage()
		}
	}
	if ag != nil && a.save("active", active) != nil {
		return storage()
	}
	return out, nil
}

func Emergency(dir string) (M, error) {
	if st, e := os.Lstat(dir); e != nil || !st.IsDir() {
		return nil, os.ErrInvalid
	}
	s := &api.State{PolicyStore: &store.PolicyStore{SecretsDir: dir}}
	a, e := New(s, nil)
	if e != nil {
		return nil, e
	}
	out, f := a.revoke("", "", "emergency_disable", true)
	if f != nil {
		return nil, os.ErrInvalid
	}
	return out, nil
}

func (a *Service) call(ctx context.Context, method, path string, b M) (M, error) {
	d := a.Drivers.Current()
	if !local(d) {
		return nil, gwdriver.ErrUnavailable
	}
	return d.Call(ctx, method, path, b)
}

func local(d gwdriver.GatewayController) bool {
	m := d.Metadata()
	return m["driver_name"] == "native_agent" && m["is_uds_transport"] == true && m["deployment_mode"] != "client_only"
}
