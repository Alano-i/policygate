package remoteaccess

import (
	"crypto/subtle"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func generation() string {
	return "gen-" + time.Now().UTC().Format("20060102150405") + "-" + api.ID()[:8]
}

func filename(key string) string {
	if k := map[string]string{"singbox": "singbox.json", "clash": "clash.yaml", "surge": "surge.conf"}[key]; k != "" {
		return k
	}
	p := strings.Split(key, ":")
	if len(p) != 3 || p[0] != "device" || !api.Device(p[1]) || !one(p[2], "clash", "surge") {
		return ""
	}
	return "devices/" + p[1] + map[string]string{"clash": ".yaml", "surge": ".conf"}[p[2]]
}

func (a *Service) stage(gen string, p *Plan, rendered map[string]string) error {
	tmp := "generations/.tmp-" + gen
	if e := a.mkdir(tmp + "/devices"); e != nil {
		return e
	}
	defer os.RemoveAll(a.path(tmp))
	hashes, sizes, devices := M{}, M{}, M{}
	for key, content := range rendered {
		name := filename(key)
		if name == "" {
			return os.ErrInvalid
		}
		b := []byte(content)
		hashes[key] = digest(b)
		if d, ok := strings.CutPrefix(key, "device:"); ok {
			devices[d] = len(b)
		} else {
			sizes[key] = len(b)
		}
		if e := store.AtomicWrite(a.path(tmp+"/"+name), b); e != nil {
			return e
		}
	}
	index := M{
		"schema_version":         1,
		"generation":             gen,
		"created_at":             now(),
		"commit_sha":             "",
		"remote_access_enabled":  p.Config["enabled"],
		"remote_access_revision": p.Config["revision"],
		"singbox_sha256":         hashes["singbox"],
		"digests":                hashes,
		"sizes":                  sizes,
		"device_sizes":           devices,
		"device_grants":          p.scope,
	}
	for field, key := range map[string]string{"managed_users": "opaque_user_id", "managed_credential_refs": "credential_ref", "managed_grant_ids": "grant_id"} {
		set := map[string]bool{}
		for _, gs := range p.scope {
			for _, g := range gs {
				set[str(g, key)] = true
			}
		}
		index[field] = append([]string{}, slices.Sorted(maps.Keys(set))...)
	}
	if e := a.save(tmp+"/index", index); e != nil {
		return e
	}
	if e := os.Rename(a.path(tmp), a.path("generations/"+gen)); e != nil {
		return e
	}
	return syncDir(a.path("generations"))
}

func syncDir(dir string) error {
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func (a *Service) artifact(gen, key string, idx M) []byte {
	if !genRE.MatchString(gen) || gen != idx["generation"] || filename(key) == "" {
		return nil
	}
	b := a.read("generations/" + gen + "/" + filename(key))
	if len(b) == 0 || digest(b) != obj(idx["digests"])[key] {
		return nil
	}
	return b
}

// DeviceTargets exposes only published group names, never private artifacts.
// The caller holds Live for the manifest snapshot.
func DeviceTargets(s *api.State, m M) []string {
	s.Remote.RLock()
	defer s.Remote.RUnlock()
	a := &Service{State: s}
	gen := str(m, "private_generation")
	if !genRE.MatchString(gen) || pending(a.load("intent")) {
		return []string{}
	}
	idx := a.load("generations/" + gen + "/index")
	return render.DeviceTargets(a.artifact(gen, "singbox", idx))
}

func safeScope(c, rev, idx M, dev string) bool {
	if !validRev(rev) {
		return false
	}
	for key, v := range obj(idx["device_grants"]) {
		if dev != "" && dev != key {
			continue
		}
		for _, item := range arr(v) {
			ref := obj(item)
			g := find(c, "grants", str(ref, "grant_id"))
			if !eligible(g, rev) || g["credential_ref"] != ref["credential_ref"] || g["opaque_user_id"] != ref["opaque_user_id"] {
				return false
			}
		}
	}
	if dev == "" {
		for k, field := range map[string]string{"managed_users": "opaque_user_ids", "managed_grant_ids": "grant_ids", "managed_credential_refs": "credential_refs"} {
			for _, id := range api.Strings(idx[k]) {
				if obj(rev[field])[id] != nil {
					return false
				}
			}
		}
	}
	return true
}

// Deliver runs inside the caller's Live and Remote read locks.
func Deliver(s *api.State, m M, target, dev, token string, valid, legacy bool) ([]byte, string, int, string) {
	a := Service{State: s}
	act := a.load("active")
	gen := str(act, "active_generation")
	uncertain := pending(a.load("intent"))
	fail := func(n int, msg string) ([]byte, string, int, string) { return nil, "", n, msg }
	if target == "singbox" {
		return fail(403, "RA_SINGBOX_SUB_DISABLED")
	}
	if act["emergency_disabled"] == true {
		return fail(403, "RA_EMERGENCY_DISABLED_LOCKED")
	}
	if len(m) == 0 {
		return fail(503, "尚无已发布配置，请先在面板中完成首次发布")
	}
	if dev != "" && legacy {
		return fail(403, "RA_DEVICE_TOKEN_REQUIRED")
	}
	if gen == "" && act != nil && act["migrated"] != true && m["artifact_storage"] != "private" {
		if dev != "" {
			return fail(403, "RA_DEVICE_TOKEN_REQUIRED")
		}
		if !valid {
			return fail(403, "RA_DEVICE_TOKEN_INVALID")
		}
		idx := a.load("base_fallback/index")
		b := a.read("base_fallback/" + filename(target))
		if !uncertain && len(b) > 0 && str(m, "commit_sha") != "" && idx["commit_sha"] == m["commit_sha"] && obj(idx["digests"])[target] == digest(b) {
			return b, "base_fallback", 200, ""
		}
	}
	if !genRE.MatchString(gen) || gen != m["private_generation"] || m["artifact_storage"] != "private" {
		return fail(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
	}
	idx := a.load("generations/" + gen + "/index")
	c := obj(act["config"])
	rev := a.load("revocations")
	if idx == nil || c == nil || idx["remote_access_enabled"] != c["enabled"] || idx["singbox_sha256"] != act["active_sha256"] {
		return fail(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
	}
	key := target
	if dev != "" && c["enabled"] == true {
		if valid {
			return fail(403, "RA_DEVICE_TOKEN_REQUIRED")
		}
		if code := a.verify(token, dev, target, gen, c, rev); code != "" {
			return fail(403, code)
		}
		if uncertain {
			return fail(503, "RA_PUBLISH_UNCERTAIN_LOCKED")
		}
	} else if !valid {
		return fail(403, "RA_DEVICE_TOKEN_INVALID")
	}
	if dev != "" {
		dk := dev + ":" + target
		key = "device:" + dk
		if obj(m["device_sizes"])[dk] == nil {
			return fail(404, "未发布该设备的订阅")
		}
		if c["enabled"] == true && (len(arr(obj(idx["device_grants"])[dk])) == 0 || !safeScope(c, rev, idx, dk)) {
			return fail(503, "已发布订阅制品缺失、已撤销或摘要不符")
		}
	}
	body := a.artifact(gen, key, idx)
	if body == nil || m["digests"] != nil && obj(m["digests"])[key] != obj(idx["digests"])[key] {
		return fail(503, "已发布订阅制品缺失或摘要不符")
	}
	return body, gen, 200, ""
}

func (a *Service) fallback(m M) error {
	if m == nil || m["artifact_storage"] == "private" {
		return nil
	}
	hashes := M{}
	for _, key := range []string{"clash", "surge"} {
		hash := str(obj(m["digests"]), key)
		b, e := store.ReadFile(a.DataDir, "live/rendered/"+filename(key))
		if errors.Is(e, os.ErrNotExist) && len(hash) == 64 {
			b, e = store.ReadFile(a.DataDir, "live/artifacts/"+hash)
		}
		if e != nil || len(b) == 0 || subtle.ConstantTimeCompare([]byte(digest(b)), []byte(hash)) != 1 {
			continue
		}
		if e = a.mkdir("base_fallback"); e != nil {
			return e
		}
		if e = store.AtomicWrite(a.path("base_fallback/"+filename(key)), b); e != nil {
			return e
		}
		hashes[key] = hash
	}
	if len(hashes) > 0 {
		if e := a.save("base_fallback/index", M{
			"schema_version": 1,
			"digests":        hashes,
			"commit_sha":     m["commit_sha"],
			"short_sha":      m["short_sha"],
			"captured_at":    now(),
		}); e != nil {
			return e
		}
	}
	return nil
}

func (a *Service) purge() error {
	dirs := []string{"live"}
	entries, e := store.ReadDir(a.DataDir, "backups")
	if e != nil {
		return e
	}
	for _, d := range entries {
		if d.IsDir() {
			dirs = append(dirs, "backups/"+d.Name())
		}
	}
	for _, dir := range dirs {
		for _, sub := range []string{"artifacts", "rendered"} {
			if e := os.RemoveAll(filepath.Join(a.DataDir, dir, sub)); e != nil {
				return e
			}
		}
	}
	return nil
}

func (a *Service) prune(gen string) {
	entries, _ := store.ReadDir(a.SecretsDir, "remote-access/generations")
	names := []string{}
	for _, v := range entries {
		if v.IsDir() && genRE.MatchString(v.Name()) && v.Name() != gen {
			names = append(names, v.Name())
		}
	}
	slices.Sort(names)
	for _, name := range names[:max(len(names)-9, 0)] {
		os.RemoveAll(a.path("generations/" + name))
	}
}
