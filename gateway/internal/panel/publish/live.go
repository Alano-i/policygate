package publish

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/fallbackspec"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/internal/panel/subdelivery"
	"policygate/gateway/pkg/render"
)

func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

var backupName = regexp.MustCompile("^live-[0-9]{8}-[0-9]{6}-[a-f0-9]{6}$")

func prune(root string) {
	entries, e := os.ReadDir(root)
	if e != nil {
		return
	}
	var dirs []os.FileInfo
	for _, d := range entries {
		if d.IsDir() && backupName.MatchString(d.Name()) {
			if st, e := d.Info(); e == nil {
				dirs = append(dirs, st)
			}
		}
	}
	slices.SortFunc(dirs, func(x, y os.FileInfo) int { return y.ModTime().Compare(x.ModTime()) })
	for _, d := range dirs[min(20, len(dirs)):] {
		os.RemoveAll(filepath.Join(root, d.Name()))
	}
}

func (s *Service) install(job *batch, message string) (api.M, error) {
	root := s.DataDir
	stage, e := os.MkdirTemp(root, "live.tmp-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(stage)
	if job.private == nil {
		for _, d := range []string{"rendered", "rendered/devices", "artifacts"} {
			if e = os.Mkdir(filepath.Join(stage, d), 0700); e != nil {
				return nil, e
			}
		}
	}
	write := func(name, value string) error { return store.AtomicWrite(filepath.Join(stage, name), []byte(value)) }
	if e = write("policy.yaml", job.raw); e != nil {
		return nil, e
	}
	if e = store.WriteJSON(filepath.Join(stage, "rules.json"), job.result.Rules); e != nil {
		return nil, e
	}
	if job.fallbackSpec != nil && len(job.fallbackSpec.Groups) > 0 {
		if e = store.WriteJSON(filepath.Join(stage, "fallback_spec.json"), job.fallbackSpec); e != nil {
			return nil, e
		}
	}
	digests, sizes, dev := api.M{}, api.M{}, api.M{}
	for k, raw := range job.rendered {
		hash := digest([]byte(raw))
		digests[k] = hash
		if e = write("artifacts/"+hash, raw); e != nil {
			return nil, e
		}
		file := subdelivery.Filename(k)
		if file == "" {
			return nil, os.ErrInvalid
		}
		if e = write("rendered/"+file, raw); e != nil {
			return nil, e
		}
		if name, ok := strings.CutPrefix(k, "device:"); ok {
			dev[name] = len(raw)
		} else {
			sizes[k] = len(raw)
		}
	}
	if job.private == nil {
		s.Live.Lock()
		defer s.Live.Unlock()
		if s.PrivateIsolation() {
			return nil, os.ErrPermission
		}
	}
	live, backups := filepath.Join(root, "live"), filepath.Join(root, "backups")
	name := "live-" + time.Now().Format("20060102-150405") + "-" + api.ID()[:6]
	backup := filepath.Join(backups, name)
	if _, err := os.Lstat(filepath.Join(live, "manifest.json")); errors.Is(err, os.ErrNotExist) {
		entries, err := store.ReadDir(root, "live")
		if err != nil || len(entries) > 0 {
			return nil, os.ErrInvalid
		}
		name = ""
		backup = stage + ".empty"
	} else if err != nil || s.Manifest() == nil {
		return nil, os.ErrInvalid
	}
	if _, err := os.Lstat(backup); !errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrExist
	}
	for _, path := range []string{backups, live} {
		if st, err := os.Lstat(path); err != nil || !st.IsDir() {
			return nil, os.ErrInvalid
		}
	}
	var m api.M
	_, e = s.CommitAndInstall(message, job.raw, func(sha string) error {
		m = api.M{
			"commit_sha":        sha,
			"short_sha":         sha[:7],
			"published_at":      api.Now(),
			"message":           message,
			"backup":            name,
			"digests":           digests,
			"nodes_fingerprint": job.fp,
			"sizes":             sizes,
			"device_sizes":      dev,
			"singbox_compat":    job.compat,
			"target_kernel":     job.kernel,
			"degradations":      job.meta["degradations"],
			"remote_access":     api.M{"enabled": false},
			"gateway_sync":      nil,
		}
		if job.private != nil {
			delete(m, "digests")
			maps.Copy(m, job.private)
			api.Obj(m["gateway_sync"])["sha"] = sha
		}
		if e = store.WriteJSON(filepath.Join(stage, "manifest.json"), m); e != nil {
			return e
		}
		return switchLive(stage, live, backup)
	})
	if e != nil {
		return nil, e
	}
	if name == "" {
		os.RemoveAll(backup)
	} else {
		now := time.Now()
		os.Chtimes(backup, now, now)
		prune(backups)
	}
	for _, dir := range []string{backups, root} {
		d, e := os.Open(dir)
		if e != nil {
			return nil, e
		}
		e = d.Sync()
		d.Close()
		if e != nil {
			return nil, e
		}
	}
	return m, nil
}

// On platforms without directory exchange the live write lock covers both
// renames and restoration of the previous generation on error.
func renameLive(stage, live, backup string) error {
	if e := os.Rename(live, backup); e != nil {
		return e
	}
	if e := os.Rename(stage, live); e != nil {
		return errors.Join(e, os.Rename(backup, live))
	}
	return nil
}

// InstallPrivate runs under Live then Remote, including during crash recovery.
// The batch deliberately contains no rendered bytes.
func (s *Service) InstallPrivate(i, idx, sync api.M) (api.M, error) {
	c := api.Obj(i["candidate_config"])
	ra := api.Copy(c, "enabled", "mode", "revision")
	ra["generation"] = idx["generation"]
	ra["endpoint_count"] = len(api.Arr(c["endpoints"]))
	ra["grant_count"] = len(api.Strings(idx["managed_grant_ids"]))
	j := &batch{fp: api.S(i, "nodes_fingerprint"), compat: api.Obj(i["singbox_compat"]), kernel: api.Obj(i["target_kernel"]), meta: i, private: api.M{"artifact_storage": "private", "private_generation": idx["generation"], "sizes": idx["sizes"], "device_sizes": idx["device_sizes"], "remote_access": ra, "gateway_sync": sync}}
	j.raw, _ = i["policy_yaml"].(string)
	j.result.Rules = api.Obj(i["rules_json"])
	if peers := api.Obj(i["gateway_syncs"]); peers != nil {
		peers[gwdriver.PrimaryID] = sync
		j.private["gateway_syncs"] = peers
	}
	if rawSpec, ok := i["fallback_spec"]; ok && rawSpec != nil {
		if b, err := json.Marshal(rawSpec); err == nil {
			var spec fallbackspec.Spec
			if json.Unmarshal(b, &spec) == nil && len(spec.Groups) > 0 {
				spec.Normalize()
				j.fallbackSpec = &spec
			}
		}
	}
	if j.raw == "" || j.result.Rules == nil {
		return nil, os.ErrInvalid
	}
	return s.install(j, api.S(i, "commit_message"))
}
func (s *Service) SaveSync(m api.M) error {
	return store.WriteJSON(filepath.Join(s.DataDir, "live/manifest.json"), m)
}

func (s *Service) loadLiveFallbackSpec(finalBytes []byte) *fallbackspec.Spec {
	if s.DataDir == "" {
		return nil
	}
	s.Live.RLock()
	raw, err := store.ReadFile(s.DataDir, "live/fallback_spec.json")
	var liveRules api.M
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(raw) == 0) {
		_ = store.ReadJSON(s.DataDir, "live/rules.json", &liveRules)
	}
	s.Live.RUnlock()
	if err == nil && len(raw) > 0 {
		var spec fallbackspec.Spec
		if json.Unmarshal(raw, &spec) != nil || len(spec.Groups) == 0 {
			return nil
		}
		bound := spec.BindConfig(finalBytes)
		bound.Normalize()
		if bound.Validate() != nil {
			return nil
		}
		return bound
	}
	if len(liveRules) == 0 || len(finalBytes) == 0 {
		return nil
	}
	// Legacy published artifacts created before fallback_spec.json existed can be
	// deterministically reconstructed from the same-generation live/rules.json
	// and verified sing-box artifact (never from draft).
	delayURL := ""
	if s.Settings != nil {
		delayURL = s.Runtime().DelayTestURL
	}
	spec, extractErr := render.ExtractFallbackSpec(liveRules, finalBytes, delayURL)
	if extractErr != nil || spec == nil || len(spec.Groups) == 0 {
		return nil
	}
	bound := spec.BindConfig(finalBytes)
	bound.Normalize()
	if bound.Validate() != nil {
		return nil
	}
	return bound
}

func (s *Service) applyToGateway(ctx context.Context, sha string, data []byte, spec *fallbackspec.Spec) error {
	if fa, ok := s.Controller.(gwdriver.FallbackApplier); ok && spec != nil && len(spec.Groups) > 0 {
		return fa.ApplyWithFallback(ctx, sha, data, spec)
	}
	return s.Controller.Apply(ctx, sha, data)
}
