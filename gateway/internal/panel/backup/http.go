package backup

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/store"
)

func (s *Service) Register(m *http.ServeMux) {
	s.write = store.AtomicWriteMode
	for _, action := range []string{"export", "preview", "restore"} {
		m.HandleFunc("POST /api/backup/"+action, s.handle)
	}
}

func (s *Service) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, msg string) { auth.WriteJSON(w, code, api.M{"detail": msg}) }
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if e != nil {
		fail(413, "快照不能超过 5 MiB")
		return
	}
	decode := func(dst any) bool {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		return utf8.Valid(raw) && dec.Decode(dst) == nil && dec.Decode(new(any)) == io.EOF && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))
	}
	bad := func() { fail(400, "快照格式、文件内容或 SHA-256 校验无效") }
	if strings.HasSuffix(r.Pattern, "/export") {
		var opts struct {
			Secrets bool `json:"include_secrets"`
		}
		if !decode(&opts) {
			bad()
			return
		}
		b, e := s.export(opts.Secrets)
		if e != nil {
			fail(500, "无法读取配置文件")
			return
		}
		if _, e = s.validate(b); e != nil {
			fail(400, "当前配置未通过快照校验")
			return
		}
		data, err := marshalSnapshotJSON(b)
		if err != nil {
			fail(500, "快照序列化失败")
			return
		}
		if len(data)+128 > limit {
			fail(413, "配置快照过大")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="policygate-backup-`+b.Exported.Format("20060102-150405")+`.json"`)
		w.Write(data)
		return
	}
	var req struct {
		Bundle   Bundle `json:"bundle"`
		Secrets  bool   `json:"restore_secrets"`
		Preserve bool   `json:"preserve_auth"`
	}
	req.Preserve = true
	preview := strings.HasSuffix(r.Pattern, "/preview")
	if preview && !decode(&req.Bundle) || !preview && !decode(&req) {
		bad()
		return
	}
	summary, e := s.validate(req.Bundle)
	if e != nil {
		bad()
		return
	}
	if preview {
		auth.WriteJSON(w, 200, summary)
		return
	}
	release, ok := s.Begin()
	if !ok {
		fail(409, "发布进行中，请稍后重试")
		return
	}
	defer release()
	if _, monitors := req.Bundle.Files["secrets/vps_monitors.json"]; monitors && req.Secrets && s.PauseFuses != nil {
		resume, ok := s.PauseFuses()
		if !ok {
			fail(409, "有阿里云熔断尚未解除，请先关闭对应监控的熔断开关再恢复")
			return
		}
		defer resume()
	}
	n, e := s.restore(req.Bundle, req.Secrets, req.Preserve)
	if e != nil {
		fail(500, "恢复失败，请检查配置与目录权限")
		return
	}
	auth.WriteJSON(w, 200, api.M{"ok": true, "restored_files": n, "needs_publish": true})
}
