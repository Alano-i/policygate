package gateway

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

func DNSDigest(v any) string {
	data, _ := json.Marshal(v)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

// Share exactly the same validation and normalization with the panel mirror.
type DNSRewrite = dnsRewrite
type DNSUpstreams = dnsUpstreamsSnapshot

func (u *dnsUpstreamsSnapshot) Validate() error {
	primary, fallbacks, e := validateDNSUpstreams(u.Upstream, u.FallbackUpstreams, "")
	if e == nil {
		u.Upstream, u.FallbackUpstreams = primary, fallbacks
	}
	return e
}

func ValidateDNSRewrites(items []DNSRewrite) error {
	if items == nil {
		return errors.New("missing DNS rewrites")
	}
	_, err := compileDNSRules(items)
	return err
}

func (s *Server) syncDNSRewrites(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Items []dnsRewrite `json:"items"`
	}
	if err := s.decodeStrictJSONBody(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	if body.Items == nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": "缺少重写记录列表"})
		return
	}
	d := s.dns
	d.rules.writer.Lock()
	defer d.rules.writer.Unlock()
	if err := d.rules.replace(body.Items); err != nil {
		code := 400
		if errors.Is(err, errDNSPersist) {
			code = 500
		}
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	d.cache.clear()
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(body.Items), "sha256": DNSDigest(body.Items)})
}
