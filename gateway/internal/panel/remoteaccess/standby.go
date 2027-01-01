package remoteaccess

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"

	"policygate/gateway/internal/panel/api"
)

// StandbyBase never forwards managed listeners, endpoints, credentials or
// their routing rules to an HTTP control plane, even on first activation.
func StandbyBase(raw []byte) ([]byte, error) {
	if !bytes.Contains(raw, []byte("ra-")) && !bytes.Contains(raw, []byte("/secrets/")) {
		return raw, nil
	}
	var doc M
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return nil, os.ErrInvalid
	}
	var references func(any) bool
	references = func(v any) bool {
		switch x := v.(type) {
		case string:
			return strings.HasPrefix(x, "ra-")
		case []any:
			for _, child := range x {
				if references(child) {
					return true
				}
			}
		case M:
			for _, child := range x {
				if references(child) {
					return true
				}
			}
		}
		return false
	}
	for _, key := range []string{"inbounds", "outbounds", "endpoints", "services"} {
		if list := arr(doc[key]); list != nil {
			doc[key] = slices.DeleteFunc(list, func(v any) bool { return strings.HasPrefix(str(obj(v), "tag"), "ra-") })
		}
	}
	for _, key := range []string{"route", "dns"} {
		section := obj(doc[key])
		if list := arr(section["rules"]); list != nil {
			section["rules"] = slices.DeleteFunc(list, references)
		}
	}
	clean, err := json.Marshal(doc)
	if references(doc) || bytes.Contains(clean, []byte("/secrets/tls/")) {
		return nil, os.ErrPermission
	}
	return clean, err
}

// Caller holds Live. Only return the filtered, verified active artifact.
func StandbyArtifact(s *api.State, m M) []byte {
	s.Remote.RLock()
	defer s.Remote.RUnlock()
	a := Service{State: s}
	gen := str(m, "private_generation")
	active := a.load("active")
	if !genRE.MatchString(gen) || gen != active["active_generation"] || pending(a.load("intent")) {
		return nil
	}
	raw := a.artifact(gen, "singbox", a.load("generations/"+gen+"/index"))
	if raw == nil || digest(raw) != active["active_sha256"] {
		return nil
	}
	clean, _ := StandbyBase(raw)
	return clean
}
