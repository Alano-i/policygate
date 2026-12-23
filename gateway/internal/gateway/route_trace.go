package gateway

import (
	"net/http"

	"policygate/gateway/internal/routetrace"
)

func (s *Server) handleRouteTrace(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	q := routetrace.DefaultRequest()
	if err := s.decodeStrictBoundedJSONBody(w, r, &q, 4096); err != nil {
		writeJSON(w, 400, map[string]any{"ok": false, "error": routetrace.ErrInvalid.Error()})
		return
	}
	result, err := s.routeTrace.Run(r.Context(), q)
	if err != nil {
		writeJSON(w, routetrace.Status(err), map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, result)
}
