package gateway

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"

	"policygate/gateway/internal/exitprobe"
)

func (s *Server) handleExitProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	limit := int64(exitprobe.MaxPayload)
	if n := s.cfg.MaxRequestBytes; n > 0 && n < limit {
		limit = n
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	var req exitprobe.Request
	err := decoder.Decode(&req)
	if err == nil {
		switch trailing := decoder.Decode(new(any)); trailing {
		case io.EOF:
		case nil:
			err = exitprobe.ErrInvalid
		default:
			err = trailing
		}
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeDecodeError(w, err)
			return
		}
		writeJSON(w, 400, map[string]any{"ok": false, "error": exitprobe.ErrInvalid.Error()})
		return
	}
	if req.RoutingMark == 0 && hasBypassMarkBit(s.cfg.WANProbeMark) {
		req.RoutingMark = uint32(s.cfg.WANProbeMark)
	}
	result, err := (exitprobe.Runner{Binary: s.cfg.SingBoxBin}).Run(r.Context(), req)
	if err == nil {
		writeJSON(w, 200, result)
		return
	}
	status := http.StatusBadGateway
	switch err {
	case exitprobe.ErrBusy:
		status = http.StatusTooManyRequests
	case exitprobe.ErrInvalid:
		status = http.StatusBadRequest
	case exitprobe.ErrUnsupported:
		status = http.StatusNotImplemented
	}
	writeJSON(w, status, map[string]any{"ok": false, "error": err.Error()})
}

func (s *Server) exitProbeSupported() bool {
	_, err := exec.LookPath(s.cfg.SingBoxBin)
	return err == nil
}
