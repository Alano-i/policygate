package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/store"
)

const (
	sessionFile = "session_state.json"
	day         = 24 * 60 * 60
)

func sessionTTL() int64 {
	raw := strings.TrimSpace(os.Getenv("PANEL_SESSION_TTL"))
	if raw == "" {
		return 30 * day
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			seconds = max(1, int64(d/time.Second))
		} else {
			seconds = 0
		}
	}
	if seconds <= 0 {
		log.Print("invalid PANEL_SESSION_TTL, using 30 days")
		return 30 * day
	}
	return min(365*day, max(300, seconds))
}

type sessionState struct {
	Epoch   uint64 `json:"epoch"`
	Secret  string `json:"secret"`
	revoked chan struct{}
}

// A missing file is the pre-v2 state. Never interpret an unreadable file as
// missing, since this would re-enable legacy cookies after revocation.
func readSession(dir string) (sessionState, bool) {
	var state sessionState
	info, err := os.Lstat(filepath.Join(dir, sessionFile))
	if errors.Is(err, os.ErrNotExist) {
		return state, true
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		store.ReadJSON(dir, sessionFile, &state) != nil || state.Epoch == 0 || len(state.Secret) != 64 {
		return sessionState{}, false
	}
	_, err = hex.DecodeString(state.Secret)
	return state, err == nil
}

func (a *Auth) loadSession() {
	a.once.Do(func() {
		a.ttl = sessionTTL()
		state, ok := readSession(a.Config.SecretsDir)
		if !ok {
			log.Print("session_state.json is unsafe, unreadable or corrupt, refusing panel cookies")
			a.invalid = true
		}
		state.revoked = make(chan struct{})
		a.state = state
	})
}

func (a *Auth) currentSession(create bool) (sessionState, bool) {
	a.loadSession()
	a.mu.RLock()
	state, invalid := a.state, a.invalid
	a.mu.RUnlock()
	if create && !invalid && state.Epoch == 0 {
		return a.changeSession(false)
	}
	return state, !invalid
}

// Serialize only creation and rotation. Publish the new epoch after the
// atomic write, and never sign a renewal with a different epoch than verified.
func (a *Auth) changeSession(revoke bool) (sessionState, bool) {
	a.loadSession()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.invalid || !revoke && a.state.Epoch != 0 {
		return a.state, !a.invalid
	}
	dir := a.Config.SecretsDir
	fail := func() (sessionState, bool) {
		log.Print("cannot safely update session_state.json, refusing panel cookies")
		a.invalid = true
		close(a.state.revoked)
		return sessionState{}, false
	}
	if os.MkdirAll(dir, 0700) != nil {
		return fail()
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode().Perm() != 0700 && os.Chmod(dir, 0700) != nil {
		return fail()
	}
	if disk, ok := readSession(dir); !ok || disk.Epoch != a.state.Epoch || disk.Secret != a.state.Secret {
		return fail()
	}
	epoch := max(1, a.state.Epoch)
	if revoke {
		epoch++
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil || epoch == 0 {
		return fail()
	}
	state := sessionState{Epoch: epoch, Secret: hex.EncodeToString(key[:]), revoked: make(chan struct{})}
	if store.WriteJSON(filepath.Join(dir, sessionFile), state) != nil {
		return fail()
	}
	close(a.state.revoked)
	a.state = state
	return state, true
}

func digest(key []byte, message string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return mac.Sum(nil)
}

func (s sessionState) signed(token string, expires int64) string {
	epoch := strconv.FormatUint(s.Epoch, 10)
	expiry := strconv.FormatInt(expires, 10)
	key := digest([]byte(token), "pg_session_v2:"+epoch+":"+s.Secret)
	sig := digest(key, cookieName+":v2:"+epoch+":"+expiry)
	return "v2." + epoch + "." + expiry + "." + hex.EncodeToString(sig)
}

func (a *Auth) issue(w http.ResponseWriter, r *http.Request, state sessionState, now int64) {
	setCookie(w, r, cookieName, state.signed(a.Config.AdminToken, now+a.ttl), int(a.ttl))
}

func (a *Auth) authenticated(w http.ResponseWriter, r *http.Request) bool {
	_, ok := a.authenticate(w, r)
	return ok
}

func (a *Auth) authenticate(w http.ResponseWriter, r *http.Request) (<-chan struct{}, bool) {
	token := a.Config.AdminToken
	if token == "" {
		if crossOriginBrowser(r) {
			return nil, false
		}
		return nil, true
	}
	if hmac.Equal([]byte(header(r)), []byte(token)) {
		return nil, true
	}
	// A delayed renewal or migration can restore pg_session after logout.
	if marker, err := r.Cookie(loggedOutName); err == nil && marker.Value != "" {
		return nil, false
	}
	c, err := r.Cookie(cookieName)
	if err != nil || !sameOrigin(r) {
		return nil, false
	}
	now := time.Now().Unix()
	parts := strings.SplitN(c.Value, ".", 4)
	if len(parts) == 2 {
		expiry, err := strconv.ParseUint(parts[0], 10, 64)
		if err != nil || len(parts[0]) > 12 || int64(expiry) <= now {
			return nil, false
		}
		sig := hex.EncodeToString(digest([]byte(token), cookieName+":"+parts[0]))
		if !hmac.Equal([]byte(parts[1]), []byte(sig)) {
			return nil, false
		}
		state, ok := a.currentSession(w != nil)
		if !ok || state.Epoch > 1 {
			return nil, false
		}
		if w != nil {
			a.issue(w, r, state, now)
		}
		return state.revoked, true
	}
	if len(parts) != 4 || parts[0] != "v2" {
		return nil, false
	}
	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || expires <= now {
		return nil, false
	}
	state, ok := a.currentSession(false)
	if !ok || state.Epoch == 0 || !hmac.Equal([]byte(c.Value), []byte(state.signed(token, expires))) {
		return nil, false
	}
	if w != nil && expires-now <= a.ttl-min(day, a.ttl/2) {
		a.issue(w, r, state, now)
	}
	return state.revoked, true
}
