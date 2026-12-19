package auth

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"policygate/gateway/internal/panel/store"
)

// Locked reads the same generation markers as RemoteAccessStore. An
// unreadable marker must never turn a locked deployment into an open one.
func Locked(root string) bool {
	var active struct {
		Enabled           bool
		Config            struct{ Enabled bool }
		Migrated          bool
		EverEnabled       bool `json:"ever_enabled"`
		EmergencyDisabled bool `json:"emergency_disabled"`
	}
	var draft struct{ Enabled bool }
	var ts struct {
		Enabled bool
		AuthKey string `json:"auth_key"`
	}
	var intent struct{ Status string }
	var dns struct {
		Provider    string
		Credentials map[string]string
	}
	for name, out := range map[string]any{"tailscale": &ts, "active": &active, "draft": &draft, "intent": &intent, "dns_credentials": &dns} {
		err := store.ReadJSON(root, "remote-access/"+name+".json", &out)
		if out == nil || err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	if ts.Enabled || ts.AuthKey != "" || active.Enabled || active.Config.Enabled || active.Migrated || active.EverEnabled || active.EmergencyDisabled || draft.Enabled {
		return true
	}
	switch intent.Status {
	case "pending", "gateway_applied", "uncertain":
		return true
	}
	fields := map[string][]string{"cloudflare": {"api_token"}, "alidns": {"access_key_id", "access_key_secret"}, "tencentcloud": {"secret_id", "secret_key"}}[strings.ToLower(strings.TrimSpace(dns.Provider))]
	complete := len(fields) > 0
	for _, field := range fields {
		complete = complete && dns.Credentials[field] != ""
	}
	if complete {
		return true
	}
	acme := filepath.Join(root, "remote-access", "acme")
	if st, err := os.Lstat(acme); err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	} else if !st.IsDir() {
		return true
	}
	for _, env := range []string{"production", "staging"} {
		dir := filepath.Join(acme, env)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type()&fs.ModeSymlink != 0 {
				return fs.ErrInvalid
			}
			rel, _ := filepath.Rel(dir, path)
			parts := strings.Split(rel, "/")
			if d.Type().IsRegular() && (rel == "account_key.pem" || len(parts) == 3 &&
				(parts[0] == "certs" && parts[2] == "key.pem" || parts[0] == "orders" && parts[2] == "pending_key.pem")) {
				return fs.ErrPermission
			}
			return nil
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true
		}
	}
	return false
}
