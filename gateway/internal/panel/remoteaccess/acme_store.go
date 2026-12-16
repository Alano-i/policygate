package remoteaccess

import (
	"errors"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"policygate/gateway/internal/panel/store"
)

// localLock protects only local read/modify/write operations. The per-name
// order lock, acquired first, is the only single-flight guard during issuance.
func (a *Service) localLock(name string) (*os.File, error) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		f, err := a.flock(name)
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			return f, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (a *Service) editCleanups(edit func([]any) []any) error {
	l, err := a.localLock("acme/.pending_txt_cleanups.lock")
	if err != nil {
		return err
	}
	defer l.Close()
	var doc M
	if err = store.ReadJSON(a.SecretsDir, "remote-access/"+cleanupDoc+".json", &doc); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && arr(doc["entries"]) == nil {
		return os.ErrInvalid
	}
	return a.saveEntries(edit(arr(doc["entries"])))
}

// Every writer reloads the environment after I/O. A result for one FQDN must
// not erase a newer order, delivery, circuit or rate limit for another.
func (a *Service) lockState(env string) (*os.File, M, error) {
	root := "acme/" + env
	l, err := a.localLock(root + "/.env.lock")
	if err != nil {
		return nil, nil, err
	}
	s := a.envState(env)
	_, statErr := os.Lstat(a.path(root + "/state.json"))
	_, boolOK := s["circuit_open"].(bool)
	if !errors.Is(statErr, os.ErrNotExist) && a.load(root+"/state") == nil ||
		!boolOK || s["environment"] != env ||
		s["next_allowed_at"] != nil && date(s["next_allowed_at"]).IsZero() ||
		s["status"] == "backoff" && s["next_allowed_at"] == nil ||
		s["status"] == "circuit_open" && s["circuit_open"] != true {
		l.Close()
		return nil, nil, os.ErrInvalid
	}
	return l, s, nil
}

func (a *Service) saveState(s M) error {
	s["updated_at"] = now()
	return a.save("acme/"+str(s, "environment")+"/state", s)
}

func (a *Service) pruneOrders(root string) {
	entries, _ := store.ReadDir(a.SecretsDir, "remote-access/"+root+"/orders")
	var completed []string
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "order-") {
			continue
		}
		path := root + "/orders/" + entry.Name()
		if !one(a.load(path + "/order")["status"], "completed", "failed", "expired", "invalid", "valid") {
			continue
		}
		if _, err := os.Lstat(a.path(path + "/pending_key.pem")); errors.Is(err, os.ErrNotExist) {
			completed = append(completed, path)
		}
	}
	slices.Sort(completed)
	for _, path := range completed[:max(0, len(completed)-20)] {
		os.RemoveAll(a.path(path))
	}
}

// The caller owns the local environment lock. Keep the newest six generations
// plus every indexed, installed or pending generation.
func (a *Service) pruneCerts(root string, index, s M) {
	keep := map[string]bool{str(index, "generation"): true}
	for _, key := range []string{"active_generation", "gateway_installed_generation", "pending_delivery_generation"} {
		keep[str(s, key)] = true
	}
	for _, byName := range []M{obj(index["by_fqdn"]), obj(s["pending_delivery_by_fqdn"])} {
		for _, v := range byName {
			keep[str(obj(v), "generation")] = true
		}
	}
	entries, _ := store.ReadDir(a.SecretsDir, "remote-access/"+root+"/certs")
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "acme-") && refRE.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	for _, gen := range names[:max(0, len(names)-6)] {
		if !keep[gen] {
			os.RemoveAll(a.path(root + "/certs/" + gen))
		}
	}
}
