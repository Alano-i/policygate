package store

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

//go:embed starter.yaml
var starter []byte

type PolicyStore struct {
	DataDir, SecretsDir string
	historyMu           sync.RWMutex
	commits             []Commit
}

func New(data, secrets string) (*PolicyStore, error) {
	s := &PolicyStore{DataDir: data, SecretsDir: secrets}
	if err := s.bootstrap(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *PolicyStore) bootstrap() error {
	if err := ensureDir(s.DataDir); err != nil {
		return err
	}
	for _, dir := range []string{s.SecretsDir, filepath.Join(s.SecretsDir, "subscriptions_cache"), filepath.Join(s.SecretsDir, "tmp"), s.path("live"), s.path("backups"), s.path("history"), s.path("cache")} {
		if err := ensureDir(dir); err != nil {
			return err
		}
		if err := privateTree(dir); err != nil {
			return err
		}
	}
	if err := ensureDir(s.path("history/blobs")); err != nil {
		return err
	}
	if err := s.initDraft(); err != nil {
		return err
	}
	overlay, err := s.OverlayPath()
	if err != nil {
		return err
	}
	for name, content := range map[string]string{
		filepath.Base(overlay): "{}", "nodes.json": `{"nodes":[]}`,
		"client-overlay.json": "{}", "home-wg.json": `{"devices":{}}`,
	} {
		path := filepath.Join(s.SecretsDir, name)
		if ok, err := exists(path); err != nil {
			return err
		} else if !ok {
			if err := AtomicWrite(path, []byte(content+"\n")); err != nil {
				return err
			}
		}
	}
	path := filepath.Join(s.SecretsDir, "tokens.json")
	if ok, err := exists(path); err != nil {
		return err
	} else if !ok {
		key := make([]byte, 24)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		token := map[string]any{"id": "default", "name": "默认订阅令牌", "token": base64.RawURLEncoding.EncodeToString(key), "enabled": true, "created_at": time.Now().UTC().Format("2006-01-02T15:04:05.000000-07:00")}
		if err := WriteJSON(path, map[string]any{"tokens": []any{token}, "legacy_prefix": ""}); err != nil {
			return err
		}
	}
	return s.initHistory()
}

func (s *PolicyStore) path(name string) string { return filepath.Join(s.DataDir, name) }

func (s *PolicyStore) OverlayPath() (string, error) {
	legacy := filepath.Join(s.SecretsDir, "singbox-momo-overlay.json")
	if ok, err := exists(legacy); err != nil || ok {
		return legacy, err
	}
	return filepath.Join(s.SecretsDir, "singbox-overlay.json"), nil
}

func (s *PolicyStore) LoadOverlay() (map[string]any, error) {
	p, err := s.OverlayPath()
	if err != nil {
		return nil, err
	}
	var value map[string]any
	err = ReadJSON(s.SecretsDir, filepath.Base(p), &value)
	return value, err
}

func (s *PolicyStore) SaveOverlay(value map[string]any) error {
	p, err := s.OverlayPath()
	if err != nil {
		return err
	}
	return WriteJSON(p, value)
}

func (s *PolicyStore) LoadTokens() (map[string]any, error) {
	var value map[string]any
	err := ReadJSON(s.SecretsDir, "tokens.json", &value)
	return value, err
}

func (s *PolicyStore) initDraft() error {
	git, err := exists(s.path(".git"))
	if err != nil {
		return err
	}
	history, err := exists(s.path("history/index.json"))
	if err != nil {
		return err
	}
	for _, name := range []string{"policy.yaml", "live/policy.yaml"} {
		raw, err := ReadFile(s.DataDir, name)
		if errors.Is(err, fs.ErrNotExist) {
			if name == "policy.yaml" {
				return s.WritePolicy(starter)
			}
			continue
		}
		if err != nil {
			return err
		}
		if name == "policy.yaml" {
			f, e := OpenFile(s.DataDir, name)
			if e != nil {
				return e
			}
			st, e := f.Stat()
			if e == nil && st.Mode().Perm() != 0600 {
				e = f.Chmod(0600)
			}
			f.Close()
			if e != nil {
				return e
			}
		}
		if !git && !history {
			if data, e := CanonicalYAML(raw); e == nil && !bytes.Equal(raw, data) {
				if err = AtomicWrite(s.path(name), data); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *PolicyStore) ReadPolicy() ([]byte, error) { return ReadFile(s.DataDir, "policy.yaml") }

func (s *PolicyStore) WritePolicy(raw []byte) error {
	data, err := CanonicalYAML(raw)
	if err != nil {
		return err
	}
	return AtomicWrite(s.path("policy.yaml"), data)
}

// CanonicalYAML keeps mapping order, comments and scalar quoting. Reject
// multiple documents so a rewrite can never silently truncate a draft.
func CanonicalYAML(raw []byte) ([]byte, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || dec.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("policy.yaml must contain a single mapping")
	}
	var block func(*yaml.Node)
	block = func(n *yaml.Node) {
		n.Style &^= yaml.FlowStyle
		for _, child := range n.Content {
			block(child)
		}
	}
	block(&doc)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
