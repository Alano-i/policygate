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
	"strings"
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

func appendYAMLComment(head, addition string) string {
	addition = strings.TrimSpace(addition)
	if addition == "" {
		return head
	}
	if head == "" {
		return addition
	}
	return head + "\n" + addition
}

// SanitizeFlowCollectionComments migrates trailing line comments off flow-style
// mappings/sequences onto their parent key's head comment (or sequence element's
// head comment) before clearing FlowStyle. Otherwise yaml.v3 drops or misattaches
// the comment onto the next sibling node when CanonicalYAML converts the tree to
// block style, which can corrupt following YAML.
func SanitizeFlowCollectionComments(root *yaml.Node) bool {
	changed := false
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil {
			return
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if (v.Kind == yaml.MappingNode || v.Kind == yaml.SequenceNode) &&
					v.Style&yaml.FlowStyle != 0 && v.LineComment != "" {
					k.HeadComment = appendYAMLComment(k.HeadComment, v.LineComment)
					v.LineComment = ""
					v.Style &^= yaml.FlowStyle
					changed = true
				}
				walk(v)
			}
			return
		}
		if n.Kind == yaml.SequenceNode {
			for _, child := range n.Content {
				if (child.Kind == yaml.MappingNode || child.Kind == yaml.SequenceNode) &&
					child.Style&yaml.FlowStyle != 0 && child.LineComment != "" {
					child.HeadComment = appendYAMLComment(child.HeadComment, child.LineComment)
					child.LineComment = ""
					child.Style &^= yaml.FlowStyle
					changed = true
				}
				walk(child)
			}
			return
		}
		for _, child := range n.Content {
			walk(child)
		}
	}
	walk(root)
	return changed
}

// restoreReadableYAML applies transform to yaml.v3's encoded output and verifies
// the result parses back as a single semantically equivalent YAML mapping. If
// round-trip parsing or semantic verification fails, it conservatively falls back
// to encoded so readability beautification can never block a valid save.
func restoreReadableYAML(encoded []byte, transform func([]byte) []byte) []byte {
	out := transform(encoded)
	if bytes.Equal(out, encoded) {
		return encoded
	}
	var checkDoc yaml.Node
	checkDec := yaml.NewDecoder(bytes.NewReader(out))
	if checkDec.Decode(&checkDoc) != nil || len(checkDoc.Content) != 1 ||
		checkDoc.Content[0].Kind != yaml.MappingNode || checkDec.Decode(new(yaml.Node)) != io.EOF {
		return encoded
	}
	var origVal, nextVal any
	if yaml.Unmarshal(encoded, &origVal) != nil || checkDoc.Decode(&nextVal) != nil || !YAMLValuesEqual(origVal, nextVal) {
		return encoded
	}
	return out
}

// CanonicalYAML keeps mapping order, comments and scalar quoting. Reject
// multiple documents so a rewrite can never silently truncate a draft.
func CanonicalYAML(raw []byte) ([]byte, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&doc) != nil || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode || dec.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("policy.yaml must contain a single mapping")
	}
	SanitizeFlowCollectionComments(doc.Content[0])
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
	encoded := buf.Bytes()
	return restoreReadableYAML(encoded, unescapeYAMLSupplementaryRunes), nil
}
