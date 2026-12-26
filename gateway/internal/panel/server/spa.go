package server

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/store"
)

func notFound(w http.ResponseWriter) {
	auth.WriteJSON(w, 404, map[string]string{"detail": "Not found"})
}

func reserved(segment string) bool {
	switch strings.ToLower(segment) {
	case "api", "sub", "iptv", "assets", "openapi.json":
		return true
	}
	for _, prefix := range []string{"health", "docs", "redoc", "ws"} {
		if strings.HasPrefix(strings.ToLower(segment), prefix) {
			return true
		}
	}
	return false
}

// Resolve internal symlinks, then reopen the canonical relative path without
// following links. A dangling or escaping link must not trigger SPA fallback.
func resolve(root, name string) (string, error) {
	candidate := filepath.Join(root, name)
	real, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			for p := candidate; p != root; p = filepath.Dir(p) {
				st, e := os.Lstat(p)
				if e == nil && st.Mode()&os.ModeSymlink != 0 {
					return "", fs.ErrPermission
				}
			}
		}
		return "", err
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fs.ErrPermission
	}
	return rel, nil
}

func serveFile(w http.ResponseWriter, r *http.Request, root, name string) error {
	rel, err := resolve(root, name)
	if err != nil {
		return err
	}
	f, err := store.OpenFile(root, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	http.ServeContent(w, r, st.Name(), st.ModTime(), f)
	return nil
}

func spa(dir string) http.Handler {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil || dir == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	}
	root, _ = filepath.Abs(root)
	index, err := resolve(root, "index.html")
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	}
	st, err := os.Stat(filepath.Join(root, index))
	if err != nil || !st.Mode().IsRegular() {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { notFound(w) })
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(r.URL.Path, "/")
		first, rest, _ := strings.Cut(name, "/")
		if name != "" && !fs.ValidPath(name) {
			notFound(w)
			return
		}
		switch name {
		case "manifest.webmanifest":
			w.Header().Set("Content-Type", "application/manifest+json")
		case "theme-init.js":
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		case "sw.js":
			w.Header().Set("Cache-Control", "no-cache, no-store, must-revalidate")
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		if first == "icons" && rest == "" {
			notFound(w)
			return
		}
		if (first == "assets" || first == "icons") && rest != "" {
			assets, e := resolve(root, first)
			if e != nil || serveFile(w, r, filepath.Join(root, assets), rest) != nil {
				notFound(w)
			}
			return
		}
		if reserved(first) {
			notFound(w)
			return
		}
		if name != "" {
			e := serveFile(w, r, root, name)
			if e == nil {
				return
			}
			if !errors.Is(e, fs.ErrNotExist) && !errors.Is(e, fs.ErrInvalid) || strings.HasPrefix(path.Base(name), ".") || len(path.Ext(name)) > 1 {
				notFound(w)
				return
			}
		}
		if serveFile(w, r, root, "index.html") != nil {
			notFound(w)
		}
	})
}
