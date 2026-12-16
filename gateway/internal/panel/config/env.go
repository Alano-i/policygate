package config

import (
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/store"
)

func ReadEnv(path string) map[string]string {
	out := map[string]string{}
	data, _ := store.ReadFile(filepath.Dir(path), filepath.Base(path))
	for _, line := range strings.Split(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && !strings.HasPrefix(k, "#") {
			v = strings.TrimSpace(v)
			if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == 34 || v[0] == 39) {
				v = v[1 : len(v)-1]
			}
			out[strings.TrimSpace(k)] = v
		}
	}
	return out
}

func WriteEnv(path string, values ...string) error {
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	return store.AtomicWrite(path, []byte(strings.Join(values, "\n")+"\n"))
}

func Unsafe(values map[string]any) bool {
	for _, v := range values {
		if str, ok := v.(string); ok && strings.IndexFunc(str, unicode.IsControl) >= 0 {
			return true
		}
	}
	return false
}
