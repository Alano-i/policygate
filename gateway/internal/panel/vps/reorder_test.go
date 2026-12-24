package vps

import (
	"net/http"
	"path/filepath"
	"testing"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

func TestReorderMonitors(t *testing.T) {
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{State: &api.State{PolicyStore: st}}
	rows := []M{}
	for _, id := range []string{"a", "b", "c"} {
		rows = append(rows, M{"id": id, "name": id, "provider": "kiwivm", "veid": id, "api_key": "key-" + id})
	}
	if err = store.WriteJSON(filepath.Join(s.SecretsDir, monitorsFile), M{"monitors": rows}); err != nil {
		t.Fatal(err)
	}
	order := func() string {
		saved, _, e := s.load()
		if e != nil {
			t.Fatal(e)
		}
		out := ""
		for _, m := range saved {
			if m["api_key"] != "key-"+api.S(m, "id") {
				t.Fatal("credentials moved", m)
			}
			out += api.S(m, "id")
		}
		return out
	}
	call := func(ids any) *api.Failure {
		r, _ := http.NewRequest("POST", "/api/vps/reorder", nil)
		_, f := s.handle(r, M{"ids": ids})
		return f
	}
	if f := call([]any{"c", "a", "b"}); f != nil || order() != "cab" {
		t.Fatal("reorder", f, order())
	}
	for _, bad := range []any{nil, "cab", []any{}, []any{"a", "b"}, []any{"a", "a", "b"}, []any{"a", "b", "x"}, []any{"a", "b", "c", "c"}, []any{"a", "b", 1.0}} {
		if f := call(bad); f == nil || order() != "cab" {
			t.Fatal("accepted", bad, order())
		}
	}
}
