package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestJoinCLI(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ctl", "token")
	t.Setenv("GATEWAY_CTL_TOKEN_FILE", file)
	t.Setenv("GATEWAY_CTL_TOKEN", "")
	t.Setenv("GATEWAY_API_SECRET", "api-key")
	const join = "pgj_test"
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"singbox":{"version":"1.14.0"}}`) }))
	defer agent.Close()
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := os.ReadFile(file)
		var b map[string]any
		if json.NewDecoder(r.Body).Decode(&b) != nil || b["join_token"] != join || b["ctl_token"] != strings.TrimSpace(string(token)) || b["api_secret"] != "api-key" || b["info"] == nil || r.URL.Path != "/api/gateways/enroll" {
			t.Error("bad enrollment")
		}
		fmt.Fprint(w, `{"ok":true,"gateway_id":"gw-test","warning":"pgj_test api-key"}`)
	}))
	defer panel.Close()
	var buf bytes.Buffer
	args := []string{"--panel", panel.URL, "--ctl-url", agent.URL, "--setup", "--token-stdin", "--json"}
	if JoinCLI(args, strings.NewReader(join), &buf, &buf) != 0 {
		t.Fatal("join failed")
	}
	stat, e := os.Stat(file)
	token, _ := os.ReadFile(file)
	if e != nil || stat.Mode().Perm() != 0600 || len(bytes.TrimSpace(token)) != 64 || bytes.Contains(buf.Bytes(), bytes.TrimSpace(token)) || strings.Contains(buf.String(), join) || strings.Contains(buf.String(), "api-key") || !strings.Contains(buf.String(), "gw-test") {
		t.Fatal("unsafe join")
	}
}
