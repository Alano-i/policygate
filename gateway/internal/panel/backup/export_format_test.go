package backup

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func newBackupHTTPTestEnv(t *testing.T) (*http.ServeMux, *Service, *store.PolicyStore) {
	t.Helper()
	st, err := store.New(t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		Runtime:    config.Runtime{DNSProvider: "auto"},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	svc := &Service{
		State:   state,
		Version: "2.4.1",
		Begin:   func() (func(), bool) { return func() {}, true },
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	return mux, svc, st
}

func TestExportSnapshotIndentedUnescapedHTMLAndUTF8Policy(t *testing.T) {
	mux, svc, st := newBackupHTTPTestEnv(t)

	// Write a legacy policy.yaml containing \U escapes and HTML characters (<, >, &)
	// directly to disk (simulating an upgraded host before its next edit).
	legacyDiskPolicy := strings.Join([]string{
		`# 导出快照测试`,
		`version: 1`,
		`settings:`,
		`  ruleset_download_detour: "\U0001F680 默认代理"`,
		`regions:`,
		`  list:`,
		`    - name: "\U0001F1ED\U0001F1F0 香港节点"`,
		`      filter: '(?i)(?:<HK>|a&b)'`,
		`final: "\U0001F680 默认代理"`,
		``,
	}, "\n")
	if err := os.WriteFile(filepath.Join(st.DataDir, "policy.yaml"), []byte(legacyDiskPolicy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Verify HTTP POST /api/backup/export output format.
	req := httptest.NewRequest(http.MethodPost, "/api/backup/export", strings.NewReader(`{"include_secrets":false}`))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/backup/export failed: %d %s", rec.Code, rec.Body.String())
	}
	httpJSON := rec.Body.Bytes()

	// 2. Verify ExportSnapshot helper matches the same formatting rules.
	snapJSON, err := svc.ExportSnapshot(false)
	if err != nil {
		t.Fatalf("ExportSnapshot failed: %v", err)
	}

	for label, raw := range map[string][]byte{"http_export": httpJSON, "ExportSnapshot": snapJSON} {
		text := string(raw)
		if !strings.HasPrefix(text, "{\n  \"schema_version\": 1,") {
			t.Fatalf("%s is not 2-space indented:\n%s", label, text)
		}
		if !strings.HasSuffix(text, "\n") {
			t.Fatalf("%s missing trailing newline", label)
		}
		for _, escaped := range []string{`\u003c`, `\u003e`, `\u0026`, `\U0001F680`, `\\U0001F680`, `\U0001F1ED`, `\\U0001F1ED`} {
			if strings.Contains(text, escaped) {
				t.Fatalf("%s must not contain escaped sequence %q:\n%s", label, escaped, text)
			}
		}
		for _, expected := range []string{`🚀 默认代理`, `🇭🇰 香港节点`, `<HK>`, `a&b`} {
			if !strings.Contains(text, expected) {
				t.Fatalf("%s missing readable content %q:\n%s", label, expected, text)
			}
		}

		var bundle Bundle
		if err := json.Unmarshal(raw, &bundle); err != nil {
			t.Fatalf("%s invalid JSON: %v", label, err)
		}
		if bundle.Hash != checksum(bundle.Files) {
			t.Fatalf("%s checksum mismatch: got %s want %s", label, bundle.Hash, checksum(bundle.Files))
		}
		if strings.Contains(bundle.Files["data/policy.yaml"], `\U000`) {
			t.Fatalf("%s data/policy.yaml still contains \\U000:\n%s", label, bundle.Files["data/policy.yaml"])
		}
	}

	// 3. New formatted UTF-8 snapshot must pass preview and restore cleanly.
	prevReq := httptest.NewRequest(http.MethodPost, "/api/backup/preview", bytes.NewReader(httpJSON))
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview new snapshot failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	restoreBody := `{"bundle":` + string(httpJSON) + `,"restore_secrets":false,"preserve_auth":true}`
	restReq := httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(restoreBody))
	restRec := httptest.NewRecorder()
	mux.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("restore new snapshot failed: %d %s", restRec.Code, restRec.Body.String())
	}
	restoredPolicy, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restoredPolicy), "🚀 默认代理") || strings.Contains(string(restoredPolicy), `\U000`) {
		t.Fatalf("restored policy unexpected:\n%s", restoredPolicy)
	}
}

func TestPreviewAndRestoreBackwardCompatibleWithLegacyCompactEscapedSnapshot(t *testing.T) {
	mux, _, st := newBackupHTTPTestEnv(t)

	legacyPolicy := "version: 1\nsettings:\n  ruleset_download_detour: \"\\U0001F680 默认代理\"\nfinal: \"\\U0001F680 默认代理\"\n"
	files := map[string]string{
		"data/policy.yaml":       legacyPolicy,
		"data/dns_rewrites.json": "[]",
	}
	legacyBundle := Bundle{
		Schema:   1,
		Product:  "policygate",
		Version:  "2.4.0",
		Exported: time.Now().UTC().Truncate(time.Second),
		Secrets:  false,
		Hash:     checksum(files),
		Files:    files,
	}
	compactJSON, err := json.Marshal(legacyBundle)
	if err != nil {
		t.Fatal(err)
	}

	prevReq := httptest.NewRequest(http.MethodPost, "/api/backup/preview", bytes.NewReader(compactJSON))
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview legacy compact snapshot failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	restBody := `{"bundle":` + string(compactJSON) + `,"restore_secrets":false,"preserve_auth":true}`
	restReq := httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(restBody))
	restRec := httptest.NewRecorder()
	mux.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("restore legacy compact snapshot failed: %d %s", restRec.Code, restRec.Body.String())
	}
	got, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != legacyPolicy {
		t.Fatalf("legacy snapshot restore mismatch:\ngot:  %q\nwant: %q", string(got), legacyPolicy)
	}
}

func TestExportPreviewRestoreFlowCollectionLineComments(t *testing.T) {
	mux, _, st := newBackupHTTPTestEnv(t)

	// Legacy draft with flow-style mappings/sequences carrying trailing line comments
	// plus \U emoji escapes. Exporting through store.CanonicalYAML must sanitize flow
	// line comments before clearing FlowStyle so yaml.v3 never corrupts sibling nodes.
	flowDraft := strings.Join([]string{
		`# Flow 集合行尾注释回归`,
		`version: 1`,
		`settings: {ruleset_download_detour: "\U0001F680 默认代理"} # 设置行尾注释`,
		`routes:`,
		`  - {domain: [one.example.com], to: DIRECT} # 规则行尾注释`,
		`  - geosite: cn`,
		`    to: DIRECT`,
		`final: "\U0001F680 默认代理"`,
		``,
	}, "\n")
	if err := os.WriteFile(filepath.Join(st.DataDir, "policy.yaml"), []byte(flowDraft), 0o600); err != nil {
		t.Fatal(err)
	}

	var wantSemantic any
	if err := yaml.Unmarshal([]byte(flowDraft), &wantSemantic); err != nil {
		t.Fatalf("fixture invalid YAML: %v", err)
	}

	expReq := httptest.NewRequest(http.MethodPost, "/api/backup/export", strings.NewReader(`{"include_secrets":false}`))
	expRec := httptest.NewRecorder()
	mux.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK {
		t.Fatalf("POST /api/backup/export failed: %d %s", expRec.Code, expRec.Body.String())
	}
	exportedJSON := expRec.Body.Bytes()

	var bundle Bundle
	if err := json.Unmarshal(exportedJSON, &bundle); err != nil {
		t.Fatalf("exported snapshot invalid JSON: %v", err)
	}
	exportedPolicy := bundle.Files["data/policy.yaml"]
	if strings.Contains(exportedPolicy, `\U000`) {
		t.Fatalf("exported policy still contains \\U escape:\n%s", exportedPolicy)
	}
	for _, wantComment := range []string{"# Flow 集合行尾注释回归", "# 设置行尾注释", "# 规则行尾注释", "🚀 默认代理"} {
		if !strings.Contains(exportedPolicy, wantComment) {
			t.Fatalf("exported policy missing %q:\n%s", wantComment, exportedPolicy)
		}
	}
	var exportedSemantic any
	if err := yaml.Unmarshal([]byte(exportedPolicy), &exportedSemantic); err != nil {
		t.Fatalf("exported policy is not valid YAML: %v\n%s", err, exportedPolicy)
	}
	if !store.YAMLValuesEqual(wantSemantic, exportedSemantic) {
		t.Fatalf("exported policy semantic drift:\ngot:  %#v\nwant: %#v\n--- yaml ---\n%s", exportedSemantic, wantSemantic, exportedPolicy)
	}

	// Preview and restore must both succeed cleanly and preserve comments & semantics.
	prevReq := httptest.NewRequest(http.MethodPost, "/api/backup/preview", bytes.NewReader(exportedJSON))
	prevRec := httptest.NewRecorder()
	mux.ServeHTTP(prevRec, prevReq)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("preview failed: %d %s", prevRec.Code, prevRec.Body.String())
	}

	restBody := `{"bundle":` + string(exportedJSON) + `,"restore_secrets":false,"preserve_auth":true}`
	restReq := httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(restBody))
	restRec := httptest.NewRecorder()
	mux.ServeHTTP(restRec, restReq)
	if restRec.Code != http.StatusOK {
		t.Fatalf("restore failed: %d %s", restRec.Code, restRec.Body.String())
	}
	restoredBytes, err := st.ReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	var restoredSemantic any
	if err := yaml.Unmarshal(restoredBytes, &restoredSemantic); err != nil {
		t.Fatalf("restored policy invalid YAML: %v\n%s", err, restoredBytes)
	}
	if !store.YAMLValuesEqual(wantSemantic, restoredSemantic) {
		t.Fatalf("restored policy semantic drift:\ngot:  %#v\nwant: %#v", restoredSemantic, wantSemantic)
	}
	for _, wantComment := range []string{"# 设置行尾注释", "# 规则行尾注释"} {
		if !strings.Contains(string(restoredBytes), wantComment) {
			t.Fatalf("restored policy lost %q:\n%s", wantComment, restoredBytes)
		}
	}
}
