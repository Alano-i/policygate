package publish

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
)

const testClashConfig = `proxies: []
proxy-groups:
  - {name: g, type: select, proxies: [DIRECT]}
rules:
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,g
`

func writeStubScript(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func isolateMihomoPresets(t *testing.T, dirs ...string) {
	t.Helper()
	prevDirs := mihomoPresetGeoDirs
	prevHome := mihomoUserHomeDir
	mihomoPresetGeoDirs = dirs
	mihomoUserHomeDir = func() (string, error) { return "", os.ErrNotExist }
	t.Cleanup(func() {
		mihomoPresetGeoDirs = prevDirs
		mihomoUserHomeDir = prevHome
	})
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range mihomoProxyEnvKeys {
		t.Setenv(k, "")
	}
}

func assertNoTmpLeftovers(t *testing.T, secretsDir string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(secretsDir, "tmp"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("validation temp files survived: entries=%d err=%v", len(entries), err)
	}
}

func assertNoCacheTmpLeftovers(t *testing.T, cacheDir string) {
	t.Helper()
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		t.Fatalf("read cache dir %s: %v", cacheDir, err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Fatalf("unexpected temp file left in cache dir: %s", entry.Name())
		}
	}
}

func TestMihomoValidationReusesCachedGeoFiles(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	s := fixture(t)
	cacheDir := filepath.Join(s.DataDir, "cache")
	if err := os.WriteFile(filepath.Join(cacheDir, "geoip.metadb"), []byte("cached-geoip-metadb"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "geosite.dat"), []byte("cached-geosite-dat"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "Country.mmdb"), []byte("cached-country-mmdb"), 0600); err != nil {
		t.Fatal(err)
	}
	// Empty files and symlinks in DataDir must not be mounted.
	if err := os.WriteFile(filepath.Join(cacheDir, "GeoIP.dat"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	// Fallback file in DataDir should be shadowed by DataDir/cache.
	if err := os.WriteFile(filepath.Join(s.DataDir, "geoip.metadb"), []byte("root-geoip-metadb"), 0600); err != nil {
		t.Fatal(err)
	}

	s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
test "$1" = "-t"
test "$2" = "-d"
dir="$3"
test "$4" = "-f"
cfg="$5"
test "$HOME" = "$dir"
test "$TMPDIR" = "$dir"
test -s "$cfg"
test "$(cat "$dir/geoip.metadb")" = "cached-geoip-metadb"
test "$(cat "$dir/geosite.dat")" = "cached-geosite-dat"
test "$(cat "$dir/GeoSite.dat")" = "cached-geosite-dat"
test "$(cat "$dir/Country.mmdb")" = "cached-country-mmdb"
test ! -e "$dir/GeoIP.dat"
`)

	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
		t.Fatalf("expected ok, got %q", got)
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoGeoCopyIsIndependent(t *testing.T) {
	src := filepath.Join(t.TempDir(), "geoip.metadb")
	dst := filepath.Join(t.TempDir(), "geoip.metadb")
	if err := os.WriteFile(src, []byte("original"), 0400); err != nil {
		t.Fatal(err)
	}
	if err := mountReadOnlyFile(src, dst); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dst)
	if err != nil || info.Mode() != 0400 {
		t.Fatalf("expected read-only regular copy: %v, %v", info, err)
	}
	if err := os.Chmod(dst, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(src)
	if err != nil || info.Mode() != 0400 {
		t.Fatalf("source mode changed: %v, %v", info, err)
	}
	if data, err := os.ReadFile(src); err != nil || string(data) != "original" {
		t.Fatalf("source changed: %q, %v", data, err)
	}
}

func TestMihomoMissingBinaryUsesStaticValidation(t *testing.T) {
	s := fixture(t)
	s.Config.MihomoBin = filepath.Join(t.TempDir(), "missing")
	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "static-only" {
		t.Fatalf("expected static-only, got %q", got)
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoFailureDiscardsProxyCredentials(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)
	s := fixture(t)
	const proxyURL = "http://fixture:r@proxy.example.com:8080"
	if err := s.Settings.SavePanelData(api.M{"sub_fetch_proxy": proxyURL}); err != nil {
		t.Fatal(err)
	}
	s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
[ "$HTTPS_PROXY" = "`+proxyURL+`" ] || exit 0
echo "$HTTPS_PROXY"
echo "$HTTPS_PROXY" >&2
exit 1
`)
	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "error" {
		t.Fatal("expected only the generic error status")
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoValidationFallsBackToDataDirAndIgnoresSymlinks(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	s := fixture(t)
	outside := filepath.Join(t.TempDir(), "outside.metadb")
	if err := os.WriteFile(outside, []byte("outside-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	// Symlink in cache must be ignored in favor of regular file in DataDir.
	if err := os.Symlink(outside, filepath.Join(s.DataDir, "cache", "geoip.metadb")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.DataDir, "geoip.metadb"), []byte("datadir-geoip-metadb"), 0600); err != nil {
		t.Fatal(err)
	}

	s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
test "$(cat "$dir/geoip.metadb")" = "datadir-geoip-metadb"
`)
	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
		t.Fatalf("expected ok, got %q", got)
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoValidationPersistsDownloadedGeoIPCache(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	s := fixture(t)
	logFile := filepath.Join(t.TempDir(), "runs.log")
	s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
if [ -s "$dir/geoip.metadb" ]; then
  test "$(cat "$dir/geoip.metadb")" = "downloaded-geoip-v1"
  echo "cached" >> "`+logFile+`"
else
  printf '%s' "downloaded-geoip-v1" > "$dir/geoip.metadb"
  echo "downloaded" >> "`+logFile+`"
fi
`)

	// First run: missing cache, stub downloads geoip.metadb into dir -> persisted atomically.
	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
		t.Fatalf("first validate: expected ok, got %q", got)
	}
	cachedPath := filepath.Join(s.DataDir, "cache", "geoip.metadb")
	info, err := os.Lstat(cachedPath)
	if err != nil {
		t.Fatalf("expected cached geoip.metadb: %v", err)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("expected regular cached file, got mode %v", info.Mode())
	}
	data, err := os.ReadFile(cachedPath)
	if err != nil || string(data) != "downloaded-geoip-v1" {
		t.Fatalf("unexpected cached content %q err=%v", string(data), err)
	}

	// Second run: reuses persisted cache without re-downloading.
	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
		t.Fatalf("second validate: expected ok, got %q", got)
	}
	logRaw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(logRaw))
	if !slices.Equal(lines, []string{"downloaded", "cached"}) {
		t.Fatalf("unexpected run sequence: %v", lines)
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoValidationPersistFailureDoesNotFailValidation(t *testing.T) {
	t.Run("cache_path_is_regular_file", func(t *testing.T) {
		isolateMihomoPresets(t)
		clearProxyEnv(t)

		s := fixture(t)
		cachePath := filepath.Join(s.DataDir, "cache")
		if err := os.RemoveAll(cachePath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cachePath, []byte("blocked-file"), 0600); err != nil {
			t.Fatal(err)
		}

		s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
printf '%s' "downloaded-geoip-blocked-cache" > "$dir/geoip.metadb"
`)

		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
			t.Fatalf("expected ok even when cache path is a regular file, got %q", got)
		}
		info, err := os.Lstat(cachePath)
		if err != nil || !info.Mode().IsRegular() {
			t.Fatalf("cache path should remain a regular file: info=%v err=%v", info, err)
		}
		data, err := os.ReadFile(cachePath)
		if err != nil || string(data) != "blocked-file" {
			t.Fatalf("cache blocker file unexpectedly modified: data=%q err=%v", string(data), err)
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("target_path_is_directory", func(t *testing.T) {
		isolateMihomoPresets(t)
		clearProxyEnv(t)

		s := fixture(t)
		cacheDir := filepath.Join(s.DataDir, "cache")
		blockingDir := filepath.Join(cacheDir, "geoip.metadb")
		if err := os.MkdirAll(blockingDir, 0700); err != nil {
			t.Fatal(err)
		}

		s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
printf '%s' "downloaded-geoip-dir-collision" > "$dir/geoip.metadb"
`)

		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
			t.Fatalf("expected ok even when target cache entry is a directory, got %q", got)
		}
		info, err := os.Lstat(blockingDir)
		if err != nil || !info.IsDir() {
			t.Fatalf("blocking directory should remain intact: info=%v err=%v", info, err)
		}
		assertNoCacheTmpLeftovers(t, cacheDir)
		assertNoTmpLeftovers(t, s.SecretsDir)
	})
}

func TestMihomoValidationReplacesZeroByteCacheFileWithoutTouchingSymlink(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	s := fixture(t)
	cacheDir := filepath.Join(s.DataDir, "cache")
	emptyCache := filepath.Join(cacheDir, "geoip.metadb")
	if err := os.WriteFile(emptyCache, nil, 0600); err != nil {
		t.Fatal(err)
	}
	outsideEmpty := filepath.Join(t.TempDir(), "outside-empty.mmdb")
	if err := os.WriteFile(outsideEmpty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	symlinkCache := filepath.Join(cacheDir, "Country.mmdb")
	if err := os.Symlink(outsideEmpty, symlinkCache); err != nil {
		t.Fatal(err)
	}

	s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
test ! -e "$dir/geoip.metadb"
test ! -e "$dir/Country.mmdb"
printf '%s' "repaired-geoip-metadb" > "$dir/geoip.metadb"
printf '%s' "repaired-country-mmdb" > "$dir/Country.mmdb"
`)

	if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
		t.Fatalf("expected ok, got %q", got)
	}
	data, err := os.ReadFile(emptyCache)
	if err != nil || string(data) != "repaired-geoip-metadb" {
		t.Fatalf("zero-byte cache file was not replaced: data=%q err=%v", string(data), err)
	}
	linkInfo, err := os.Lstat(symlinkCache)
	if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink cache entry should not be overwritten: info=%v err=%v", linkInfo, err)
	}
	outsideData, err := os.ReadFile(outsideEmpty)
	if err != nil || len(outsideData) != 0 {
		t.Fatalf("symlink target should remain untouched: data=%q err=%v", string(outsideData), err)
	}
	assertNoTmpLeftovers(t, s.SecretsDir)
}

func TestMihomoValidationProxyEnvAndIsolation(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	t.Setenv("ADMIN_TOKEN", "fixture-admin-secret")
	t.Setenv("GATEWAY_API_SECRET", "fixture-gateway-secret")
	t.Setenv("ROUTER_SSH", "root@192.0.2.10")

	parseEnvFile := func(t *testing.T, path string) map[string]string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				got[k] = v
			}
		}
		return got
	}

	t.Run("sub_fetch_proxy_overrides_process_proxy_and_isolates_secrets", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:1111")
		t.Setenv("https_proxy", "http://127.0.0.1:2222")
		t.Setenv("NO_PROXY", "localhost,127.0.0.1")

		s := fixture(t)
		const proxyURL = "http://127.0.0.1:7890"
		if err := s.Settings.SavePanelData(api.M{"sub_fetch_proxy": proxyURL}); err != nil {
			t.Fatal(err)
		}
		envOut := filepath.Join(t.TempDir(), "mihomo.env")
		s.Config.MihomoBin = writeStubScript(t, "mihomo", "#!/bin/sh\nset -eu\nenv > \""+envOut+"\"\n")

		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
			t.Fatalf("expected ok, got %q", got)
		}
		env := parseEnvFile(t, envOut)
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
			if env[k] != proxyURL {
				t.Errorf("%s = %q, want %q", k, env[k], proxyURL)
			}
		}
		if env["NO_PROXY"] != "localhost,127.0.0.1" {
			t.Errorf("NO_PROXY = %q, want localhost,127.0.0.1", env["NO_PROXY"])
		}
		for _, secretKey := range []string{"ADMIN_TOKEN", "GATEWAY_API_SECRET", "ROUTER_SSH"} {
			if _, leaked := env[secretKey]; leaked {
				t.Errorf("secret env %s leaked into mihomo subprocess", secretKey)
			}
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("process_proxy_env_forwarded_when_sub_fetch_proxy_unset", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "socks5://127.0.0.1:7891")
		t.Setenv("no_proxy", ".local")

		s := fixture(t)
		envOut := filepath.Join(t.TempDir(), "mihomo.env")
		s.Config.MihomoBin = writeStubScript(t, "mihomo", "#!/bin/sh\nset -eu\nenv > \""+envOut+"\"\n")

		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
			t.Fatalf("expected ok, got %q", got)
		}
		env := parseEnvFile(t, envOut)
		if env["HTTPS_PROXY"] != "socks5://127.0.0.1:7891" {
			t.Errorf("HTTPS_PROXY = %q, want socks5://127.0.0.1:7891", env["HTTPS_PROXY"])
		}
		if env["no_proxy"] != ".local" {
			t.Errorf("no_proxy = %q, want .local", env["no_proxy"])
		}
		for _, secretKey := range []string{"ADMIN_TOKEN", "GATEWAY_API_SECRET", "ROUTER_SSH"} {
			if _, leaked := env[secretKey]; leaked {
				t.Errorf("secret env %s leaked into mihomo subprocess", secretKey)
			}
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("singbox_remains_isolated_without_proxy_env", func(t *testing.T) {
		clearProxyEnv(t)
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:7890")

		s := fixture(t)
		if err := s.Settings.SavePanelData(api.M{"sub_fetch_proxy": "http://127.0.0.1:7890"}); err != nil {
			t.Fatal(err)
		}
		envOut := filepath.Join(t.TempDir(), "singbox.env")
		s.Config.SingBoxBin = writeStubScript(t, "sing-box", "#!/bin/sh\nset -eu\nenv > \""+envOut+"\"\n")

		raw := `{"outbounds":[{"tag":"d","type":"direct"}],"route":{}}`
		if got := s.validate(context.Background(), "singbox", raw, "", nil, false); got != "ok" {
			t.Fatalf("expected ok, got %q", got)
		}
		env := parseEnvFile(t, envOut)
		for _, k := range append(slices.Clone(mihomoProxyEnvKeys), "ADMIN_TOKEN", "GATEWAY_API_SECRET", "ROUTER_SSH") {
			if _, present := env[k]; present {
				t.Errorf("env %s unexpectedly passed to sing-box", k)
			}
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})
}

func TestMihomoValidationFailureAndTimeoutCleanup(t *testing.T) {
	isolateMihomoPresets(t)
	clearProxyEnv(t)

	t.Run("failure_does_not_persist_or_leave_tmp", func(t *testing.T) {
		s := fixture(t)
		s.Config.MihomoBin = writeStubScript(t, "mihomo-fail", `#!/bin/sh
set -eu
dir="$3"
printf '%s' "partial-bad-geoip" > "$dir/geoip.metadb"
exit 1
`)
		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "error" {
			t.Fatalf("expected error, got %q", got)
		}
		if _, err := os.Lstat(filepath.Join(s.DataDir, "cache", "geoip.metadb")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed validation must not persist geoip.metadb, err=%v", err)
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("timeout_returns_error_and_cleans_up", func(t *testing.T) {
		s := fixture(t)
		s.Config.MihomoBin = writeStubScript(t, "mihomo-slow", `#!/bin/sh
exec sleep 10
`)
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		if got := s.validate(ctx, "clash", testClashConfig, "", nil, true); got != "error" {
			t.Fatalf("expected error on timeout, got %q", got)
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})
}

func TestMihomoValidationUsesUserHomeConfigDir(t *testing.T) {
	t.Run("reuses_non_root_home_mihomo_cache_readonly", func(t *testing.T) {
		isolateMihomoPresets(t)
		clearProxyEnv(t)

		customHome := t.TempDir()
		t.Setenv("HOME", customHome)
		mihomoUserHomeDir = os.UserHomeDir

		homeGeoDir := filepath.Join(customHome, ".config", "mihomo")
		if err := os.MkdirAll(homeGeoDir, 0700); err != nil {
			t.Fatal(err)
		}
		homeGeoFile := filepath.Join(homeGeoDir, "geoip.metadb")
		if err := os.WriteFile(homeGeoFile, []byte("user-home-geoip-metadb"), 0600); err != nil {
			t.Fatal(err)
		}

		s := fixture(t)
		s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
test "$HOME" = "$dir"
test "$(cat "$dir/geoip.metadb")" = "user-home-geoip-metadb"
chmod 600 "$dir/geoip.metadb"
printf '%s' "mutated-temp-copy" > "$dir/geoip.metadb"
`)

		if got := s.validate(context.Background(), "clash", testClashConfig, "", nil, true); got != "ok" {
			t.Fatalf("expected ok, got %q", got)
		}
		data, err := os.ReadFile(homeGeoFile)
		if err != nil || string(data) != "user-home-geoip-metadb" {
			t.Fatalf("source home geoip.metadb should remain untouched: data=%q err=%v", string(data), err)
		}
		if _, err := os.Lstat(filepath.Join(s.DataDir, "cache", "geoip.metadb")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("mounted home geoip.metadb should not be needlessly re-persisted, err=%v", err)
		}
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("deduplicates_root_home_with_preset_dirs", func(t *testing.T) {
		prevHome := mihomoUserHomeDir
		mihomoUserHomeDir = func() (string, error) { return "/root", nil }
		t.Cleanup(func() { mihomoUserHomeDir = prevHome })

		dirs := mihomoGeoSearchDirs("/var/lib/policygate")
		count := 0
		for _, d := range dirs {
			if d == "/root/.config/mihomo" {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("expected /root/.config/mihomo once in %v, got %d", dirs, count)
		}
		if len(dirs) < 3 || dirs[0] != "/var/lib/policygate/cache" || dirs[1] != "/var/lib/policygate" {
			t.Fatalf("expected DataDir/cache and DataDir first, got %v", dirs)
		}
	})
}

func TestMihomoGeoCacheConcurrentPersistence(t *testing.T) {
	t.Run("concurrent_validate_first_persist", func(t *testing.T) {
		isolateMihomoPresets(t)
		clearProxyEnv(t)

		s := fixture(t)
		s.Config.MihomoBin = writeStubScript(t, "mihomo", `#!/bin/sh
set -eu
dir="$3"
if [ -s "$dir/geoip.metadb" ]; then
  test "$(cat "$dir/geoip.metadb")" = "concurrent-geoip-v1"
else
  printf '%s' "concurrent-geoip-v1" > "$dir/geoip.metadb"
fi
`)

		const workers = 8
		results := make([]string, workers)
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				results[idx] = s.validate(context.Background(), "clash", testClashConfig, "", nil, true)
			}(i)
		}
		wg.Wait()

		for i, got := range results {
			if got != "ok" {
				t.Fatalf("worker %d: expected ok, got %q", i, got)
			}
		}
		cacheDir := filepath.Join(s.DataDir, "cache")
		cachedPath := filepath.Join(cacheDir, "geoip.metadb")
		info, err := os.Lstat(cachedPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("unexpected cached file info=%v err=%v", info, err)
		}
		data, err := os.ReadFile(cachedPath)
		if err != nil || string(data) != "concurrent-geoip-v1" {
			t.Fatalf("unexpected cached content=%q err=%v", string(data), err)
		}
		assertNoCacheTmpLeftovers(t, cacheDir)
		assertNoTmpLeftovers(t, s.SecretsDir)
	})

	t.Run("concurrent_persist_preserves_existing_files_and_symlinks", func(t *testing.T) {
		dataDir := t.TempDir()
		cacheDir := filepath.Join(dataDir, "cache")
		if err := os.MkdirAll(cacheDir, 0700); err != nil {
			t.Fatal(err)
		}
		existingGeoIP := filepath.Join(cacheDir, "geoip.metadb")
		if err := os.WriteFile(existingGeoIP, []byte("keep-existing-geoip"), 0600); err != nil {
			t.Fatal(err)
		}
		outsideTarget := filepath.Join(t.TempDir(), "outside-country.mmdb")
		if err := os.WriteFile(outsideTarget, []byte("outside-country-target"), 0600); err != nil {
			t.Fatal(err)
		}
		symlinkCountry := filepath.Join(cacheDir, "Country.mmdb")
		if err := os.Symlink(outsideTarget, symlinkCountry); err != nil {
			t.Fatal(err)
		}
		zeroByteGeoIPDat := filepath.Join(cacheDir, "GeoIP.dat")
		if err := os.WriteFile(zeroByteGeoIPDat, nil, 0600); err != nil {
			t.Fatal(err)
		}

		const workers = 12
		validPayloads := make(map[string]bool, workers)
		workDirs := make([]string, workers)
		payloads := make([]string, workers)
		for i := range workers {
			payload := fmt.Sprintf("worker-%02d-geo-payload", i)
			validPayloads[payload] = true
			payloads[i] = payload
			wdir := t.TempDir()
			workDirs[i] = wdir
			for _, name := range []string{"geoip.metadb", "Country.mmdb", "GeoIP.dat", "geosite.dat"} {
				if err := os.WriteFile(filepath.Join(wdir, name), []byte(payload), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(workers)
		for i := range workers {
			go func(idx int) {
				defer wg.Done()
				<-start
				persistMihomoGeoCache(dataDir, workDirs[idx], nil)
				// Also invoke installGeoCacheFile directly to exercise os.Link EEXIST paths without fast-path Lstat.
				if err := installGeoCacheFile(cacheDir, "geoip.metadb", []byte(payloads[idx])); !errors.Is(err, fs.ErrExist) {
					t.Errorf("worker %d: expected ErrExist for existing non-empty file, got %v", idx, err)
				}
				if err := installGeoCacheFile(cacheDir, "Country.mmdb", []byte(payloads[idx])); !errors.Is(err, fs.ErrExist) {
					t.Errorf("worker %d: expected ErrExist for symlink target, got %v", idx, err)
				}
			}(i)
		}
		close(start)
		wg.Wait()

		if data, err := os.ReadFile(existingGeoIP); err != nil || string(data) != "keep-existing-geoip" {
			t.Fatalf("existing non-empty file was overwritten: data=%q err=%v", string(data), err)
		}
		linkInfo, err := os.Lstat(symlinkCountry)
		if err != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink entry was overwritten: info=%v err=%v", linkInfo, err)
		}
		if data, err := os.ReadFile(outsideTarget); err != nil || string(data) != "outside-country-target" {
			t.Fatalf("symlink target was modified: data=%q err=%v", string(data), err)
		}
		for _, name := range []string{"GeoIP.dat", "geosite.dat"} {
			p := filepath.Join(cacheDir, name)
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
				t.Fatalf("%s unexpected file info=%v err=%v", name, info, err)
			}
			data, err := os.ReadFile(p)
			if err != nil || !validPayloads[string(data)] {
				t.Fatalf("%s unexpected repaired/installed content=%q err=%v", name, string(data), err)
			}
		}
		assertNoCacheTmpLeftovers(t, cacheDir)
	})

	t.Run("install_rejects_symlink_cache_dir", func(t *testing.T) {
		realDir := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "cache-link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		if err := installGeoCacheFile(linkDir, "geoip.metadb", []byte("should-not-write")); err == nil {
			t.Fatal("expected installGeoCacheFile to reject symlink cacheDir")
		}
		entries, err := os.ReadDir(realDir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("symlink target directory should remain empty: entries=%d err=%v", len(entries), err)
		}
	})
}
