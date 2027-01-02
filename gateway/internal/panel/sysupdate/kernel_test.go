package sysupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/store"
)

func boolPtr(v bool) *bool { return &v }

func buildMinimalELF64(machine elf.Machine, withInterp bool) []byte {
	const ehdrSize = 64
	const phdrSize = 56
	phnum := 1
	if withInterp {
		phnum = 2
	}
	buf := make([]byte, ehdrSize+phnum*phdrSize)
	// e_ident
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[32:40], ehdrSize) // e_phoff
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize) // e_ehsize
	binary.LittleEndian.PutUint16(buf[54:56], phdrSize) // e_phentsize
	binary.LittleEndian.PutUint16(buf[56:58], uint16(phnum))

	// Program header 0: PT_LOAD
	binary.LittleEndian.PutUint32(buf[ehdrSize:ehdrSize+4], uint32(elf.PT_LOAD))
	if withInterp {
		off := ehdrSize + phdrSize
		binary.LittleEndian.PutUint32(buf[off:off+4], uint32(elf.PT_INTERP))
	}
	return buf
}

func makeTarGzBytes(t *testing.T, entries []struct {
	Name     string
	Typeflag byte
	Body     []byte
	Linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.Name,
			Mode:     0o755,
			Size:     int64(len(e.Body)),
			Typeflag: e.Typeflag,
			Linkname: e.Linkname,
		}
		if e.Typeflag == tar.TypeDir {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.Body) > 0 {
			if _, err := tw.Write(e.Body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildFakeStaticSingBox(t *testing.T, version, tags string) string {
	t.Helper()
	dir := t.TempDir()
	src := fmt.Sprintf(`package main

import (
	"fmt"
	"os"
	"strings"
)

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "version" {
		if trace := os.Getenv("TEST_KERNEL_VERIFY_PATH"); trace != "" {
			if err := os.WriteFile(trace, []byte(os.Args[0]), 0600); err != nil {
				panic(err)
			}
		}
		fmt.Printf("sing-box version %%s\n\nEnvironment: go1.23 linux/amd64\nTags: %%s\n", %q, %q)
		return
	}
	if len(os.Args) >= 4 && os.Args[1] == "check" && os.Args[2] == "-c" {
		raw, err := os.ReadFile(os.Args[3])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if strings.Contains(string(raw), "INVALID_CONFIG") {
			fmt.Fprintln(os.Stderr, "FATAL[0000] decode config: unknown outbound type: legacy-removed")
			os.Exit(1)
		}
		return
	}
	os.Exit(2)
}
`, version, tags)
	srcPath := filepath.Join(dir, "main.go")
	if err := os.WriteFile(srcPath, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(dir, "sing-box")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", binPath, srcPath)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("编译测试静态 sing-box 失败: %v\n%s", err, string(out))
	}
	return binPath
}

func TestClassifyUpgradeSpan(t *testing.T) {
	cases := []struct {
		cur, target, want string
	}{
		{"1.14.9", "1.14.12", "patch"},
		{"v1.14.9", "v1.15.0", "minor"},
		{"1.14.9", "2.0.0", "major"},
		{"1.14.9", "1.14.9", ""},
		{"1.14.12", "1.14.9", ""},
		{"dev", "1.14.12", ""},
		{"", "1.14.12", ""},
	}
	for _, tc := range cases {
		if got := ClassifyUpgradeSpan(tc.cur, tc.target); got != tc.want {
			t.Fatalf("ClassifyUpgradeSpan(%q, %q) = %q, want %q", tc.cur, tc.target, got, tc.want)
		}
	}
}

func TestValidateStaticELFAndArchiveSafety(t *testing.T) {
	tmp := t.TempDir()

	amd64Static := filepath.Join(tmp, "singbox-amd64-static")
	_ = os.WriteFile(amd64Static, buildMinimalELF64(elf.EM_X86_64, false), 0o755)
	if err := validateStaticELF(amd64Static, "amd64"); err != nil {
		t.Fatalf("合法 amd64 静态 ELF 不应失败: %v", err)
	}
	if err := validateStaticELF(amd64Static, "arm64"); err == nil {
		t.Fatal("amd64 二进制在 arm64 上必须被拒绝")
	}

	arm64Static := filepath.Join(tmp, "singbox-arm64-static")
	_ = os.WriteFile(arm64Static, buildMinimalELF64(elf.EM_AARCH64, false), 0o755)
	if err := validateStaticELF(arm64Static, "arm64"); err != nil {
		t.Fatalf("合法 arm64 静态 ELF 不应失败: %v", err)
	}
	if err := validateStaticELF(arm64Static, "amd64"); err == nil {
		t.Fatal("arm64 二进制在 amd64 上必须被拒绝")
	}

	dynamicELF := filepath.Join(tmp, "singbox-dynamic")
	_ = os.WriteFile(dynamicELF, buildMinimalELF64(elf.EM_X86_64, true), 0o755)
	if err := validateStaticELF(dynamicELF, "amd64"); err == nil || !strings.Contains(err.Error(), "PT_INTERP") {
		t.Fatalf("含 PT_INTERP 的动态 ELF 必须被拒绝，实际: %v", err)
	}

	scriptFile := filepath.Join(tmp, "singbox-script")
	_ = os.WriteFile(scriptFile, []byte("#!/bin/sh\necho fake\n"), 0o755)
	if err := validateStaticELF(scriptFile, "amd64"); err == nil {
		t.Fatal("非 ELF 脚本必须被拒绝")
	}

	// tar 安全校验：拒绝 symlink、hardlink、.. 路径穿越、多个 sing-box
	badArchives := []struct {
		name    string
		entries []struct {
			Name     string
			Typeflag byte
			Body     []byte
			Linkname string
		}
	}{
		{
			name: "symlink",
			entries: []struct {
				Name     string
				Typeflag byte
				Body     []byte
				Linkname string
			}{
				{Name: "pkg/sing-box", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"},
			},
		},
		{
			name: "hardlink",
			entries: []struct {
				Name     string
				Typeflag byte
				Body     []byte
				Linkname string
			}{
				{Name: "pkg/sing-box", Typeflag: tar.TypeLink, Linkname: "/bin/sh"},
			},
		},
		{
			name: "path-traversal",
			entries: []struct {
				Name     string
				Typeflag byte
				Body     []byte
				Linkname string
			}{
				{Name: "../evil/sing-box", Typeflag: tar.TypeReg, Body: []byte("abc")},
			},
		},
		{
			name: "multiple-binaries",
			entries: []struct {
				Name     string
				Typeflag byte
				Body     []byte
				Linkname string
			}{
				{Name: "a/sing-box", Typeflag: tar.TypeReg, Body: []byte("abc")},
				{Name: "b/sing-box", Typeflag: tar.TypeReg, Body: []byte("def")},
			},
		},
	}

	for _, tc := range badArchives {
		archPath := filepath.Join(tmp, tc.name+".tar.gz")
		_ = os.WriteFile(archPath, makeTarGzBytes(t, tc.entries), 0o600)
		if _, _, err := extractSingBoxFromArchive(archPath, filepath.Join(tmp, "out-"+tc.name)); err == nil {
			t.Fatalf("恶意归档 %s 必须被拒绝", tc.name)
		}
	}
}

func TestKernelCheckAndFailClosedSupplyChain(t *testing.T) {
	svc, root := newTestService(t, true)
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.KernelVersionFn = func() string { return "1.14.9" }
	svc.FreeSpaceFn = func(string) (uint64, error) { return 2 << 30, nil }

	validDigest := "sha256:" + strings.Repeat("a", 64)
	var releasesPayload []ghKernelRelease

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(releasesPayload)
	}))
	defer ts.Close()
	svc.SingBoxReleasesAPIURL = ts.URL + "/releases"

	// 1. 过滤 draft / prerelease / beta，选中最新稳定版并匹配静态 musl 资产
	releasesPayload = []ghKernelRelease{
		{TagName: "v1.15.0-beta.1", Prerelease: true, PublishedAt: "2026-12-30T00:00:00Z"},
		{TagName: "v1.15.0", Draft: true, PublishedAt: "2026-12-30T00:00:00Z"},
		{
			TagName:     "v1.14.12",
			PublishedAt: "2026-12-29T10:00:00Z",
			Body:        "## Fixes\n- fix dns stall",
			Assets: []ghKernelAsset{
				{Name: "sing-box-1.14.12-linux-arm64-musl.tar.gz", BrowserDownloadURL: ts.URL + "/arm64.tar.gz", Digest: validDigest, Size: 1024},
				{Name: "sing-box-1.14.12-linux-amd64-musl.tar.gz", BrowserDownloadURL: ts.URL + "/amd64.tar.gz", Digest: validDigest, Size: 1024},
			},
		},
	}

	view, err := svc.CheckKernelNow(context.Background())
	if err != nil {
		t.Fatalf("CheckKernelNow 失败: %v", err)
	}
	kv, _ := view["kernel"].(api.M)
	if kv["latest_version"] != "1.14.12" || kv["has_update"] != true || kv["update_span"] != "patch" || kv["asset_ready"] != true {
		t.Fatalf("KernelView 结果不符合预期: %+v", kv)
	}

	// 2. 缺失 asset.digest 必须 fail-closed 拒绝更新
	releasesPayload[2].Assets[1].Digest = ""
	if _, err := svc.CheckKernelNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartKernelUpgrade("1.14.12"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("缺少 asset.digest 应返回 ErrInvalidRequest，实际: %v", err)
	}

	// 3. 格式非法 asset.digest 必须拒绝
	releasesPayload[2].Assets[1].Digest = "md5:123456"
	_, _ = svc.CheckKernelNow(context.Background())
	if _, err := svc.StartKernelUpgrade("1.14.12"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("非法 asset.digest 应返回 ErrInvalidRequest，实际: %v", err)
	}

	// 4. 超过 80 MiB 上限必须拒绝
	releasesPayload[2].Assets[1].Digest = validDigest
	releasesPayload[2].Assets[1].Size = 90 << 20
	_, _ = svc.CheckKernelNow(context.Background())
	if _, err := svc.StartKernelUpgrade("1.14.12"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("超过 80 MiB 资产应返回 ErrInvalidRequest，实际: %v", err)
	}

	// 5. 非官方域名下载链接必须拒绝
	releasesPayload[2].Assets[1].Size = 1024
	releasesPayload[2].Assets[1].BrowserDownloadURL = "https://untrusted.example/sing-box-1.14.12-linux-amd64-musl.tar.gz"
	_, _ = svc.CheckKernelNow(context.Background())
	if _, err := svc.StartKernelUpgrade("1.14.12"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("非受信任源下载地址应返回 ErrInvalidRequest，实际: %v", err)
	}

	// 6. 磁盘可用空间低于 300 MiB 必须拒绝
	releasesPayload[2].Assets[1].BrowserDownloadURL = ts.URL + "/amd64.tar.gz"
	_, _ = svc.CheckKernelNow(context.Background())
	svc.FreeSpaceFn = func(string) (uint64, error) { return 120 << 20, nil }
	if _, err := svc.StartKernelUpgrade("1.14.12"); err == nil || !strings.Contains(err.Error(), "300 MiB") {
		t.Fatalf("可用磁盘空间不足 300 MiB 必须拒绝，实际: %v", err)
	}
}

func TestKernelVerifyDirAndCleanup(t *testing.T) {
	for _, restricted := range []bool{false, true} {
		t.Run(fmt.Sprintf("restricted=%t", restricted), func(t *testing.T) {
			app, dl := t.TempDir(), t.TempDir()
			want := app
			if restricted {
				want = dl
				if os.Geteuid() == 0 {
					// Root bypasses mode bits. Use an unavailable app directory.
					app = filepath.Join(app, "unavailable")
				} else {
					if err := os.Chmod(app, 0555); err != nil {
						t.Fatal(err)
					}
					defer os.Chmod(app, 0700)
				}
			}
			svc := &Service{LiveLinkPath: filepath.Join(app, "current"), Arch: "amd64"}
			dir, err := svc.kernelVerifyDir(dl)
			if err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(dir)
			if err != nil || filepath.Dir(dir) != want || info.Mode().Perm() != 0700 {
				t.Fatalf("expected private directory under %s, got %s (%v, %v)", want, dir, info, err)
			}
			bin := filepath.Join(dir, "sing-box")
			script := "#!/bin/sh\n[ \"$1\" = version ] || exit 1\necho 'sing-box version 1.14.12'\necho 'Tags: " + strings.Join(requiredSingBoxBuildTags, ",") + "'\n"
			if err := os.WriteFile(bin, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			if err := verifySingBoxVersionAndTags(context.Background(), bin, "1.14.12"); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(bin, 0600); err != nil {
				t.Fatal(err)
			}
			if err := verifySingBoxVersionAndTags(context.Background(), bin, "1.14.12"); err == nil || !strings.Contains(err.Error(), "noexec") {
				t.Fatalf("missing noexec hint: %v", err)
			}
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}

			// Cancel at the execution step, after extraction and ELF validation.
			archive := filepath.Join(dl, "candidate.tar.gz")
			content := makeTarGzBytes(t, []struct {
				Name     string
				Typeflag byte
				Body     []byte
				Linkname string
			}{{Name: "sing-box", Typeflag: tar.TypeReg, Body: buildMinimalELF64(elf.EM_X86_64, false)}})
			if err := os.WriteFile(archive, content, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if _, _, err := svc.verifyKernelArchive(ctx, archive, "1.14.12"); !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
			entries, err := os.ReadDir(want)
			if err != nil || len(entries) != 0 && !(restricted && len(entries) == 1 && entries[0].Name() == filepath.Base(archive)) {
				t.Fatalf("verification files left behind: %v %v", entries, err)
			}
		})
	}
}

func TestKernelUpgradePipelineRollbackAndMutualExclusion(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux ELF 执行预检测试需在 Linux 宿主机运行")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("跳过不支持架构: %s", runtime.GOARCH)
	}

	allTags := strings.Join(requiredSingBoxBuildTags, ",")
	goodBin := buildFakeStaticSingBox(t, "1.14.12", allTags)
	missingTagBin := buildFakeStaticSingBox(t, "1.14.12", "with_clash_api,with_gvisor")
	goodBytes, err := os.ReadFile(goodBin)
	if err != nil {
		t.Fatal(err)
	}
	missingTagBytes, err := os.ReadFile(missingTagBin)
	if err != nil {
		t.Fatal(err)
	}

	goodArchive := makeTarGzBytes(t, []struct {
		Name     string
		Typeflag byte
		Body     []byte
		Linkname string
	}{
		{Name: "sing-box-1.14.12-linux-" + runtime.GOARCH + "-musl/", Typeflag: tar.TypeDir},
		{Name: "sing-box-1.14.12-linux-" + runtime.GOARCH + "-musl/sing-box", Typeflag: tar.TypeReg, Body: goodBytes},
	})
	missingTagArchive := makeTarGzBytes(t, []struct {
		Name     string
		Typeflag byte
		Body     []byte
		Linkname string
	}{
		{Name: "sing-box-1.14.12-linux-" + runtime.GOARCH + "-musl/sing-box", Typeflag: tar.TypeReg, Body: missingTagBytes},
	})

	sumGood := sha256.Sum256(goodArchive)
	goodArchiveSHA := hex.EncodeToString(sumGood[:])
	sumMissing := sha256.Sum256(missingTagArchive)
	missingArchiveSHA := hex.EncodeToString(sumMissing[:])
	sumBin := sha256.Sum256(goodBytes)
	goodBinSHA := hex.EncodeToString(sumBin[:])

	var serveArchive atomic.Value
	var serveDigest atomic.Value
	serveArchive.Store(goodArchive)
	serveDigest.Store("sha256:" + goodArchiveSHA)

	assetName := kernelAssetNameFor("1.14.12", runtime.GOARCH)
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			_ = json.NewEncoder(w).Encode([]ghKernelRelease{
				{
					TagName:     "v1.14.12",
					PublishedAt: "2026-12-30T10:00:00Z",
					Assets: []ghKernelAsset{
						{
							Name:               assetName,
							BrowserDownloadURL: ts.URL + "/download/" + assetName,
							Digest:             serveDigest.Load().(string),
							Size:               int64(len(serveArchive.Load().([]byte))),
						},
					},
				},
			})
		case "/download/" + assetName:
			_, _ = w.Write(serveArchive.Load().([]byte))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	svc, root := newTestService(t, true)
	svc.Arch = runtime.GOARCH
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.SingBoxReleasesAPIURL = ts.URL + "/releases"
	svc.KernelVersionFn = func() string { return "1.14.9" }
	svc.FreeSpaceFn = func(string) (uint64, error) { return 2 << 30, nil }
	svc.BootstrapConfigPath = filepath.Join(root, "bootstrap.json")
	svc.GatewayConfigPath = filepath.Join(root, "config.json")
	_ = os.WriteFile(svc.BootstrapConfigPath, []byte(`{"log":{}}`), 0o600)
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600)

	waitDone := func() TaskStatus {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			st := svc.effectiveTask()
			if st.State == "failed" {
				return st
			}
			if st.Progress >= 40 {
				if _, err := os.Stat(svc.requestPath()); err == nil {
					return st
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		return svc.effectiveTask()
	}

	trace := filepath.Join(root, "verified-binary")
	t.Setenv("TEST_KERNEL_VERIFY_PATH", trace)
	checkVerification := func() {
		t.Helper()
		bin, err := os.ReadFile(trace)
		dir := filepath.Dir(string(bin))
		if err != nil || filepath.Dir(dir) != filepath.Dir(svc.LiveLinkPath) {
			t.Fatalf("expected execution under the managed app directory, got %q: %v", bin, err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("verification directory was not cleaned up: %s (%v)", dir, err)
		}
		if err := os.Remove(trace); err != nil {
			t.Fatal(err)
		}
	}

	// Case A: 缺少必需 7 个构建标签 -> fail-closed 失败且不写 request.env
	serveArchive.Store(missingTagArchive)
	serveDigest.Store("sha256:" + missingArchiveSHA)
	if _, err := svc.CheckKernelNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartKernelUpgrade("1.14.12"); err != nil {
		t.Fatalf("启动任务失败: %v", err)
	}
	st := waitDone()
	if st.State != "failed" || !strings.Contains(st.Error, "构建标签") {
		t.Fatalf("缺少构建标签时应失败，实际: %+v", st)
	}
	if _, err := os.Stat(svc.requestPath()); !os.IsNotExist(err) {
		t.Fatal("缺少构建标签时不应写出 request.env")
	}

	checkVerification()

	// Case B: 下载后 SHA256 与 asset.digest 不一致 -> 失败
	serveArchive.Store(goodArchive)
	serveDigest.Store("sha256:" + strings.Repeat("b", 64))
	if _, err := svc.CheckKernelNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartKernelUpgrade("1.14.12"); err != nil {
		t.Fatalf("启动任务失败: %v", err)
	}
	st = waitDone()
	if st.State != "failed" || !strings.Contains(st.Message, "SHA256") {
		t.Fatalf("摘要不匹配时应失败，实际: %+v", st)
	}

	// Case C: 现网配置 sing-box check 预检失败 -> 失败且不写 request.env
	serveDigest.Store("sha256:" + goodArchiveSHA)
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"outbound":"INVALID_CONFIG"}`), 0o600)
	if _, err := svc.CheckKernelNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartKernelUpgrade("1.14.12"); err != nil {
		t.Fatal(err)
	}
	st = waitDone()
	if st.State != "failed" || !strings.Contains(st.Error, "unknown outbound type") {
		t.Fatalf("sing-box check 失败时应透传错误并中止，实际: %+v", st)
	}

	checkVerification()

	// Case D: 正常升级 -> 写出 request.env，校验互斥锁，完成后回调 OnKernelChanged
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600)
	var changedCalls atomic.Int32
	svc.OnKernelChanged = func() { changedCalls.Add(1) }

	task, err := svc.StartKernelUpgrade("1.14.12")
	if err != nil {
		t.Fatalf("正常启动内核升级失败: %v", err)
	}
	st = waitDone()
	if st.State != "running" || st.Progress != 40 {
		t.Fatalf("正常预检后应交接给守护进程，实际: %+v", st)
	}
	checkVerification()
	reqRaw, err := os.ReadFile(svc.requestPath())
	if err != nil {
		t.Fatalf("应生成 request.env: %v", err)
	}
	reqStr := string(reqRaw)
	for _, want := range []string{
		"ACTION=kernel_upgrade",
		"VERSION=1.14.12",
		"ARCHIVE_FILE=" + assetName,
		"ARCHIVE_SHA256=" + goodArchiveSHA,
		"KERNEL_SHA256=" + goodBinSHA,
		"SOURCE=manual",
	} {
		if !strings.Contains(reqStr, want) {
			t.Fatalf("request.env 缺少 %q:\n%s", want, reqStr)
		}
	}

	// 互斥验证：先写入合法的主程序 Release 缓存与历史备份快照，确保 StartUpgrade/StartRollback 绝不会因缺前置数据提前失败，
	// 从而真实命中并断言「正在进行」并发互斥锁错误。
	if err := svc.saveCache(ReleaseCache{
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Latest: &ReleaseInfo{
			Tag:         "v2.9.9",
			Version:     "2.9.9",
			PublishedAt: time.Now().UTC().Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatal(err)
	}
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261229T120000123456789Z", "stack", "policygate 2.0.0 (linux/amd64) role=panel", false)
	if _, err := svc.StartUpgrade("", "manual"); err == nil || !strings.Contains(err.Error(), "正在进行") {
		t.Fatalf("内核更新进行中应因并发互斥阻止 PolicyGate 升级，实际: %v", err)
	}
	if _, err := svc.StartRollback(""); err == nil || !strings.Contains(err.Error(), "正在进行") {
		t.Fatalf("内核更新进行中应因并发互斥阻止 PolicyGate 回退，实际: %v", err)
	}

	// 模拟守护进程执行完成并写回 status.json -> 应自动触发 OnKernelChanged 清除能力缓存
	_ = os.Remove(svc.requestPath())
	_ = svc.writeStatusFile(TaskStatus{
		ID:        task.ID,
		Action:    "kernel_upgrade",
		State:     "succeeded",
		Target:    "v1.14.12",
		Progress:  100,
		Message:   "sing-box 内核已更新至 v1.14.12",
		Source:    "manual",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	_ = svc.View()
	if changedCalls.Load() != 1 {
		t.Fatalf("内核升级完成后应触发一次 OnKernelChanged，实际触发 %d 次", changedCalls.Load())
	}

	// Case E: 历史 5 版本槽位扫描与任选历史版本回滚（含预检拦截与成功路径）
	slotVers := []struct {
		ver      string
		lastUsed string
	}{
		{"1.14.8", "2026-12-20T00:00:00Z"},
		{"1.14.9", "2026-12-22T00:00:00Z"},
		{"1.14.10", "2026-12-24T00:00:00Z"},
		{"1.14.11", "2026-12-26T00:00:00Z"},
		{"1.14.12", "2026-12-30T00:00:00Z"},
	}
	for _, sv := range slotVers {
		sdir := filepath.Join(svc.KernelDir, "v"+sv.ver)
		_ = os.MkdirAll(sdir, 0o755)
		_ = os.WriteFile(filepath.Join(sdir, "sing-box"), goodBytes, 0o755)
		meta, _ := json.Marshal(KernelSlotMeta{
			Version:     sv.ver,
			SHA256:      goodBinSHA,
			InstalledAt: sv.lastUsed,
			LastUsedAt:  sv.lastUsed,
			Tags:        requiredSingBoxBuildTags,
		})
		_ = os.WriteFile(filepath.Join(sdir, "meta.json"), meta, 0o644)
	}
	_ = os.Symlink(filepath.Join(svc.KernelDir, "v1.14.12"), filepath.Join(svc.KernelDir, "current"))

	slots, activeVer := svc.ScanKernelSlots()
	if len(slots) != 5 || activeVer != "1.14.12" || slots[0].Version != "1.14.12" || !slots[0].Active {
		t.Fatalf("ScanKernelSlots 结果异常: active=%q slots=%+v", activeVer, slots)
	}

	// 拒绝回滚到当前已激活版本或不存在的版本
	if _, err := svc.StartKernelRollback("1.14.12"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("回滚到当前激活版本应返回 ErrInvalidRequest，实际: %v", err)
	}
	if _, err := svc.StartKernelRollback("1.13.0"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("回滚到不存在的版本应返回 ErrInvalidRequest，实际: %v", err)
	}

	// 回滚前配置预检失败应拒绝并透传错误
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"outbound":"INVALID_CONFIG"}`), 0o600)
	if _, err := svc.StartKernelRollback("1.14.10"); !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "unknown outbound type") {
		t.Fatalf("回滚预检失败应返回具体错误，实际: %v", err)
	}

	// 正常回滚到任意非当前历史槽位 v1.14.10
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600)
	rbTask, err := svc.StartKernelRollback("1.14.10")
	if err != nil {
		t.Fatalf("StartKernelRollback 失败: %v", err)
	}
	if rbTask.Action != "kernel_rollback" || rbTask.Target != "v1.14.10" {
		t.Fatalf("回滚任务状态异常: %+v", rbTask)
	}
	rbReq, err := os.ReadFile(svc.requestPath())
	if err != nil {
		t.Fatalf("回滚未写出 request.env: %v", err)
	}
	if !strings.Contains(string(rbReq), "ACTION=kernel_rollback") || !strings.Contains(string(rbReq), "VERSION=1.14.10") {
		t.Fatalf("回滚 request.env 内容异常:\n%s", string(rbReq))
	}
}

func TestKernelAutoUpdateGuardrailAndEnvBoundaries(t *testing.T) {
	// 1. config.Load 默认开启 SYSUPDATE_KERNEL_ENABLED，设为 0 时关闭
	t.Setenv("SYSUPDATE_KERNEL_ENABLED", "")
	if cfg, err := config.Load(); err != nil || !cfg.SysUpdateKernelEnabled {
		t.Fatalf("SYSUPDATE_KERNEL_ENABLED 默认应为 true，实际: enabled=%v err=%v", cfg.SysUpdateKernelEnabled, err)
	}
	t.Setenv("SYSUPDATE_KERNEL_ENABLED", "0")
	if cfg, err := config.Load(); err != nil || cfg.SysUpdateKernelEnabled {
		t.Fatalf("SYSUPDATE_KERNEL_ENABLED=0 时应关闭，实际: enabled=%v err=%v", cfg.SysUpdateKernelEnabled, err)
	}

	// 2. 自动更新护栏：开启 auto_update 且处于凌晨 04:00，RunTick 仅刷新内核缓存，绝不自动升级 sing-box
	svc, root := newTestService(t, true)
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.KernelVersionFn = func() string { return "1.14.9" }
	svc.FreeSpaceFn = func(string) (uint64, error) { return 2 << 30, nil }
	svc.Now = func() time.Time { return time.Date(2026, 12, 31, 4, 5, 0, 0, time.Local) }

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pg-releases":
			// PolicyGate 自身无更新，避免触发 PolicyGate 自动升级
			_ = json.NewEncoder(w).Encode([]ghRelease{{TagName: "v2.0.1", PublishedAt: "2026-12-20T00:00:00Z"}})
		case "/singbox-releases":
			_ = json.NewEncoder(w).Encode([]ghKernelRelease{{
				TagName:     "v1.14.12",
				PublishedAt: "2026-12-30T00:00:00Z",
				Assets: []ghKernelAsset{{
					Name:               "sing-box-1.14.12-linux-amd64-musl.tar.gz",
					BrowserDownloadURL: "https://github.com/SagerNet/sing-box/releases/download/v1.14.12/sing-box-1.14.12-linux-amd64-musl.tar.gz",
					Digest:             "sha256:" + strings.Repeat("c", 64),
					Size:               1024,
				}},
			}})
		}
	}))
	defer ts.Close()
	svc.ReleasesAPIURL = ts.URL + "/pg-releases"
	svc.SingBoxReleasesAPIURL = ts.URL + "/singbox-releases"
	_, _ = svc.UpdateSettings(true)
	svc.RunTick(context.Background())

	if _, err := os.Stat(svc.requestPath()); !os.IsNotExist(err) {
		t.Fatal("凌晨 04:00 自动更新绝不能自动触发 sing-box 内核升级")
	}
	if cache := svc.loadKernelCache(); cache.Latest == nil || cache.Latest.Version != "1.14.12" {
		t.Fatalf("RunTick 应仅刷新内核版本缓存，实际: %+v", cache)
	}

	// 3. SYSUPDATE_KERNEL_ENABLED=0 禁用检测与更新
	svc.KernelEnabled = boolPtr(false)
	if _, err := svc.CheckKernelNow(context.Background()); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("禁用时 CheckKernelNow 应返回 ErrInvalidRequest，实际: %v", err)
	}
	if env := svc.DetectKernelEnv("1.14.12"); env.CanUpdate || env.Mode != "disabled" {
		t.Fatalf("禁用时 DetectKernelEnv 应返回 disabled: %+v", env)
	}

	// 4. Docker 容器只读边界（区分 docker_stack 与 docker_aio，覆盖双架构官方摘要与无摘要占位）
	dockerSvc, _ := newTestService(t, false)
	dockerSvc.KernelEnabled = boolPtr(true)
	const sampleDigestHex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	const sampleArm64Hex = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	dEnvNoDigest := dockerSvc.DetectKernelEnv("1.14.12")
	if dEnvNoDigest.CanUpdate || dEnvNoDigest.Mode != "docker" || dEnvNoDigest.RuntimeTopology != "docker_stack" || dEnvNoDigest.RestartsPanel {
		t.Fatalf("Docker stack 只读边界不符合预期: %+v", dEnvNoDigest)
	}
	for _, mustContain := range []string{
		"docker build --target gateway",
		"--build-arg SINGBOX_VERSION=1.14.12",
		"--build-arg SINGBOX_SHA256=<OFFICIAL_ARCHIVE_SHA256>",
		"./scripts/upgrade-gateway.sh --skip-pull --image policygate-gateway:singbox-1.14.12",
	} {
		if !strings.Contains(dEnvNoDigest.UpgradeCmd, mustContain) {
			t.Fatalf("Docker stack 无摘要升级命令缺少 %q: %s", mustContain, dEnvNoDigest.UpgradeCmd)
		}
	}
	dEnvWithDigests := dockerSvc.DetectKernelEnvWithDigests("1.15.9", "sha256:"+sampleDigestHex, map[string]string{
		"amd64": "sha256:" + sampleDigestHex,
		"arm64": "sha256:" + sampleArm64Hex,
	})
	for _, mustContain := range []string{
		"docker build --target gateway",
		"--build-arg SINGBOX_VERSION=1.15.9",
		"--build-arg SINGBOX_SHA256=" + sampleDigestHex,
		"./scripts/upgrade-gateway.sh --skip-pull --image policygate-gateway:singbox-1.15.9",
		sampleArm64Hex,
	} {
		if !strings.Contains(dEnvWithDigests.UpgradeCmd, mustContain) {
			t.Fatalf("Docker stack 带双架构摘要升级命令缺少 %q: %s", mustContain, dEnvWithDigests.UpgradeCmd)
		}
	}
	if err := dockerSvc.saveKernelCache(KernelReleaseCache{
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
		Latest: &KernelReleaseInfo{
			Tag:         "v1.15.9",
			Version:     "1.15.9",
			AssetName:   kernelAssetNameFor("1.15.9", dockerSvc.arch()),
			AssetURL:    "https://github.com/SagerNet/sing-box/releases/download/v1.15.9/" + kernelAssetNameFor("1.15.9", dockerSvc.arch()),
			AssetDigest: "sha256:" + sampleDigestHex,
			AssetDigests: map[string]string{
				"amd64": "sha256:" + sampleDigestHex,
				"arm64": "sha256:" + sampleArm64Hex,
			},
		},
	}); err != nil {
		t.Fatal(err)
	}
	dockerView := dockerSvc.KernelView()
	if api.S(dockerView, "runtime_topology") != "docker_stack" {
		t.Fatalf("Docker stack runtime_topology 异常: %+v", dockerView)
	}
	if gotCmd := api.S(dockerView, "upgrade_cmd"); !strings.Contains(gotCmd, "--target gateway") || !strings.Contains(gotCmd, "SINGBOX_SHA256="+sampleDigestHex) || !strings.Contains(gotCmd, "--skip-pull") || !strings.Contains(gotCmd, sampleArm64Hex) {
		t.Fatalf("Docker stack KernelView upgrade_cmd 不完整: %s", gotCmd)
	}
	if gotDigests, ok := dockerView["asset_digests"].(map[string]string); !ok || gotDigests["amd64"] != sampleDigestHex || gotDigests["arm64"] != sampleArm64Hex {
		t.Fatalf("Docker stack KernelView asset_digests 缺失双架构摘要: %#v", dockerView["asset_digests"])
	}
	if _, err := dockerSvc.StartKernelUpgrade("1.14.12"); err == nil {
		t.Fatal("Docker 环境应拒绝 StartKernelUpgrade")
	}
	if _, err := dockerSvc.StartKernelRollback("1.14.9"); err == nil {
		t.Fatal("Docker 环境应拒绝 StartKernelRollback")
	}

	// 4b. Docker AIO 单容器只读边界：严禁 --target gateway 与 upgrade-gateway.sh，必须引导默认 AIO 构建 + docker-compose.aio.yml
	dockerAIOSvc, _ := newTestService(t, false)
	dockerAIOSvc.KernelEnabled = boolPtr(true)
	dockerAIOSvc.Arch = "arm64"
	dockerAIOSvc.State.Config.Embedded = true
	aioDockerEnv := dockerAIOSvc.DetectKernelEnvWithDigests("1.15.9", "sha256:"+sampleArm64Hex, map[string]string{
		"amd64": "sha256:" + sampleDigestHex,
		"arm64": "sha256:" + sampleArm64Hex,
	})
	if aioDockerEnv.CanUpdate || aioDockerEnv.Mode != "docker" || aioDockerEnv.RuntimeTopology != "docker_aio" || aioDockerEnv.RestartsPanel {
		t.Fatalf("Docker AIO 只读边界不符合预期: %+v", aioDockerEnv)
	}
	for _, mustContain := range []string{
		"docker build --build-arg SINGBOX_VERSION=1.15.9 --build-arg SINGBOX_SHA256=" + sampleArm64Hex,
		"-t policygate:singbox-1.15.9 .",
		"docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --no-build",
	} {
		if !strings.Contains(aioDockerEnv.UpgradeCmd, mustContain) {
			t.Fatalf("Docker AIO 升级命令缺少 %q: %s", mustContain, aioDockerEnv.UpgradeCmd)
		}
	}
	for _, forbidden := range []string{"--target gateway", "upgrade-gateway.sh", ".env.stack"} {
		if strings.Contains(aioDockerEnv.UpgradeCmd, forbidden) {
			t.Fatalf("Docker AIO 升级命令不应包含 %q: %s", forbidden, aioDockerEnv.UpgradeCmd)
		}
	}

	// 4c. 验证 FetchSingBoxStableReleases 同时保留 amd64 与 arm64 双架构官方摘要
	dualTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]ghKernelRelease{{
			TagName:     "v1.15.9",
			PublishedAt: "2026-12-30T00:00:00Z",
			Assets: []ghKernelAsset{
				{
					Name:               "sing-box-1.15.9-linux-amd64-musl.tar.gz",
					BrowserDownloadURL: "https://github.com/SagerNet/sing-box/releases/download/v1.15.9/sing-box-1.15.9-linux-amd64-musl.tar.gz",
					Digest:             "sha256:" + sampleDigestHex,
					Size:               2048,
				},
				{
					Name:               "sing-box-1.15.9-linux-arm64-musl.tar.gz",
					BrowserDownloadURL: "https://github.com/SagerNet/sing-box/releases/download/v1.15.9/sing-box-1.15.9-linux-arm64-musl.tar.gz",
					Digest:             "sha256:" + sampleArm64Hex,
					Size:               2049,
				},
			},
		}})
	}))
	defer dualTS.Close()
	dualRels, err := dockerSvc.FetchSingBoxStableReleases(context.Background(), dualTS.Client(), dualTS.URL, "amd64", "PolicyGate/test")
	if err != nil || len(dualRels) != 1 {
		t.Fatalf("双架构 Release 拉取失败: err=%v rels=%+v", err, dualRels)
	}
	if dualRels[0].AssetDigests["amd64"] != "sha256:"+sampleDigestHex || dualRels[0].AssetDigests["arm64"] != "sha256:"+sampleArm64Hex {
		t.Fatalf("FetchSingBoxStableReleases 应同时缓存 amd64 与 arm64 官方摘要: %+v", dualRels[0].AssetDigests)
	}

	// 5. 远端分离 / SSH 外部 / client_only 网关只读边界（含原生与 Docker 面板形态，展示双架构摘要且不硬套 upgrade-gateway.sh）
	remoteSvc, _ := newTestService(t, false)
	remoteSvc.KernelEnabled = boolPtr(true)
	remoteCfg := config.Settings{
		DataDir:    remoteSvc.State.DataDir,
		SecretsDir: remoteSvc.State.SecretsDir,
		Runtime:    config.Runtime{DNSProvider: "auto"},
	}
	remoteSvc.State.Config = remoteCfg
	remoteSvc.State.Settings = config.NewRuntimeSettingsStore(remoteCfg, remoteSvc.State.PolicyStore)
	if err := remoteSvc.State.Settings.SavePanelData(map[string]any{
		"deployment_mode":    "pbr_router",
		"gateway_driver":     "native_agent",
		"gateway_ctl_url":    "http://198.51.100.10:9090",
		"gateway_ctl_socket": "",
	}); err != nil {
		t.Fatal(err)
	}
	rEnv := remoteSvc.DetectKernelEnvWithDigests("1.14.12", "sha256:"+sampleDigestHex, map[string]string{
		"amd64": "sha256:" + sampleDigestHex,
		"arm64": "sha256:" + sampleArm64Hex,
	})
	if rEnv.CanUpdate || rEnv.Mode != "remote_gateway" || rEnv.RuntimeTopology != "remote_gateway" {
		t.Fatalf("远端分离网关只读边界不符合预期: %+v", rEnv)
	}
	for _, mustContain := range []string{
		"amd64 SINGBOX_SHA256=" + sampleDigestHex,
		"arm64 SINGBOX_SHA256=" + sampleArm64Hex,
		"policygate-manage kernel-install",
		"--version 1.14.12",
	} {
		if !strings.Contains(rEnv.UpgradeCmd, mustContain) {
			t.Fatalf("远端分离网关指引缺少 %q: %s", mustContain, rEnv.UpgradeCmd)
		}
	}
	for _, forbidden := range []string{"upgrade-gateway.sh", ".env.stack"} {
		if strings.Contains(rEnv.UpgradeCmd, forbidden) {
			t.Fatalf("远端非 Compose 网关指引不应硬套 %q: %s", forbidden, rEnv.UpgradeCmd)
		}
	}
	if err := remoteSvc.State.Settings.SavePanelData(map[string]any{
		"deployment_mode": "pbr_router",
		"gateway_driver":  "legacy_ssh",
	}); err != nil {
		t.Fatal(err)
	}
	if sshEnv := remoteSvc.DetectKernelEnvWithDigests("1.14.12", "", map[string]string{"amd64": "sha256:" + sampleDigestHex, "arm64": "sha256:" + sampleArm64Hex}); sshEnv.CanUpdate || sshEnv.Mode != "remote_gateway" || strings.Contains(sshEnv.UpgradeCmd, "upgrade-gateway.sh") {
		t.Fatalf("SSH 外部网关只读边界不符合预期: %+v", sshEnv)
	}
	if err := remoteSvc.State.Settings.SavePanelData(map[string]any{
		"deployment_mode": "client_only",
	}); err != nil {
		t.Fatal(err)
	}
	if cEnv := remoteSvc.DetectKernelEnv("1.14.12"); cEnv.CanUpdate || cEnv.Mode != "remote_gateway" {
		t.Fatalf("client_only 模式应保持内核只读: %+v", cEnv)
	}

	// 6. 原生 systemd 严格区分 stack（仅重启网关）与 aio（重启一体化服务，面板短暂断连）
	stackSvc, _ := newTestService(t, true)
	stackSvc.KernelEnabled = boolPtr(true)
	stackEnv := stackSvc.DetectKernelEnv("1.14.12")
	if !stackEnv.CanUpdate || stackEnv.Mode != "native_systemd" || stackEnv.RuntimeTopology != "stack" || stackEnv.RestartsPanel {
		t.Fatalf("stack 模式检测异常: %+v", stackEnv)
	}
	stackView := stackSvc.KernelView()
	if api.S(stackView, "runtime_topology") != "stack" || stackView["restarts_panel"] != false {
		t.Fatalf("stack 模式 KernelView 字段异常: %+v", stackView)
	}

	aioSvc, aioRoot := newTestService(t, true)
	aioSvc.KernelEnabled = boolPtr(true)
	if err := os.WriteFile(aioSvc.ModeFilePath, []byte("aio\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aioEnv := aioSvc.DetectKernelEnv("1.14.12")
	if !aioEnv.CanUpdate || aioEnv.Mode != "native_systemd" || aioEnv.RuntimeTopology != "aio" || !aioEnv.RestartsPanel {
		t.Fatalf("aio 模式检测异常: %+v", aioEnv)
	}
	aioView := aioSvc.KernelView()
	if api.S(aioView, "runtime_topology") != "aio" || aioView["restarts_panel"] != true {
		t.Fatalf("aio 模式 KernelView 字段异常: %+v", aioView)
	}
	// 验证 aio 模式下内核回滚任务文案明确告知面板短暂断连，绝不宣称「面板保持在线」
	if runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		aioSvc.Arch = runtime.GOARCH
		aioKernelDir := filepath.Join(aioRoot, "kernel")
		aioSvc.KernelDir = aioKernelDir
		aioSvc.BootstrapConfigPath = filepath.Join(aioRoot, "bootstrap.json")
		aioSvc.GatewayConfigPath = filepath.Join(aioRoot, "config.json")
		_ = os.WriteFile(aioSvc.BootstrapConfigPath, []byte(`{"log":{}}`), 0o600)
		_ = os.WriteFile(aioSvc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600)
		allTags := strings.Join(requiredSingBoxBuildTags, ",")
		bin12 := buildFakeStaticSingBox(t, "1.14.12", allTags)
		bin09 := buildFakeStaticSingBox(t, "1.14.9", allTags)
		slot12 := filepath.Join(aioKernelDir, "v1.14.12")
		slot09 := filepath.Join(aioKernelDir, "v1.14.9")
		_ = os.MkdirAll(slot12, 0o755)
		_ = os.MkdirAll(slot09, 0o755)
		b12, _ := os.ReadFile(bin12)
		b09, _ := os.ReadFile(bin09)
		_ = os.WriteFile(filepath.Join(slot12, "sing-box"), b12, 0o755)
		_ = os.WriteFile(filepath.Join(slot09, "sing-box"), b09, 0o755)
		sum12 := sha256.Sum256(b12)
		sum09 := sha256.Sum256(b09)
		m12, _ := json.Marshal(KernelSlotMeta{Version: "1.14.12", SHA256: hex.EncodeToString(sum12[:]), InstalledAt: "2026-12-30T00:00:00Z", LastUsedAt: "2026-12-30T00:00:00Z"})
		m09, _ := json.Marshal(KernelSlotMeta{Version: "1.14.9", SHA256: hex.EncodeToString(sum09[:]), InstalledAt: "2026-12-29T00:00:00Z", LastUsedAt: "2026-12-29T00:00:00Z"})
		_ = os.WriteFile(filepath.Join(slot12, "meta.json"), m12, 0o644)
		_ = os.WriteFile(filepath.Join(slot09, "meta.json"), m09, 0o644)
		_ = os.Symlink(slot12, filepath.Join(aioKernelDir, "current"))
		aioTask, err := aioSvc.StartKernelRollback("1.14.9")
		if err != nil {
			t.Fatalf("aio StartKernelRollback 失败: %v", err)
		}
		if !strings.Contains(aioTask.Message, "AIO") || strings.Contains(aioTask.Message, "面板保持在线") {
			t.Fatalf("aio 模式内核回滚文案不准确: %s", aioTask.Message)
		}
	}
}

func makeRealisticLargeSingBoxRelease(tag, baseURL, amd64Digest, arm64Digest string, fillerAssets int) ghKernelRelease {
	ver := NormalizeVersion(tag)
	assets := make([]ghKernelAsset, 0, fillerAssets+2)
	padding := strings.Repeat("x", 9000)
	for i := 0; i < fillerAssets; i++ {
		name := fmt.Sprintf("sing-box-%s-extra-platform-%03d-%s.tar.gz", ver, i, padding[:24])
		assets = append(assets, ghKernelAsset{
			Name:               name,
			BrowserDownloadURL: fmt.Sprintf("%s/download/%s/%s?pad=%s", baseURL, tag, name, padding),
			Digest:             "sha256:" + strings.Repeat("f", 64),
			Size:               25 << 20,
		})
	}
	assets = append(assets,
		ghKernelAsset{
			Name:               kernelAssetNameFor(ver, "amd64"),
			BrowserDownloadURL: fmt.Sprintf("%s/download/%s/%s", baseURL, tag, kernelAssetNameFor(ver, "amd64")),
			Digest:             amd64Digest,
			Size:               28 << 20,
		},
		ghKernelAsset{
			Name:               kernelAssetNameFor(ver, "arm64"),
			BrowserDownloadURL: fmt.Sprintf("%s/download/%s/%s", baseURL, tag, kernelAssetNameFor(ver, "arm64")),
			Digest:             arm64Digest,
			Size:               27 << 20,
		},
	)
	return ghKernelRelease{
		TagName:     tag,
		PublishedAt: "2026-12-30T10:00:00Z",
		Body:        "## What's Changed\n* fix: large release payload test",
		Assets:      assets,
	}
}

func TestKernelReleasesLargePayloadAndLatestFallback(t *testing.T) {
	amd64Digest := "sha256:" + strings.Repeat("a", 64)
	arm64Digest := "sha256:" + strings.Repeat("b", 64)

	// Case 1: /releases/latest 返回含 180+ 资产、体积 >1.5 MiB（超过原 1 MiB 上限）的真实体量 Release
	var latestHits, listHits atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases/latest":
			latestHits.Add(1)
			rel := makeRealisticLargeSingBoxRelease("v1.15.2", ts.URL, amd64Digest, arm64Digest, 180)
			raw, _ := json.Marshal(rel)
			if len(raw) <= maxReleaseAPIBytes {
				t.Errorf("测试夹具单条 Release 体积过小（%d bytes），未能验证突破原 1 MiB 限制", len(raw))
			}
			_, _ = w.Write(raw)
		case "/repos/SagerNet/sing-box/releases":
			listHits.Add(1)
			http.Error(w, "should not paginate when /releases/latest is valid", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	svc, root := newTestService(t, true)
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.KernelVersionFn = func() string { return "1.14.9" }
	svc.SingBoxReleasesAPIURL = ts.URL + "/repos/SagerNet/sing-box/releases"

	view, err := svc.CheckKernelNow(context.Background())
	if err != nil {
		t.Fatalf("大体积 /releases/latest 检查失败: %v", err)
	}
	if latestHits.Load() != 1 || listHits.Load() != 0 {
		t.Fatalf("应仅命中 /releases/latest 一次而不翻页: latest=%d list=%d", latestHits.Load(), listHits.Load())
	}
	kv, _ := view["kernel"].(api.M)
	if kv["latest_version"] != "1.15.2" || kv["asset_ready"] != true || kv["has_update"] != true {
		t.Fatalf("大体积 /releases/latest 视图异常: %+v", kv)
	}
	cacheRaw, err := os.ReadFile(svc.kernelCachePath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cacheRaw), `"releases"`) {
		t.Fatalf("kernel_release_cache.json 不应再持久化冗余 releases 数组: %s", string(cacheRaw))
	}

	// Case 2: /releases/latest 返回预发布版或缺少目标架构 digest -> 有界小页翻页（per_page=5）回退并成功解析 >2 MiB 页响应
	var fallbackLatestHits, fallbackListHits atomic.Int32
	var gotPerPage atomic.Value
	var ts2 *httptest.Server
	ts2 = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/SagerNet/sing-box/releases/latest":
			fallbackLatestHits.Add(1)
			rel := makeRealisticLargeSingBoxRelease("v1.16.0-rc.1", ts2.URL, amd64Digest, arm64Digest, 10)
			rel.Prerelease = true
			_ = json.NewEncoder(w).Encode(rel)
		case "/repos/SagerNet/sing-box/releases":
			fallbackListHits.Add(1)
			gotPerPage.Store(r.URL.Query().Get("per_page"))
			relA := makeRealisticLargeSingBoxRelease("v1.15.3", ts2.URL, "", "", 120) // 缺少 digest，不合格
			relB := makeRealisticLargeSingBoxRelease("v1.15.1", ts2.URL, amd64Digest, arm64Digest, 160)
			raw, _ := json.Marshal([]ghKernelRelease{relA, relB})
			if len(raw) <= maxReleaseAPIBytes {
				t.Errorf("翻页回退夹具响应过小（%d bytes）", len(raw))
			}
			_, _ = w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts2.Close()

	svc.SingBoxReleasesAPIURL = ts2.URL + "/repos/SagerNet/sing-box/releases"
	view2, err := svc.CheckKernelNow(context.Background())
	if err != nil {
		t.Fatalf("小页翻页回退检查失败: %v", err)
	}
	if fallbackLatestHits.Load() != 1 || fallbackListHits.Load() != 1 {
		t.Fatalf("应尝试 /releases/latest 一次后回退至小页列表一次: latest=%d list=%d", fallbackLatestHits.Load(), fallbackListHits.Load())
	}
	if gotPerPage.Load() != "5" {
		t.Fatalf("回退翻页应使用 per_page=5，实际: %v", gotPerPage.Load())
	}
	kv2, _ := view2["kernel"].(api.M)
	if kv2["latest_version"] != "1.15.1" || kv2["asset_ready"] != true {
		t.Fatalf("回退翻页应选中首个带合法摘要的正式稳定版 v1.15.1，实际: %+v", kv2)
	}
}

func TestKernelCapabilityMarkerAfterPanelOnlyUpgrade(t *testing.T) {
	svc, root := newTestService(t, true)
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.KernelVersionFn = func() string { return "1.14.9" }

	// 模拟 --panel-only 升级后宿主机保留了无 kernel_v1 能力标记的旧版 policygate-updater.sh
	updaterPath := svc.updaterScriptPath()
	if err := os.WriteFile(updaterPath, []byte("#!/usr/bin/env bash\n# legacy updater without kernel capability\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	env := svc.DetectKernelEnv("1.14.12")
	if env.CanUpdate || env.Mode != "unsupported" || !strings.Contains(env.ReadonlyReason, "policygate-manage upgrade --full") {
		t.Fatalf("旧版执行器应保持只读并提示 upgrade --full，实际: %+v", env)
	}
	if _, err := svc.StartKernelUpgrade("1.14.12"); err == nil || !strings.Contains(err.Error(), "upgrade --full") {
		t.Fatalf("旧版执行器应拒绝 StartKernelUpgrade，实际: %v", err)
	}
	if _, err := svc.StartKernelRollback("1.14.8"); err == nil || !strings.Contains(err.Error(), "upgrade --full") {
		t.Fatalf("旧版执行器应拒绝 StartKernelRollback，实际: %v", err)
	}

	// 删除执行器脚本同样必须 fail-closed
	_ = os.Remove(updaterPath)
	if envMissing := svc.DetectKernelEnv("1.14.12"); envMissing.CanUpdate || envMissing.Mode != "unsupported" {
		t.Fatalf("缺失执行器脚本时应保持只读: %+v", envMissing)
	}

	// 执行 --full 升级安装新版执行器后，具备 kernel_v1 能力标记 -> 恢复 can_update=true
	if err := os.WriteFile(updaterPath, []byte("#!/usr/bin/env bash\n# POLICYGATE_UPDATER_CAPABILITIES=app,kernel_v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	envReady := svc.DetectKernelEnv("1.14.12")
	if !envReady.CanUpdate || envReady.Mode != "native_systemd" {
		t.Fatalf("新版执行器应允许独立内核更新，实际: %+v", envReady)
	}
}

func TestKernelRollbackIntegrityAndOwnerFailClosed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux ELF 执行预检测试需在 Linux 宿主机运行")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skipf("跳过不支持架构: %s", runtime.GOARCH)
	}

	svc, root := newTestService(t, true)
	svc.Arch = runtime.GOARCH
	svc.KernelEnabled = boolPtr(true)
	svc.KernelDir = filepath.Join(root, "kernel")
	svc.BootstrapConfigPath = filepath.Join(root, "bootstrap.json")
	svc.GatewayConfigPath = filepath.Join(root, "config.json")
	_ = os.WriteFile(svc.BootstrapConfigPath, []byte(`{"log":{}}`), 0o600)
	_ = os.WriteFile(svc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600)

	// 编译一个一旦被执行就会写出 marker 文件的假二进制，验证完整性/属主校验在 exec 之前拦截
	markerPath := filepath.Join(root, "should-not-exec.marker")
	srcDir := t.TempDir()
	srcCode := fmt.Sprintf(`package main
import "os"
func main() {
	_ = os.WriteFile(%q, []byte("executed"), 0o600)
}
`, markerPath)
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte(srcCode), 0o600); err != nil {
		t.Fatal(err)
	}
	binOut := filepath.Join(srcDir, "sing-box")
	cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", binOut, srcFile)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("编译测试二进制失败: %v\n%s", err, string(out))
	}
	binBytes, err := os.ReadFile(binOut)
	if err != nil {
		t.Fatal(err)
	}
	sumBin := sha256.Sum256(binBytes)
	binSHA := hex.EncodeToString(sumBin[:])

	slot12 := filepath.Join(svc.KernelDir, "v1.14.12")
	slot09 := filepath.Join(svc.KernelDir, "v1.14.9")
	_ = os.MkdirAll(slot12, 0o755)
	_ = os.MkdirAll(slot09, 0o755)
	_ = os.WriteFile(filepath.Join(slot12, "sing-box"), binBytes, 0o755)
	_ = os.WriteFile(filepath.Join(slot09, "sing-box"), binBytes, 0o755)
	_ = os.Symlink(slot12, filepath.Join(svc.KernelDir, "current"))

	assertNotExecuted := func(label string) {
		t.Helper()
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("%s 拦截前意外执行了历史槽位二进制！", label)
		}
	}

	// 1. 缺少 meta.json -> fail-closed 拒绝且不得执行二进制
	if _, err := svc.StartKernelRollback("1.14.9"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("缺少 meta.json 应返回 ErrInvalidRequest，实际: %v", err)
	}
	assertNotExecuted("缺少 meta.json")

	// 2. meta.json 缺少合法 sha256 -> 拒绝且不得执行二进制
	_ = os.WriteFile(filepath.Join(slot09, "meta.json"), []byte(`{"version":"1.14.9","sha256":"bad"}`), 0o644)
	if _, err := svc.StartKernelRollback("1.14.9"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("meta.json sha256 非法应返回 ErrInvalidRequest，实际: %v", err)
	}
	assertNotExecuted("非法 meta.json sha256")

	// 3. 二进制内容与 meta.json sha256 不一致 -> 拒绝且不得执行二进制
	wrongMeta, _ := json.Marshal(KernelSlotMeta{Version: "1.14.9", SHA256: strings.Repeat("0", 64)})
	_ = os.WriteFile(filepath.Join(slot09, "meta.json"), wrongMeta, 0o644)
	if _, err := svc.StartKernelRollback("1.14.9"); !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("SHA256 不匹配应拒绝，实际: %v", err)
	}
	assertNotExecuted("SHA256 不匹配")

	// 4. 文件属主不匹配 -> 拒绝且不得执行二进制
	goodMeta, _ := json.Marshal(KernelSlotMeta{Version: "1.14.9", SHA256: binSHA})
	_ = os.WriteFile(filepath.Join(slot09, "meta.json"), goodMeta, 0o644)
	wrongUID := uint32(os.Geteuid() + 1)
	svc.ExpectedSlotUID = &wrongUID
	if _, err := svc.StartKernelRollback("1.14.9"); !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "属主") {
		t.Fatalf("文件属主不匹配应拒绝，实际: %v", err)
	}
	assertNotExecuted("属主不匹配")

	// 5. 校验全部通过 -> 允许进入预检并生成回滚请求
	svc.ExpectedSlotUID = nil
	if _, err := svc.StartKernelRollback("1.14.9"); err != nil {
		t.Fatalf("合法槽位回滚失败: %v", err)
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("合法槽位校验通过后应执行 sing-box check 预检: %v", err)
	}
}

func TestKernelCapsInvalidateAndRefresh(t *testing.T) {
	root := t.TempDir()
	st, err := store.New(filepath.Join(root, "data"), filepath.Join(root, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(st.DataDir, "cache", "gateway_kernel.json")
	_ = os.MkdirAll(filepath.Dir(cachePath), 0o700)
	_ = os.WriteFile(cachePath, []byte(`{"version":"1.14.9","checked_at":1}`), 0o600)

	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		SingBoxBin: filepath.Join(root, "nonexistent-sing-box"),
		Runtime:    config.Runtime{DNSProvider: "auto"},
	}
	state := &api.State{
		PolicyStore: st,
		Config:      cfg,
		Settings:    config.NewRuntimeSettingsStore(cfg, st),
	}
	resolver := &kernelcaps.Resolver{State: state}
	gen := state.Settings.Generation()
	staleEpoch := resolver.ProbeEpoch()

	snap := resolver.InvalidateAndRefresh()
	if snap == nil {
		t.Fatal("InvalidateAndRefresh 不应返回 nil")
	}
	freshEpoch := resolver.ProbeEpoch()
	if freshEpoch <= staleEpoch {
		t.Fatalf("InvalidateAndRefresh 应递增 probeEpoch: before=%d after=%d", staleEpoch, freshEpoch)
	}
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		raw, _ := os.ReadFile(cachePath)
		if strings.Contains(string(raw), `"checked_at":1`) {
			t.Fatalf("旧 gateway_kernel.json 缓存未被清理: %s", string(raw))
		}
	}

	// 新 epoch 写入新版本 1.14.12 后，模拟早先 in-flight 探测（持有旧 epoch、相同 Settings.Generation）迟到回写，必须被丢弃
	resolver.RecordInfoAt(gen, freshEpoch, api.M{
		"singbox":          api.M{"version": "1.14.12", "tags": requiredSingBoxBuildTags, "tags_known": true},
		"nexttrace":        api.M{"available": true},
		"network_topology": api.M{"network_mode": "pbr_return"},
	}, "native_agent")

	resolver.RecordInfoAt(gen, staleEpoch, api.M{
		"singbox":          api.M{"version": "1.14.9", "tags": requiredSingBoxBuildTags, "tags_known": true},
		"nexttrace":        api.M{"available": false},
		"network_topology": api.M{"network_mode": "side_router"},
	}, "native_agent")
	resolver.RecordClashAt(gen, staleEpoch, "sing-box version 1.14.8")

	after := resolver.Resolve(false, false)
	if gotVer := api.S(after, "detected_version"); gotVer != "1.14.12" {
		t.Fatalf("旧 epoch 迟到探测不应覆盖新内核缓存，期望 1.14.12，实际: %q", gotVer)
	}
	if netInfo := resolver.Network(); api.S(netInfo, "network_mode") != "pbr_return" {
		t.Fatalf("旧 epoch 迟到探测不应覆盖内存 network 拓扑，实际: %+v", netInfo)
	}
}
