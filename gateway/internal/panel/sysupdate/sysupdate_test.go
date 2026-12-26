package sysupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

func TestSemverAndRealReleaseNotesParsing(t *testing.T) {
	if CompareSemver("2.1.0", "2.1.0-socks5.2") <= 0 {
		t.Fatal("正式版 2.1.0 应当高于带后缀预发布版 2.1.0-socks5.2")
	}
	if CompareSemver("2.1.2", "2.1.0") <= 0 {
		t.Fatal("2.1.2 应当高于 2.1.0")
	}
	if CompareSemver("2.1.0", "2.1.0") != 0 {
		t.Fatal("相同版本应返回 0")
	}
	if !IsStableTag("v2.1.0") || IsStableTag("v2.1.0-rc.1") || IsStableTag("dev") {
		t.Fatal("IsStableTag 判定不符合预期")
	}
	// 严格 SemVer 2.0 拒绝前导零与空标识符
	for _, bad := range []string{"v01.2.3", "v1.02.3", "v1.2.03", "v1.0.0-", "v1.0.0-alpha..1", "v1.0.0-01", "v1.0.0-.rc"} {
		if ParseSemver(bad).Valid || IsStableTag(bad) {
			t.Fatalf("应拒绝不符合 SemVer 2.0 规范的版本 %q", bad)
		}
	}
	if !IsSameMajor("2.1.0-socks5.2", "2.9.1") || IsSameMajor("2.1.0", "3.0.0") || IsSameMajor("dev", "2.1.0") {
		t.Fatal("IsSameMajor 护栏判定不符合预期")
	}

	// 使用上游真实 v2.1.0 Release 原文验证保留 What's Changed 原貌（含 by @作者 in #编号）并剥离镜像校验块
	realV210 := "## Container images\n\n`docker pull ghcr.io/jsl9208/policygate:2.1.0`\n\nIndex digest: `sha256:4e8a6904889f`\n\n## Linux binaries (amd64 / arm64)\n\n```text\n26b28eee  policygate-v2.1.0-linux-amd64.tar.gz\n```\n\n## What's Changed\n* feat(vps): add Aliyun CDT quota monitor by @anlostyle in https://github.com/jsl9208/policygate/pull/8\n* feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in https://github.com/jsl9208/policygate/pull/18\n* fix: 🐛 保留专口入站直通顺序 by @Alano-i in https://github.com/jsl9208/policygate/pull/20\n\n## New Contributors\n* @Alano-i made their first contribution in https://github.com/jsl9208/policygate/pull/13\n\n**Full Changelog**: https://github.com/jsl9208/policygate/compare/v2.0.1...v2.1.0"
	extracted := ExtractReleaseMarkdown(realV210)
	if strings.Contains(extracted, "Container images") || strings.Contains(extracted, "sha256:") || strings.Contains(extracted, "New Contributors") || strings.Contains(extracted, "Full Changelog") {
		t.Fatalf("应过滤掉镜像校验块、New Contributors 与 Full Changelog，实际:\n%s", extracted)
	}
	for _, want := range []string{
		"* feat(vps): add Aliyun CDT quota monitor by @anlostyle in #8",
		"* feat: ✨ 新增爱快 (iKuai) 局域网设备名称同步支持 by @Alano-i in #18",
		"* fix: 🐛 保留专口入站直通顺序 by @Alano-i in #20",
	} {
		if !strings.Contains(extracted, want) {
			t.Fatalf("应完整保留原文（含作者与 #编号）%q，实际:\n%s", want, extracted)
		}
	}

	// 手写中文 Markdown Release 说明（不含 What's Changed 标题）也必须完整保留
	customNotes := "## Container images\n\n`docker pull ghcr.io/jsl9208/policygate:2.2.0`\n\n## 重点更新\n本次升级新增系统在线更新能力。\n\n### 修复\n- 修复若干边界问题\n"
	customExtracted := ExtractReleaseMarkdown(customNotes)
	if !strings.Contains(customExtracted, "## 重点更新") || !strings.Contains(customExtracted, "本次升级新增系统在线更新能力。") || !strings.Contains(customExtracted, "- 修复若干边界问题") {
		t.Fatalf("手写 Markdown 更新说明不应被裁丢，实际:\n%s", customExtracted)
	}

	// 真实 v2.0.1 无正文变更段落，返回空串交由前端展示维护补丁兜底
	realV201 := "## Container images\n\n`docker pull ghcr.io/jsl9208/policygate:2.0.1`\n\n**Full Changelog**: https://github.com/jsl9208/policygate/compare/v2.0.0...v2.0.1"
	if got := ExtractReleaseMarkdown(realV201); got != "" {
		t.Fatalf("仅含镜像摘要与 Full Changelog 时应返回空串，实际: %q", got)
	}
}

func newTestService(t *testing.T, systemdReady bool) (*Service, string) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	secretsDir := filepath.Join(root, "secrets")
	st, err := store.New(dataDir, secretsDir)
	if err != nil {
		t.Fatal(err)
	}

	svc := &Service{
		State:                &api.State{PolicyStore: st},
		CurrentVersion:       "2.0.1",
		Arch:                 "amd64",
		SystemBackupsDir:     filepath.Join(root, "backups"),
		LiveLinkPath:         filepath.Join(root, "opt", "current"),
		ModeFilePath:         filepath.Join(root, "etc", "mode"),
		UpdaterPathUnit:      filepath.Join(root, "systemd", "policygate-updater.path"),
		ManageBinPath:        filepath.Join(root, "bin", "policygate-manage"),
		DockerEnvPath:        filepath.Join(root, ".dockerenv"),
		ProxyURL:             func() string { return "" },
		UpdaterWatcherActive: func() bool { return true },
	}

	if systemdReady {
		relDir := filepath.Join(root, "opt", "release.abc123")
		if err := os.MkdirAll(relDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(relDir, svc.LiveLinkPath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(svc.ModeFilePath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(svc.ModeFilePath, []byte("stack\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(svc.UpdaterPathUnit), 0o700); err != nil {
			t.Fatal(err)
		}
		pathContent := fmt.Sprintf("[Path]\nPathExists=%s\nUnit=policygate-updater.service\n", svc.requestPath())
		if err := os.WriteFile(svc.UpdaterPathUnit, []byte(pathContent), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(svc.ManageBinPath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(svc.ManageBinPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(svc.DockerEnvPath, []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return svc, root
}

func writeValidBackupSlot(t *testing.T, backupsDir, name, mode, ver string, corruptManifest bool) {
	t.Helper()
	dir := filepath.Join(backupsDir, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	modeData := []byte(mode + "\n")
	verData := []byte(ver + "\n")
	_ = os.WriteFile(filepath.Join(dir, "mode"), modeData, 0o600)
	_ = os.WriteFile(filepath.Join(dir, "version"), verData, 0o600)
	hMode := sha256.Sum256(modeData)
	hVer := sha256.Sum256(verData)
	verHex := hex.EncodeToString(hVer[:])
	if corruptManifest {
		verHex = strings.Repeat("f", 64)
	}
	manifest := fmt.Sprintf("%s  ./mode\n%s  ./version\n", hex.EncodeToString(hMode[:]), verHex)
	_ = os.WriteFile(filepath.Join(dir, "manifest.sha256"), []byte(manifest), 0o600)
}

func TestEnvDetectionAndLatestBackupScan(t *testing.T) {
	dockerSvc, _ := newTestService(t, false)
	env := dockerSvc.DetectEnv()
	if env.DeploymentKind != "docker" || env.CanSelfUpdate || env.DockerUpgradeCmd == "" {
		t.Fatalf("Docker 环境识别失败: %+v", env)
	}

	svc, _ := newTestService(t, true)
	env = svc.DetectEnv()
	if env.DeploymentKind != "systemd" || !env.CanSelfUpdate {
		t.Fatalf("systemd 环境识别失败: %+v", env)
	}

	// 验证 watcher 未启动时禁止自更新
	svc.UpdaterWatcherActive = func() bool { return false }
	if envInactive := svc.DetectEnv(); envInactive.CanSelfUpdate || !strings.Contains(envInactive.SelfUpdateReason, "未启动") {
		t.Fatalf("watcher 未运行时应禁用自更新: %+v", envInactive)
	}
	svc.UpdaterWatcherActive = func() bool { return true }

	// 验证 PathExists 与当前 DATA_DIR 不一致时禁止自更新
	origUnit, _ := os.ReadFile(svc.UpdaterPathUnit)
	_ = os.WriteFile(svc.UpdaterPathUnit, []byte("[Path]\nPathExists=/other/path/request.env\n"), 0o644)
	if envMismatch := svc.DetectEnv(); envMismatch.CanSelfUpdate || !strings.Contains(envMismatch.SelfUpdateReason, "不一致") {
		t.Fatalf("DATA_DIR 与 watcher 路径不一致时应禁用自更新: %+v", envMismatch)
	}
	_ = os.WriteFile(svc.UpdaterPathUnit, origUnit, 0o644)

	// 构造 4 个备份目录：有效旧版、有效新版、模式不符(aio)、最新但 manifest.sha256 损坏
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261224T100000111222333Z", "stack", "policygate 2.0.0 (linux/amd64) role=gateway", false)
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261225T150000111222333Z", "stack", "policygate 2.0.0 (linux/amd64) role=aio\npolicygate 2.0.1-panel.1 (linux/amd64) role=panel", false)
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261226T063156990452859Z", "aio", "policygate 2.1.0 (linux/amd64) role=aio", false)
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261226T070000990452859Z", "stack", "policygate 2.1.0-corrupt (linux/amd64) role=panel", true)

	slot := svc.LatestBackup()
	if slot == nil || slot.ID != "20261225T150000111222333Z" || slot.Version != "2.0.1-panel.1" {
		t.Fatalf("未能跳过损坏快照并选中正确的最新有效 stack 快照: %+v", slot)
	}
	if slot.CreatedAt != "2026-12-25T15:00:00Z" {
		t.Fatalf("快照时间解析异常: %s", slot.CreatedAt)
	}

	// 验证快照缓存按全文件元信息指纹失效：往已缓存有效快照塞入未登记文件或改写文件内容后，LatestBackup 必须立即剔除它
	targetDir := filepath.Join(svc.SystemBackupsDir, "20261225T150000111222333Z")
	_ = os.WriteFile(filepath.Join(targetDir, "rogue.bin"), []byte("unlisted"), 0o600)
	slotAfterRogue := svc.LatestBackup()
	if slotAfterRogue == nil || slotAfterRogue.ID != "20261224T100000111222333Z" {
		t.Fatalf("加入未登记文件后应立即剔除该快照并回退到 20261224，实际: %+v", slotAfterRogue)
	}
	_ = os.Remove(filepath.Join(targetDir, "rogue.bin"))
	// 改写已登记文件内容但保持 manifest.sha256 不变，元数据指纹仍应使其失效
	_ = os.WriteFile(filepath.Join(targetDir, "version"), []byte("policygate 9.9.9 (linux/amd64) role=panel\n"), 0o600)
	slotAfterTamper := svc.LatestBackup()
	if slotAfterTamper == nil || slotAfterTamper.ID != "20261224T100000111222333Z" {
		t.Fatalf("改写快照内文件后应立即使缓存失效并剔除，实际: %+v", slotAfterTamper)
	}
}

func TestUpgradeDownloadVerifyTamperRejectAndRollback(t *testing.T) {
	svc, _ := newTestService(t, true)
	pkgBytes := []byte("fake-policygate-release-archive-bytes")
	sumBytes := sha256.Sum256(pkgBytes)
	validHash := hex.EncodeToString(sumBytes[:])
	var tamperHash atomic.Bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{
				{
					TagName:     "v2.2.0-rc.1",
					PublishedAt: "2026-12-26T08:00:00Z",
					Prerelease:  true,
					Body:        "## What's Changed\n* rc item",
				},
				{
					TagName:     "v2.1.0",
					PublishedAt: "2026-12-25T16:36:08Z",
					Body:        "## What's Changed\n* feat: ✨ 新增 SOCKS5 导出 by @Alano-i in https://github.com/jsl9208/policygate/pull/23\n",
				},
				{
					TagName:     "v2.0.1",
					PublishedAt: "2026-12-20T07:24:27Z",
					Body:        "## What's Changed\n* fix: 旧版修复 by @anlostyle in https://github.com/jsl9208/policygate/pull/5\n",
				},
			})
		case "/download/v2.1.0/SHA256SUMS":
			hash := validHash
			if tamperHash.Load() {
				hash = strings.Repeat("0", 64)
			}
			_, _ = fmt.Fprintf(w, "%s  policygate-v2.1.0-linux-amd64.tar.gz\n", hash)
		case "/download/v2.1.0/policygate-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(pkgBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	svc.ReleasesAPIURL = ts.URL + "/releases"
	svc.DownloadBaseURL = ts.URL + "/download"
	var backupExported atomic.Bool
	svc.ExportBackup = func(withSecrets bool) ([]byte, error) {
		if withSecrets {
			t.Error("升级前轻量配置备份不应包含敏感凭据")
		}
		backupExported.Store(true)
		return []byte(`{"schema_version":1}`), nil
	}

	// 1. 检查更新并验证升级前返回新版 v2.1.0 更新日志（跳过 prerelease v2.2.0-rc.1）
	view, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("CheckNow 失败: %v", err)
	}
	if view["latest_tag"] != "v2.1.0" || view["has_update"] != true {
		t.Fatalf("预期发现 v2.1.0 更新，实际: %+v", view)
	}
	notes := view["release_notes"].(api.M)
	if notes["tag"] != "v2.1.0" {
		t.Fatalf("升级前应展示目标版本 v2.1.0 更新日志，实际: %+v", notes)
	}

	// 2. 篡改 SHA256SUMS 时必须拒绝落盘 request.env
	tamperHash.Store(true)
	if _, err := svc.StartUpgrade("v2.1.0", "manual"); err != nil {
		t.Fatalf("StartUpgrade 启动失败: %v", err)
	}
	waitCondition(t, 3*time.Second, func() bool {
		return svc.effectiveTask().State == "failed"
	})
	if _, err := os.Stat(svc.requestPath()); err == nil {
		t.Fatal("SHA256 校验失败后绝不能写出 request.env")
	}

	// 3. 恢复正确哈希，验证预备份 + 校验落盘 + 写出合规 request.env
	tamperHash.Store(false)
	task, err := svc.StartUpgrade("v2.1.0", "manual")
	if err != nil {
		t.Fatalf("正常 StartUpgrade 失败: %v", err)
	}
	waitCondition(t, 3*time.Second, func() bool {
		_, err := os.Stat(svc.requestPath())
		return err == nil
	})
	if !backupExported.Load() {
		t.Fatal("未执行升级前轻量策略配置备份")
	}
	reqRaw, err := os.ReadFile(svc.requestPath())
	if err != nil {
		t.Fatal(err)
	}
	reqStr := string(reqRaw)
	if !strings.Contains(reqStr, "ACTION=upgrade\n") || !strings.Contains(reqStr, "VERSION=v2.1.0\n") || !strings.Contains(reqStr, "PACKAGE_FILE=policygate-v2.1.0-linux-amd64.tar.gz\n") {
		t.Fatalf("request.env 内容不符合预期:\n%s", reqStr)
	}

	// 模拟升级完成并升级当前版本号：验证升级后仍可看到当前版本 v2.1.0 的更新日志！
	_ = os.Remove(svc.requestPath())
	_ = svc.writeStatusFile(TaskStatus{
		ID:        task.ID,
		Action:    "upgrade",
		State:     "succeeded",
		Target:    "v2.1.0",
		Progress:  100,
		Message:   "更新完成",
		Source:    "manual",
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	})
	svc.CurrentVersion = "2.1.0"
	postView := svc.View()
	if postView["has_update"] != false {
		t.Fatal("升级至 2.1.0 后 has_update 应为 false")
	}
	postNotes := postView["release_notes"].(api.M)
	if postNotes["tag"] != "v2.1.0" {
		t.Fatalf("升级完成后仍应展示当前版本 v2.1.0 的更新日志，实际: %+v", postNotes)
	}

	// 4. 验证升级安全边界：拒绝非最新稳定版、拒绝同版/降级、拒绝跨 mode 快照回退
	if _, err := svc.StartUpgrade("v2.9.9", "manual"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("应拒绝未在最新缓存中的伪造版本 v2.9.9，实际: %v", err)
	}
	if _, err := svc.StartUpgrade("v2.1.0", "manual"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("当前已是 v2.1.0 时应拒绝同版重复升级，实际: %v", err)
	}

	// 验证版本回退：拒绝跨 mode 快照与损坏 manifest 快照，接受合法同 mode 快照
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261226T010000111222333Z", "aio", "policygate 2.0.1 (linux/amd64)", false)
	if _, err := svc.StartRollback("20261226T010000111222333Z"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("应拒绝模式不匹配的 aio 快照回退，实际: %v", err)
	}
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261226T020000111222333Z", "stack", "policygate 2.0.1 (linux/amd64)", true)
	if _, err := svc.StartRollback("20261226T020000111222333Z"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("应拒绝 manifest.sha256 损坏的快照回退，实际: %v", err)
	}

	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261225T150000111222333Z", "stack", "policygate 2.0.1 (linux/amd64)", false)

	if _, err := svc.StartRollback(""); err != nil {
		t.Fatalf("StartRollback 失败: %v", err)
	}
	rbRaw, err := os.ReadFile(svc.requestPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rbRaw), "ACTION=rollback\nSNAPSHOT=20261225T150000111222333Z\n") {
		t.Fatalf("回退 request.env 不符合预期:\n%s", string(rbRaw))
	}
}

func TestUntrustedRedirectBlocked(t *testing.T) {
	svc, _ := newTestService(t, true)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer ts.Close()
	svc.ReleasesAPIURL = ts.URL + "/releases"

	if _, err := svc.CheckNow(context.Background()); err == nil || !strings.Contains(err.Error(), "非受信任") {
		t.Fatalf("应拦截重定向到内网非受信任地址，实际: %v", err)
	}
}

func TestAutoUpdateAt0400GuardrailsAndAdminAuth(t *testing.T) {
	svc, _ := newTestService(t, true)
	svc.CurrentVersion = "2.0.1"
	pkgBytes := []byte("auto-update-pkg")
	sum := sha256.Sum256(pkgBytes)
	validHash := hex.EncodeToString(sum[:])

	var servedTag atomic.Value
	servedTag.Store("v3.0.0") // 先测跨主版本：凌晨 04:00 绝不能自动升级
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{{TagName: servedTag.Load().(string), PublishedAt: "2026-12-26T00:00:00Z", Body: "## What's Changed\n* release"}})
		case "/download/v2.1.0/SHA256SUMS":
			_, _ = fmt.Fprintf(w, "%s  policygate-v2.1.0-linux-amd64.tar.gz\n", validHash)
		case "/download/v2.1.0/policygate-v2.1.0-linux-amd64.tar.gz":
			_, _ = w.Write(pkgBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	svc.ReleasesAPIURL = ts.URL + "/releases"
	svc.DownloadBaseURL = ts.URL + "/download"

	if _, err := svc.UpdateSettings(true); err != nil {
		t.Fatal(err)
	}

	// 凌晨 04:05 遇到跨主版本 v3.0.0：不触发升级
	day1 := time.Date(2026, 12, 26, 4, 5, 0, 0, time.Local)
	svc.Now = func() time.Time { return day1 }
	svc.RunTick(context.Background())
	if _, err := os.Stat(svc.requestPath()); err == nil {
		t.Fatal("跨主版本 v3.0.0 不应触发凌晨自动升级")
	}

	// 次日凌晨 04:05 遇到同主版本 v2.1.0：但先模拟 v2.1.0 曾失败回滚，应被跳过！
	servedTag.Store("v2.1.0")
	_ = svc.writeStatusFile(TaskStatus{
		ID:         "upd-prev",
		Action:     "upgrade",
		State:      "failed",
		Target:     "v2.1.0",
		RolledBack: true,
		Source:     "auto",
		UpdatedAt:  day1.UTC().Format(time.RFC3339),
	})
	day2 := day1.Add(24 * time.Hour)
	svc.Now = func() time.Time { return day2 }
	svc.RunTick(context.Background())
	if _, err := os.Stat(svc.requestPath()); err == nil {
		t.Fatal("曾失败回滚的版本 v2.1.0 必须被自动跳过")
	}

	// 用户手动重新保存开启自动更新后清除跳过标记；模拟面板重启新建 Service 实例后，
	// 磁盘上已消费过的旧 status.json 不得把已清空的 skipped_version 再次写回！
	if _, err := svc.UpdateSettings(true); err != nil {
		t.Fatal(err)
	}
	restarted := &Service{
		State:                svc.State,
		CurrentVersion:       svc.CurrentVersion,
		Arch:                 svc.Arch,
		SystemBackupsDir:     svc.SystemBackupsDir,
		LiveLinkPath:         svc.LiveLinkPath,
		ModeFilePath:         svc.ModeFilePath,
		UpdaterPathUnit:      svc.UpdaterPathUnit,
		ManageBinPath:        svc.ManageBinPath,
		DockerEnvPath:        svc.DockerEnvPath,
		ReleasesAPIURL:       svc.ReleasesAPIURL,
		DownloadBaseURL:      svc.DownloadBaseURL,
		ProxyURL:             svc.ProxyURL,
		UpdaterWatcherActive: svc.UpdaterWatcherActive,
	}
	day3 := day2.Add(24 * time.Hour)
	restarted.Now = func() time.Time { return day3 }
	restarted.RunTick(context.Background())
	if gotSkip := restarted.loadConfig().SkippedVersion; gotSkip != "" {
		t.Fatalf("面板重启后不得重新消费旧 status.json 写回 skipped_version，实际: %q", gotSkip)
	}
	waitCondition(t, 3*time.Second, func() bool {
		_, err := os.Stat(restarted.requestPath())
		return err == nil
	})

	// 验证管理员鉴权拦截未认证请求
	mux := http.NewServeMux()
	svc.Register(mux)
	a := auth.Auth{Config: config.Settings{AdminToken: "secret-admin-token", SecretsDir: svc.State.SecretsDir}}
	handler := a.Middleware(mux)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/system/update", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录请求应返回 401，实际 %d", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/system/update", nil)
	req2.Header.Set("X-Admin-Token", "secret-admin-token")
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("携带有效管理员令牌应返回 200，实际 %d", rec2.Code)
	}

	// 验证非字符串 version / snapshot_id 必须返回 400 而不是静默当空处理
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/api/system/update/apply", strings.NewReader(`{"version":123}`))
	req3.Header.Set("X-Admin-Token", "secret-admin-token")
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusBadRequest {
		t.Fatalf("非字符串 version 应返回 400，实际 %d: %s", rec3.Code, rec3.Body.String())
	}

	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodPost, "/api/system/update/rollback", strings.NewReader(`{"snapshot_id":456}`))
	req4.Header.Set("X-Admin-Token", "secret-admin-token")
	handler.ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("非字符串 snapshot_id 应返回 400，实际 %d: %s", rec4.Code, rec4.Body.String())
	}
}

func TestPaginationAcrossPrereleasesAndFailureBackoff(t *testing.T) {
	svc, _ := newTestService(t, true)
	svc.CurrentVersion = "2.1.0"

	// 1. 分页测试：第 1 页全是 30 个预发布版，第 2 页才出现稳定版 v2.3.0
	var failMode atomic.Bool
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if failMode.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		page := r.URL.Query().Get("page")
		if page == "" || page == "1" {
			page1 := make([]ghRelease, 0, releasesPerPage)
			for i := 0; i < releasesPerPage; i++ {
				page1 = append(page1, ghRelease{
					TagName:    fmt.Sprintf("v2.3.0-rc.%d", i+1),
					Prerelease: true,
				})
			}
			_ = json.NewEncoder(w).Encode(page1)
			return
		}
		_ = json.NewEncoder(w).Encode([]ghRelease{
			{TagName: "v2.3.0", PublishedAt: "2026-12-26T00:00:00Z", Body: "## What's Changed\n* stable release"},
		})
	}))
	defer ts.Close()
	svc.ReleasesAPIURL = ts.URL + "/releases"

	view, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("分页检查失败: %v", err)
	}
	if view["latest_tag"] != "v2.3.0" || view["has_update"] != true {
		t.Fatalf("分页后应发现第 2 页稳定版 v2.3.0，实际: %+v", view)
	}

	// 2. 失败退避测试：失败检查应记录 LastAttemptAt，10 分钟后 RunTick 不应重复打 GitHub API
	failMode.Store(true)
	t0 := time.Date(2026, 12, 26, 10, 0, 0, 0, time.Local)
	svc.Now = func() time.Time { return t0 }
	// 强制清空上次成功时间，模拟首次检查就失败
	_ = svc.saveCache(ReleaseCache{})
	hits.Store(0)
	svc.RunTick(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("首次失败检查应请求 1 次上游，实际 %d", hits.Load())
	}
	svc.Now = func() time.Time { return t0.Add(10 * time.Minute) }
	svc.RunTick(context.Background())
	if hits.Load() != 1 {
		t.Fatalf("失败退避期间 10 分钟后不应重试，实际累计请求 %d 次", hits.Load())
	}

	// 3. 分页第 2 页失败必须整体返回错误，不得把不完整列表当成功写入缓存
	tsPage2Fail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			http.Error(w, "page 2 failed", http.StatusBadGateway)
			return
		}
		page1 := make([]ghRelease, 0, releasesPerPage)
		page1 = append(page1, ghRelease{TagName: "v2.2.0", PublishedAt: "2026-12-25T00:00:00Z", Body: "## What's Changed\n* partial"})
		for i := 1; i < releasesPerPage; i++ {
			page1 = append(page1, ghRelease{TagName: fmt.Sprintf("v2.2.1-rc.%d", i), Prerelease: true})
		}
		_ = json.NewEncoder(w).Encode(page1)
	}))
	defer tsPage2Fail.Close()
	svc.ReleasesAPIURL = tsPage2Fail.URL + "/releases"
	if _, err := svc.CheckNow(context.Background()); err == nil {
		t.Fatal("分页第 2 页出错时 CheckNow 必须返回错误，不得静默成功")
	}
}

func waitCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("等待异步更新状态超时")
}
