package sysupdate

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/notify"
	"policygate/gateway/internal/panel/rulesets"
	"policygate/gateway/internal/panel/store"
)

const (
	defaultSystemBackupsDir = "/var/lib/policygate/backups"
	defaultLiveLinkPath     = "/opt/policygate/current"
	defaultModeFilePath     = "/etc/policygate/mode"
	defaultUpdaterPathUnit  = "/etc/systemd/system/policygate-updater.path"
	defaultManageBinPath    = "/usr/local/bin/policygate-manage"
	defaultDockerEnvPath    = "/.dockerenv"
	dockerUpgradeCommand    = "docker compose pull && docker compose up -d"

	maxArchiveDownloadBytes    = 200 << 20 // 200 MiB 发行包大小上限
	maxSumsDownloadBytes       = 256 << 10 // 256 KiB SHA256SUMS 上限
	autoCheckInterval          = 12 * time.Hour
	autoUpdateLocalHour        = 4 // 每天凌晨 04:00 执行自动更新
	maxConfigBackupsKept       = 5
	defaultTransientRetryDelay = time.Second
	maxTransientRetries        = 1
)

var (
	backupDirNameRe = regexp.MustCompile(`^([0-9]{8}T[0-9]{15})Z$`)
	sha256HexRe     = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	versionLineRe   = regexp.MustCompile(`^policygate\s+([^\s]+)`)

	// ErrInvalidRequest 标识调用方传入了非法版本或快照标识，HTTP 层映射为 400。
	ErrInvalidRequest = errors.New("参数校验失败")
)

// Config 持久化保存在 <SecretsDir>/sysupdate_config.json。
type Config struct {
	AutoUpdate       bool   `json:"auto_update"`
	SkippedVersion   string `json:"skipped_version,omitempty"`
	LastAutoDate     string `json:"last_auto_date,omitempty"`
	HandledStatusKey string `json:"handled_status_key,omitempty"`
}

// ReleaseCache 持久化保存在 <DataDir>/updater/release_cache.json。
type ReleaseCache struct {
	CheckedAt     string        `json:"checked_at"`
	LastAttemptAt string        `json:"last_attempt_at,omitempty"`
	Latest        *ReleaseInfo  `json:"latest,omitempty"`
	Releases      []ReleaseInfo `json:"releases,omitempty"`
	LastError     string        `json:"last_error,omitempty"`
}

type manifestVerdict struct {
	fingerprint string
	valid       bool
}

// checkCall 封装单次并发合并检查的完成通道与独立结果错误，避免被后续检查覆写。
type checkCall struct {
	done chan struct{}
	err  error
}

// TaskStatus 与 policygate-updater.sh 写入的 status.json 保持字段 1:1 对齐。
type TaskStatus struct {
	ID         string `json:"id"`
	Action     string `json:"action"` // upgrade | rollback
	State      string `json:"state"`  // idle | running | succeeded | failed
	Target     string `json:"target"`
	Progress   int    `json:"progress"`
	Message    string `json:"message"`
	Source     string `json:"source"` // manual | auto
	RolledBack bool   `json:"rolled_back"`
	Error      string `json:"error,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// BackupSlot 表示可一键回退的上一版本原子快照。
type BackupSlot struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	CreatedAt string `json:"created_at"`
}

// EnvInfo 描述当前 PolicyGate 的部署形态与在线升级能力。
type EnvInfo struct {
	DeploymentKind   string // "systemd" | "docker"
	CanSelfUpdate    bool
	SelfUpdateReason string
	DockerUpgradeCmd string
}

// Service 提供系统更新视图、手动/自动升级与历史槽位回退能力。
type Service struct {
	State           *api.State
	CurrentVersion  string
	Arch            string
	Alerts          *notify.Engine
	ExportBackup    func(withSecrets bool) ([]byte, error)
	Kernel          *kernelcaps.Resolver
	OnKernelChanged func()

	// 以下字段支持在单元测试中覆盖，生产环境自动使用默认值。
	SystemBackupsDir      string
	LiveLinkPath          string
	ModeFilePath          string
	UpdaterPathUnit       string
	UpdaterScriptPath     string
	ManageBinPath         string
	DockerEnvPath         string
	ReleasesAPIURL        string
	DownloadBaseURL       string
	KernelDir             string
	SingBoxReleasesAPIURL string
	KernelEnabled         *bool
	ExpectedSlotUID       *uint32
	KernelVersionFn       func() string
	FreeSpaceFn           func(path string) (uint64, error)
	BootstrapConfigPath   string
	GatewayConfigPath     string
	ProxyURL              func() string
	UpdaterWatcherActive  func() bool
	Now                   func() time.Time
	retryDelay            time.Duration

	mu                  sync.Mutex
	cfgMu               sync.Mutex
	inFlightCheck       *checkCall
	inFlightKernelCheck *checkCall
	inFlight            *TaskStatus
	manifestCache       map[string]manifestVerdict
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) arch() string {
	if strings.TrimSpace(s.Arch) != "" {
		return s.Arch
	}
	return runtime.GOARCH
}

func (s *Service) currentVersion() string {
	v := NormalizeVersion(s.CurrentVersion)
	if v == "" {
		return "dev"
	}
	return v
}

func (s *Service) updaterDir() string {
	return filepath.Join(s.State.DataDir, "updater")
}

func (s *Service) configPath() string {
	return filepath.Join(s.State.SecretsDir, "sysupdate_config.json")
}

func (s *Service) cachePath() string {
	return filepath.Join(s.updaterDir(), "release_cache.json")
}

func (s *Service) statusPath() string {
	return filepath.Join(s.updaterDir(), "status.json")
}

func (s *Service) requestPath() string {
	return filepath.Join(s.updaterDir(), "request.env")
}

func (s *Service) systemBackupsDir() string {
	if s.SystemBackupsDir != "" {
		return s.SystemBackupsDir
	}
	return defaultSystemBackupsDir
}

func (s *Service) liveLinkPath() string {
	if s.LiveLinkPath != "" {
		return s.LiveLinkPath
	}
	return defaultLiveLinkPath
}

func (s *Service) modeFilePath() string {
	if s.ModeFilePath != "" {
		return s.ModeFilePath
	}
	return defaultModeFilePath
}

func (s *Service) updaterPathUnit() string {
	if s.UpdaterPathUnit != "" {
		return s.UpdaterPathUnit
	}
	return defaultUpdaterPathUnit
}

func (s *Service) manageBinPath() string {
	if s.ManageBinPath != "" {
		return s.ManageBinPath
	}
	return defaultManageBinPath
}

func (s *Service) dockerEnvPath() string {
	if s.DockerEnvPath != "" {
		return s.DockerEnvPath
	}
	return defaultDockerEnvPath
}

func (s *Service) releasesAPIURL() string {
	if s.ReleasesAPIURL != "" {
		return s.ReleasesAPIURL
	}
	return defaultReleasesAPIURL
}

func (s *Service) downloadBaseURL() string {
	if s.DownloadBaseURL != "" {
		return strings.TrimRight(s.DownloadBaseURL, "/")
	}
	return defaultDownloadBaseURL
}

func (s *Service) proxyURL() string {
	if s.ProxyURL != nil {
		return strings.TrimSpace(s.ProxyURL())
	}
	if s.State == nil {
		return ""
	}
	rt := s.State.Runtime()
	if via := strings.TrimSpace(rt.SubFetchProxy); via != "" {
		return via
	}
	if u := rulesets.LocalFetchProxy(s.State, rt); u != nil {
		return u.String()
	}
	return ""
}

func (s *Service) isUpdaterWatcherActive() bool {
	if s.UpdaterWatcherActive != nil {
		return s.UpdaterWatcherActive()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "policygate-updater.path").Run() == nil
}

func parseWatchedPathFromUnit(unitFile string) (string, error) {
	raw, err := os.ReadFile(unitFile)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "PathExists=") {
			p := strings.TrimSpace(strings.TrimPrefix(trimmed, "PathExists="))
			if p != "" {
				return p, nil
			}
		}
	}
	return "", errors.New("缺少 PathExists 配置")
}

// DetectEnv 自动识别二进制 systemd 托管部署还是 Docker 容器部署，并核验守护单元路径与运行状态。
func (s *Service) DetectEnv() EnvInfo {
	liveInfo, liveErr := os.Lstat(s.liveLinkPath())
	modeInfo, modeErr := os.Lstat(s.modeFilePath())
	isSystemdManaged := liveErr == nil && (liveInfo.Mode()&os.ModeSymlink != 0) &&
		modeErr == nil && modeInfo.Mode().IsRegular()

	if isSystemdManaged {
		_, binErr := os.Stat(s.manageBinPath())
		watchedPath, pathErr := parseWatchedPathFromUnit(s.updaterPathUnit())
		if pathErr != nil || binErr != nil {
			return EnvInfo{
				DeploymentKind:   "systemd",
				CanSelfUpdate:    false,
				SelfUpdateReason: "未检测到 policygate-updater.path 守护单元，请先执行一次 policygate-manage upgrade --full 启用在线更新",
			}
		}
		if filepath.Clean(watchedPath) != filepath.Clean(s.requestPath()) {
			return EnvInfo{
				DeploymentKind:   "systemd",
				CanSelfUpdate:    false,
				SelfUpdateReason: "当前数据目录（DATA_DIR）与 policygate-updater.path 监听路径不一致，请统一配置后重试",
			}
		}
		if !s.isUpdaterWatcherActive() {
			return EnvInfo{
				DeploymentKind:   "systemd",
				CanSelfUpdate:    false,
				SelfUpdateReason: "policygate-updater.path 守护单元未启动，请先执行 systemctl enable --now policygate-updater.path",
			}
		}
		return EnvInfo{
			DeploymentKind: "systemd",
			CanSelfUpdate:  true,
		}
	}

	if _, err := os.Stat(s.dockerEnvPath()); err == nil {
		return EnvInfo{
			DeploymentKind:   "docker",
			CanSelfUpdate:    false,
			DockerUpgradeCmd: dockerUpgradeCommand,
		}
	}

	return EnvInfo{
		DeploymentKind:   "docker",
		CanSelfUpdate:    false,
		DockerUpgradeCmd: dockerUpgradeCommand,
	}
}

func (s *Service) ensureUpdaterDir() error {
	dir := s.updaterDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

func (s *Service) loadConfig() Config {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	var cfg Config
	_ = store.ReadJSON(s.State.SecretsDir, "sysupdate_config.json", &cfg)
	return cfg
}

func (s *Service) updateConfig(fn func(*Config) bool) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	var cfg Config
	_ = store.ReadJSON(s.State.SecretsDir, "sysupdate_config.json", &cfg)
	if !fn(&cfg) {
		return nil
	}
	return store.WriteJSON(s.configPath(), cfg)
}

func (s *Service) loadCache() ReleaseCache {
	var cache ReleaseCache
	raw, err := os.ReadFile(s.cachePath())
	if err == nil {
		_ = json.Unmarshal(raw, &cache)
	}
	return cache
}

func (s *Service) saveCache(cache ReleaseCache) error {
	if err := s.ensureUpdaterDir(); err != nil {
		return err
	}
	return store.WriteJSON(s.cachePath(), cache)
}

func (s *Service) readDiskStatus() *TaskStatus {
	raw, err := os.ReadFile(s.statusPath())
	if err != nil {
		return nil
	}
	var st TaskStatus
	if json.Unmarshal(raw, &st) != nil || st.State == "" {
		return nil
	}
	// 如果 running 超过 10 分钟仍未更新，判定为守护任务异常中断，避免界面永久卡在更新中
	if st.State == "running" && st.UpdatedAt != "" {
		if t, e := time.Parse(time.RFC3339, st.UpdatedAt); e == nil && s.now().Sub(t) > 10*time.Minute {
			st.State = "failed"
			st.Progress = 0
			st.Message = "更新任务超时未完成，请检查服务日志"
			if st.Error == "" {
				st.Error = "更新任务超过 10 分钟无响应"
			}
		}
	}
	return &st
}

// reconcileDiskStatus 将已完成的后台升级状态持久化记录为已消费，
// 避免面板重启后重复推送历史通知或把用户已清空的 skipped_version 再次写回。
func (s *Service) reconcileDiskStatus(disk *TaskStatus) {
	if disk == nil || disk.State == "running" || disk.UpdatedAt == "" {
		return
	}
	statusKey := disk.ID + "|" + disk.State + "|" + disk.UpdatedAt

	shouldEmitRollback := false
	shouldEmitAutoSuccess := false
	shouldRefreshKernel := false
	if err := s.updateConfig(func(cfg *Config) bool {
		if cfg.HandledStatusKey == statusKey {
			return false
		}
		cfg.HandledStatusKey = statusKey
		if disk.Action == "upgrade" && disk.State == "failed" && disk.RolledBack && disk.Target != "" {
			cfg.SkippedVersion = disk.Target
			shouldEmitRollback = true
		} else if disk.Action == "upgrade" && disk.State == "succeeded" {
			if cfg.SkippedVersion == disk.Target {
				cfg.SkippedVersion = ""
			}
			if disk.Source == "auto" {
				shouldEmitAutoSuccess = true
			}
		} else if (disk.Action == "kernel_upgrade" || disk.Action == "kernel_rollback") &&
			(disk.State == "succeeded" || disk.RolledBack) {
			shouldRefreshKernel = true
		}
		return true
	}); err != nil {
		// 写盘失败时不得误发可能重复的告警通知，交由下次状态同步或磁盘恢复后处理
		log.Printf("sysupdate: 持久化任务消费状态失败: %v", err)
		return
	}

	if shouldRefreshKernel {
		s.notifyKernelChanged()
	}

	if shouldEmitRollback && s.Alerts != nil {
		s.Alerts.Emit("sysupdate-rollback", notify.Event{
			Event:    "sysupdate_rolled_back",
			Severity: "warning",
			Title:    "系统更新异常已自动回退",
			Message:  fmt.Sprintf("目标版本 %s 健康校验未通过，已自动无损回退至上一版本并跳过自动重试。", disk.Target),
			Details:  api.M{"target": disk.Target, "error": disk.Error},
		}, false)
	}
	if shouldEmitAutoSuccess && s.Alerts != nil {
		s.Alerts.Emit("sysupdate-done", notify.Event{
			Event:    "sysupdate_succeeded",
			Severity: "info",
			Title:    "系统已自动更新完成",
			Message:  fmt.Sprintf("PolicyGate 已于凌晨自动更新至 %s，双服务健康检查通过。", disk.Target),
			Details:  api.M{"target": disk.Target},
		}, false)
	}
}

// clearFinishedInFlightLocked 在持有 s.mu 的前提下将内存态 s.inFlight 与磁盘 status.json 对账：
// 当磁盘上同一任务 ID 已达终态（succeeded/failed 或超时转为 failed）时释放 s.inFlight，
// 避免 stack 模式内核更新/回滚完成后连续操作被陈旧内存态卡死返回 409。
func (s *Service) clearFinishedInFlightLocked(disk *TaskStatus) *TaskStatus {
	if s.inFlight == nil {
		if disk != nil && disk.State != "running" {
			return disk
		}
		return nil
	}
	if s.inFlight.State != "running" {
		s.inFlight = nil
		if disk != nil && disk.State != "running" {
			return disk
		}
		return nil
	}
	if disk != nil && disk.ID == s.inFlight.ID && disk.State != "running" {
		s.inFlight = nil
		return disk
	}
	return nil
}

// claimInFlight 原子完成磁盘终态对账、运行中互斥检查与新任务占位（可选落盘初始状态），
// 并在解锁后消费已结束的历史终态，防止锁内执行配置持久化或告警回调。
func (s *Service) claimInFlight(next *TaskStatus, writeStatus bool, conflictMsg string) (TaskStatus, error) {
	s.mu.Lock()
	disk := s.readDiskStatus()
	toReconcile := s.clearFinishedInFlightLocked(disk)
	if s.inFlight != nil && s.inFlight.State == "running" {
		existing := *s.inFlight
		s.mu.Unlock()
		if toReconcile != nil {
			s.reconcileDiskStatus(toReconcile)
		}
		return existing, errors.New(conflictMsg)
	}
	if disk != nil && disk.State == "running" {
		s.mu.Unlock()
		if toReconcile != nil {
			s.reconcileDiskStatus(toReconcile)
		}
		return *disk, errors.New(conflictMsg)
	}
	if writeStatus {
		if err := s.writeStatusFile(*next); err != nil {
			s.mu.Unlock()
			if toReconcile != nil {
				s.reconcileDiskStatus(toReconcile)
			}
			return TaskStatus{}, err
		}
	}
	cp := *next
	s.inFlight = &cp
	s.mu.Unlock()
	if toReconcile != nil {
		s.reconcileDiskStatus(toReconcile)
	}
	return cp, nil
}

func (s *Service) effectiveTask() TaskStatus {
	disk := s.readDiskStatus()
	s.reconcileDiskStatus(disk)

	s.mu.Lock()
	mem := s.inFlight
	s.mu.Unlock()

	// 若内存中有预下载任务正在进行，优先展示内存进度；
	// 一旦已写盘触发 systemd updater（disk.ID == mem.ID），以 disk 进度为准。
	if mem != nil {
		if disk != nil && disk.ID == mem.ID {
			if disk.State != "running" {
				s.mu.Lock()
				if s.inFlight != nil && s.inFlight.ID == disk.ID {
					s.inFlight = nil
				}
				s.mu.Unlock()
			}
			return *disk
		}
		return *mem
	}
	if disk != nil {
		return *disk
	}
	return TaskStatus{State: "idle"}
}

func (s *Service) currentMode() string {
	modeBytes, err := os.ReadFile(s.modeFilePath())
	if err != nil {
		return ""
	}
	curMode := strings.TrimSpace(string(modeBytes))
	if curMode != "stack" && curMode != "aio" {
		return ""
	}
	return curMode
}

// snapshotMetadataFingerprint 扫描快照目录全部常规文件元信息（相对路径、大小、修改时间），
// 用于高效检测任意文件被新增、删除或修改；若存在符号链接或非常规文件则直接判定非法。
func snapshotMetadataFingerprint(dir string) (string, bool) {
	cleanRoot := filepath.Clean(dir)
	var records []string
	err := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == cleanRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink not allowed in backup")
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("non-regular file in backup")
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return err
		}
		records = append(records, fmt.Sprintf("%s|%d|%d", filepath.ToSlash(rel), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil || len(records) == 0 {
		return "", false
	}
	sort.Strings(records)
	h := sha256.Sum256([]byte(strings.Join(records, "\n")))
	return hex.EncodeToString(h[:]), true
}

// verifyBackupManifest 逐文件核验快照目录完整清单：
// 1. manifest.sha256 中每条摘要必须匹配对应常规文件；
// 2. 快照目录内不得存在未登记在 manifest.sha256 中的额外文件或符号链接。
func verifyBackupManifest(dir string) bool {
	manifestPath := filepath.Join(dir, "manifest.sha256")
	raw, err := os.ReadFile(manifestPath)
	if err != nil || len(raw) == 0 || len(raw) > maxSumsDownloadBytes*4 {
		return false
	}
	cleanRoot := filepath.Clean(dir)
	expectedMap := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if len(line) < 67 || !sha256HexRe.MatchString(line[:64]) || line[64] != ' ' {
			return false
		}
		expected := strings.ToLower(line[:64])
		rel := strings.TrimPrefix(line[65:], " ")
		rel = strings.TrimPrefix(rel, "*")
		rel = filepath.ToSlash(filepath.Clean(rel))
		if rel == "" || rel == "." || rel == "manifest.sha256" || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "../") {
			return false
		}
		if _, dup := expectedMap[rel]; dup {
			return false
		}
		expectedMap[rel] = expected
	}
	if sc.Err() != nil || len(expectedMap) == 0 {
		return false
	}

	seen := 0
	walkErr := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == cleanRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink not allowed")
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() {
			return errors.New("non-regular file")
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "manifest.sha256" {
			return nil
		}
		expected, listed := expectedMap[rel]
		if !listed {
			return errors.New("unlisted file in backup")
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		_, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil || closeErr != nil {
			return errors.New("hash read error")
		}
		if hex.EncodeToString(h.Sum(nil)) != expected {
			return errors.New("checksum mismatch")
		}
		seen++
		return nil
	})
	return walkErr == nil && seen == len(expectedMap)
}

// validateBackupSlot 严格校验单个快照目录非符号链接、模式一致且完整 manifest.sha256 校验通过。
func (s *Service) validateBackupSlot(name, curMode string, forceVerify bool) *BackupSlot {
	if !backupDirNameRe.MatchString(name) || curMode == "" {
		return nil
	}
	dir := filepath.Join(s.systemBackupsDir(), name)
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	modeRaw, e1 := os.ReadFile(filepath.Join(dir, "mode"))
	verRaw, e2 := os.ReadFile(filepath.Join(dir, "version"))
	mf, e3 := os.Lstat(filepath.Join(dir, "manifest.sha256"))
	if e1 != nil || e2 != nil || e3 != nil || !mf.Mode().IsRegular() {
		return nil
	}
	if strings.TrimSpace(string(modeRaw)) != curMode {
		return nil
	}
	ver := parseBackupVersion(string(verRaw))
	if ver == "" {
		return nil
	}

	fp, ok := snapshotMetadataFingerprint(dir)
	if !ok {
		return nil
	}
	if !forceVerify {
		s.mu.Lock()
		cached, hit := s.manifestCache[name]
		s.mu.Unlock()
		if hit && cached.fingerprint == fp {
			if !cached.valid {
				return nil
			}
			return &BackupSlot{ID: name, Version: ver, CreatedAt: parseBackupTimestamp(name)}
		}
	}

	valid := verifyBackupManifest(dir)
	s.mu.Lock()
	if s.manifestCache == nil {
		s.manifestCache = map[string]manifestVerdict{}
	}
	s.manifestCache[name] = manifestVerdict{fingerprint: fp, valid: valid}
	s.mu.Unlock()
	if !valid {
		return nil
	}

	return &BackupSlot{
		ID:        name,
		Version:   ver,
		CreatedAt: parseBackupTimestamp(name),
	}
}

// LatestBackup 扫描 /var/lib/policygate/backups 返回最近一个与当前模式匹配且校验完好的原子快照。
func (s *Service) LatestBackup() *BackupSlot {
	curMode := s.currentMode()
	if curMode == "" {
		return nil
	}

	entries, err := os.ReadDir(s.systemBackupsDir())
	if err != nil {
		return nil
	}

	var names []string
	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if backupDirNameRe.MatchString(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return nil
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))

	for _, name := range names {
		if slot := s.validateBackupSlot(name, curMode, false); slot != nil {
			return slot
		}
	}
	return nil
}

func parseBackupVersion(content string) string {
	fallback := ""
	for _, line := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		m := versionLineRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		ver := NormalizeVersion(m[1])
		if strings.Contains(line, "role=panel") {
			return ver
		}
		if fallback == "" {
			fallback = ver
		}
	}
	return fallback
}

func parseBackupTimestamp(dirName string) string {
	// 目录名格式 20261226T063156990452859Z，取前 15 位 UTC 秒级时间 20261226T063156Z
	if len(dirName) < 15 {
		return ""
	}
	t, err := time.Parse("20060102T150405", dirName[:15])
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (s *Service) isTrustedRedirectHost(target *url.URL) bool {
	if target == nil {
		return false
	}
	host := strings.ToLower(target.Hostname())
	// 生产路径仅允许 HTTPS 跳转至官方 GitHub API 与 Release 资产域名
	if target.Scheme == "https" {
		if host == "github.com" || host == "api.github.com" || strings.HasSuffix(host, ".githubusercontent.com") {
			return true
		}
	}
	// 仅在测试注入自定义基址时允许同源跳转
	for _, base := range []string{s.ReleasesAPIURL, s.DownloadBaseURL, s.SingBoxReleasesAPIURL} {
		if base == "" {
			continue
		}
		if bu, err := url.Parse(base); err == nil && strings.EqualFold(bu.Scheme, target.Scheme) && strings.EqualFold(bu.Host, target.Host) {
			return true
		}
	}
	return false
}

func (s *Service) transientRetryDelay() time.Duration {
	if s.retryDelay > 0 {
		return s.retryDelay
	}
	return defaultTransientRetryDelay
}

func isRetryableHTTPStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout,
		522, // Connection Timed Out (CDN transient)
		524: // A Timeout Occurred (CDN transient)
		return true
	default:
		return false
	}
}

func isRetryableError(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var nonRetry *nonRetryableError
	if errors.As(err, &nonRetry) {
		return false
	}
	var proxyStatusErr *fetchproxy.ProxyStatusError
	if errors.As(err, &proxyStatusErr) {
		return isRetryableHTTPStatus(proxyStatusErr.StatusCode)
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return isRetryableHTTPStatus(statusErr.code)
	}
	return true
}

func shouldFallbackDirect(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var nonRetry *nonRetryableError
	if errors.As(err, &nonRetry) {
		return false
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return isRetryableHTTPStatus(statusErr.code)
	}
	return true
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func doWithTransientRetry[T any](ctx context.Context, delay time.Duration, fn func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	res, err := fn()
	for attempt := 0; err != nil && attempt < maxTransientRetries; attempt++ {
		if !isRetryableError(ctx, err) {
			return zero, err
		}
		if !sleepContext(ctx, delay) {
			return zero, ctx.Err()
		}
		res, err = fn()
	}
	if err != nil {
		return zero, err
	}
	return res, nil
}

type nonRetryableWriter struct {
	w io.Writer
}

func (w nonRetryableWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil {
		return n, &nonRetryableError{err: err}
	}
	return n, nil
}

func (s *Service) httpClient(via string, timeout time.Duration) *http.Client {
	respHeaderTimeout := 30 * time.Second
	if timeout > 0 && timeout < respHeaderTimeout {
		respHeaderTimeout = timeout
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return fetchproxy.Dial(ctx, addr, via)
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, viaReqs []*http.Request) error {
			if len(viaReqs) >= 5 {
				return &nonRetryableError{err: errors.New("上游重定向次数过多")}
			}
			if !s.isTrustedRedirectHost(req.URL) {
				return &nonRetryableError{err: errors.New("已拦截重定向至非受信任的下载源")}
			}
			return nil
		},
	}
}

func (s *Service) fetchReleasesWithFallback(ctx context.Context) ([]ReleaseInfo, error) {
	ua := "PolicyGate/" + s.currentVersion()
	via := s.proxyURL()
	if via != "" {
		list, err := doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]ReleaseInfo, error) {
			return FetchStableReleases(ctx, s.httpClient(via, 20*time.Second), s.releasesAPIURL(), ua)
		})
		if err == nil {
			return list, nil
		}
		if !shouldFallbackDirect(ctx, err) {
			return nil, err
		}
		// 代理临时不可用或拒绝转发时静默回退直连再试一次
		directList, directErr := FetchStableReleases(ctx, s.httpClient("", 15*time.Second), s.releasesAPIURL(), ua)
		if directErr == nil {
			return directList, nil
		}
		return nil, err
	}
	return doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]ReleaseInfo, error) {
		return FetchStableReleases(ctx, s.httpClient("", 20*time.Second), s.releasesAPIURL(), ua)
	})
}

// CheckNow 立即联网拉取上游 Releases、更新本地缓存并返回最新视图。
// 若已有检查正在进行，后到调用者会等待同一次 checkCall 完成并读取其独立错误，避免跨请求状态覆写。
func (s *Service) CheckNow(ctx context.Context) (api.M, error) {
	s.mu.Lock()
	if call := s.inFlightCheck; call != nil {
		s.mu.Unlock()
		select {
		case <-call.done:
			return s.View(), call.err
		case <-ctx.Done():
			return s.View(), ctx.Err()
		}
	}
	call := &checkCall{done: make(chan struct{})}
	s.inFlightCheck = call
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.inFlightCheck == call {
			s.inFlightCheck = nil
		}
		s.mu.Unlock()
		close(call.done)
	}()

	releases, err := s.fetchReleasesWithFallback(ctx)
	cache := s.loadCache()
	nowStr := s.now().UTC().Format(time.RFC3339)

	if err != nil {
		call.err = err
		cache.LastAttemptAt = nowStr
		cache.LastError = err.Error()
		_ = s.saveCache(cache)
		return s.View(), err
	}

	var latest *ReleaseInfo
	for i := range releases {
		if latest == nil || CompareSemver(releases[i].Version, latest.Version) > 0 {
			r := releases[i]
			latest = &r
		}
	}

	cache.CheckedAt = nowStr
	cache.LastAttemptAt = nowStr
	cache.Latest = latest
	cache.Releases = releases
	cache.LastError = ""
	_ = s.saveCache(cache)

	return s.View(), nil
}

// View 构造返回给前端的精简完整状态（包含升级前/升级后对应的更新日志）。
func (s *Service) View() api.M {
	env := s.DetectEnv()
	cfg := s.loadConfig()
	cache := s.loadCache()
	task := s.effectiveTask()
	curVer := s.currentVersion()

	latestVer := ""
	latestTag := ""
	hasUpdate := false
	if cache.Latest != nil {
		latestVer = cache.Latest.Version
		latestTag = cache.Latest.Tag
		if ParseSemver(curVer).Valid && CompareSemver(latestVer, curVer) > 0 {
			hasUpdate = true
		}
	}

	// 决定展示哪个版本的更新日志：
	// - 有新版本或正在更新时：展示待升级目标版本（latest）的日志；
	// - 已是最新时：优先展示当前版本（curVer）对应的 Release 日志（含去掉预发布后缀匹配），兜底展示 latest 日志。
	var displayRel *ReleaseInfo
	if (hasUpdate || task.State == "running") && cache.Latest != nil {
		displayRel = cache.Latest
	} else {
		displayRel = findReleaseForVersion(cache.Releases, curVer)
		if displayRel == nil {
			displayRel = cache.Latest
		}
	}

	var notesRel api.M
	if displayRel != nil {
		notesRel = api.M{
			"tag":          displayRel.Tag,
			"version":      displayRel.Version,
			"published_at": displayRel.PublishedAt,
			"body":         displayRel.Body,
		}
	}

	var backupInfo any
	if env.DeploymentKind == "systemd" {
		if slot := s.LatestBackup(); slot != nil {
			backupInfo = slot
		}
	}

	res := api.M{
		"current_version":    curVer,
		"arch":               runtime.GOOS + "/" + s.arch(),
		"deployment_kind":    env.DeploymentKind,
		"can_self_update":    env.CanSelfUpdate,
		"self_update_reason": env.SelfUpdateReason,
		"docker_upgrade_cmd": env.DockerUpgradeCmd,
		"latest_version":     latestVer,
		"latest_tag":         latestTag,
		"has_update":         hasUpdate,
		"checked_at":         cache.CheckedAt,
		"check_error":        cache.LastError,
		"release_notes":      notesRel,
		"auto_update":        cfg.AutoUpdate,
		"auto_update_hour":   autoUpdateLocalHour,
		"skipped_version":    cfg.SkippedVersion,
		"task":               task,
		"previous_backup":    backupInfo,
		"kernel":             s.KernelView(),
	}
	return res
}

func findReleaseForVersion(releases []ReleaseInfo, currentVer string) *ReleaseInfo {
	cur := NormalizeVersion(currentVer)
	if cur == "" {
		return nil
	}
	// 先精确匹配，再按主次补丁号（去掉 -socks5.2 等自编译后缀）匹配
	for i := range releases {
		if releases[i].Version == cur {
			r := releases[i]
			return &r
		}
	}
	sv := ParseSemver(cur)
	if !sv.Valid {
		return nil
	}
	base := fmt.Sprintf("%d.%d.%d", sv.Major, sv.Minor, sv.Patch)
	for i := range releases {
		if releases[i].Version == base {
			r := releases[i]
			return &r
		}
	}
	return nil
}

// UpdateSettings 保存极简自动更新开关。
func (s *Service) UpdateSettings(autoUpdate bool) (api.M, error) {
	if err := s.updateConfig(func(cfg *Config) bool {
		cfg.AutoUpdate = autoUpdate
		// 用户手动重新开启自动更新时，允许重试之前跳过的故障版本
		if autoUpdate {
			cfg.SkippedVersion = ""
		}
		return true
	}); err != nil {
		return nil, err
	}
	return s.View(), nil
}

// StartUpgrade 异步执行预备份、经 fetchproxy 下载与 SHA256 校验，并触发独立 systemd 更新单元。
func (s *Service) StartUpgrade(targetTag, source string) (TaskStatus, error) {
	env := s.DetectEnv()
	if !env.CanSelfUpdate {
		if env.SelfUpdateReason != "" {
			return TaskStatus{}, errors.New(env.SelfUpdateReason)
		}
		return TaskStatus{}, errors.New("当前部署方式不支持面板内在线升级")
	}
	if source != "auto" {
		source = "manual"
	}

	cache := s.loadCache()
	if cache.Latest == nil {
		return TaskStatus{}, errors.New("尚未获取到可用的目标版本，请先点击检查更新")
	}

	tag := EnsureVTag(targetTag)
	if tag == "" {
		tag = cache.Latest.Tag
	}
	if !IsStableTag(tag) {
		return TaskStatus{}, fmt.Errorf("%w: 仅允许升级至官方正式稳定版本", ErrInvalidRequest)
	}
	if tag != cache.Latest.Tag {
		return TaskStatus{}, fmt.Errorf("%w: 目标版本 %s 与当前最新稳定版 %s 不一致，请先重新检查更新", ErrInvalidRequest, tag, cache.Latest.Tag)
	}
	if curVer := s.currentVersion(); ParseSemver(curVer).Valid && CompareSemver(tag, curVer) <= 0 {
		return TaskStatus{}, fmt.Errorf("%w: 当前版本 v%s 已不低于目标版本 %s，无需重复升级", ErrInvalidRequest, curVer, tag)
	}

	reqID := randomReqID()
	initial := &TaskStatus{
		ID:        reqID,
		Action:    "upgrade",
		State:     "running",
		Target:    tag,
		Progress:  12,
		Message:   "正在准备更新并自动备份策略配置...",
		Source:    source,
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}

	// 在同一把锁下原子对账磁盘终态并校验运行中状态，杜绝陈旧内存态卡死与并发重入
	claimed, err := s.claimInFlight(initial, false, "当前已有系统更新任务正在进行，请稍候")
	if err != nil {
		return claimed, err
	}

	go s.runUpgradePipeline(reqID, tag, source)
	return claimed, nil
}

func (s *Service) setInFlight(id, action, state, target string, progress int, msg, source, errText string) {
	st := &TaskStatus{
		ID:        id,
		Action:    action,
		State:     state,
		Target:    target,
		Progress:  progress,
		Message:   msg,
		Source:    source,
		Error:     errText,
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	if s.inFlight != nil && s.inFlight.ID == id {
		s.inFlight = st
	}
	s.mu.Unlock()
	if state == "failed" {
		_ = s.writeStatusFile(*st)
		s.mu.Lock()
		if s.inFlight != nil && s.inFlight.ID == id {
			s.inFlight = nil
		}
		s.mu.Unlock()
	}
}

func (s *Service) writeStatusFile(st TaskStatus) error {
	if err := s.ensureUpdaterDir(); err != nil {
		return err
	}
	return store.WriteJSON(s.statusPath(), st)
}

func (s *Service) runUpgradePipeline(reqID, tag, source string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	// 步骤 1：升级前自动创建轻量配置备份（不含敏感凭据，滚动保留最近 5 份）
	s.savePreUpgradeConfigBackup(tag)

	// 步骤 2：通过面板自身的 fetchproxy 下载 SHA256SUMS 与发行压缩包并校验摘要
	s.setInFlight(reqID, "upgrade", "running", tag, 22, "正在下载更新包并校验 SHA256...", source, "")
	pkgFile, err := s.downloadAndVerifyPackage(ctx, reqID, tag)
	if err != nil {
		log.Printf("sysupdate: 下载更新包 %s 失败: %v", tag, err)
		s.setInFlight(reqID, "upgrade", "failed", tag, 0, "下载或校验更新包失败", source, err.Error())
		return
	}

	// 步骤 3：写入 status.json 初始接力状态，再原子写入 request.env 触发独立的 policygate-updater.path
	handoff := TaskStatus{
		ID:        reqID,
		Action:    "upgrade",
		State:     "running",
		Target:    tag,
		Progress:  40,
		Message:   "更新包校验通过，正在交由独立守护进程原子切换版本...",
		Source:    source,
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}
	_ = s.writeStatusFile(handoff)
	s.setInFlight(reqID, "upgrade", "running", tag, 40, handoff.Message, source, "")

	reqBody := fmt.Sprintf("ID=%s\nACTION=upgrade\nVERSION=%s\nPACKAGE_DIR=%s\nPACKAGE_FILE=%s\nSOURCE=%s\n",
		reqID, tag, reqID, pkgFile, source)
	if err := s.writeRequestAtomically(reqBody); err != nil {
		_ = os.RemoveAll(filepath.Join(s.updaterDir(), "downloads", reqID))
		s.setInFlight(reqID, "upgrade", "failed", tag, 0, "触发系统更新守护单元失败", source, err.Error())
		return
	}
}

// StartRollback 触发无损回退到上一有效快照槽位。
func (s *Service) StartRollback(snapshotID string) (TaskStatus, error) {
	env := s.DetectEnv()
	if !env.CanSelfUpdate {
		return TaskStatus{}, errors.New("当前部署方式不支持面板内版本回退")
	}

	curMode := s.currentMode()
	var slot *BackupSlot
	targetSnap := strings.TrimSpace(snapshotID)
	if targetSnap == "" {
		slot = s.LatestBackup()
		if slot == nil {
			return TaskStatus{}, errors.New("未找到可用的历史版本快照")
		}
		targetSnap = slot.ID
	}
	if !backupDirNameRe.MatchString(targetSnap) {
		return TaskStatus{}, fmt.Errorf("%w: 快照标识格式不合法", ErrInvalidRequest)
	}
	// 执行回退前绕过缓存强制实时全量校验 manifest.sha256
	slot = s.validateBackupSlot(targetSnap, curMode, true)
	if slot == nil {
		return TaskStatus{}, fmt.Errorf("%w: 目标历史快照不存在、模式不匹配或文件完整性校验失败", ErrInvalidRequest)
	}

	reqID := randomReqID()
	st := TaskStatus{
		ID:        reqID,
		Action:    "rollback",
		State:     "running",
		Target:    EnsureVTag(slot.Version),
		Progress:  35,
		Message:   "正在交由守护进程原子回退至上一版本...",
		Source:    "manual",
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}

	// 与 StartUpgrade 共享互斥锁并先与磁盘终态对账，保证升级与回退绝不同时触发
	if existing, err := s.claimInFlight(&st, true, "当前已有更新或回退任务正在进行，请稍候"); err != nil {
		return existing, err
	}

	reqBody := fmt.Sprintf("ID=%s\nACTION=rollback\nSNAPSHOT=%s\nSOURCE=manual\n", reqID, targetSnap)
	if err := s.writeRequestAtomically(reqBody); err != nil {
		st.State = "failed"
		st.Progress = 0
		st.Message = "触发版本回退失败"
		st.Error = err.Error()
		_ = s.writeStatusFile(st)
		s.mu.Lock()
		if s.inFlight != nil && s.inFlight.ID == reqID {
			s.inFlight = nil
		}
		s.mu.Unlock()
		return st, err
	}
	return st, nil
}

func (s *Service) writeRequestAtomically(content string) error {
	if err := s.ensureUpdaterDir(); err != nil {
		return err
	}
	return store.AtomicWrite(s.requestPath(), []byte(content))
}

func (s *Service) savePreUpgradeConfigBackup(tag string) {
	if s.ExportBackup == nil {
		return
	}
	raw, err := s.ExportBackup(false)
	if err != nil || len(raw) == 0 {
		return
	}
	dir := filepath.Join(s.updaterDir(), "config-backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	name := fmt.Sprintf("%s-before-%s.json", s.now().UTC().Format("20060102T150405Z"), NormalizeVersion(tag))
	_ = store.AtomicWrite(filepath.Join(dir, name), raw)

	// 滚动保留最近 maxConfigBackupsKept 份轻量配置快照
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= maxConfigBackupsKept {
		return
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for len(files) > maxConfigBackupsKept {
		_ = os.Remove(filepath.Join(dir, files[0]))
		files = files[1:]
	}
}

func (s *Service) downloadAndVerifyPackage(ctx context.Context, reqID, tag string) (string, error) {
	arch := s.arch()
	if arch != "amd64" && arch != "arm64" {
		return "", fmt.Errorf("不支持的系统架构 %s", arch)
	}
	pkgName := fmt.Sprintf("policygate-%s-linux-%s.tar.gz", tag, arch)
	base := s.downloadBaseURL() + "/" + tag
	sumsURL := base + "/SHA256SUMS"
	pkgURL := base + "/" + pkgName

	dlDir := filepath.Join(s.updaterDir(), "downloads", reqID)
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		return "", err
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(dlDir)
		}
	}()

	sumsBytes, err := s.downloadBytesWithFallback(ctx, sumsURL, maxSumsDownloadBytes)
	if err != nil {
		return "", fmt.Errorf("下载 SHA256SUMS 失败: %w", err)
	}
	expectedHash, err := parseSHA256ForFile(string(sumsBytes), pkgName)
	if err != nil {
		return "", err
	}
	if err := store.AtomicWrite(filepath.Join(dlDir, "SHA256SUMS"), sumsBytes); err != nil {
		return "", err
	}

	pkgPath := filepath.Join(dlDir, pkgName)
	gotHash, err := s.downloadFileWithFallback(ctx, pkgURL, pkgPath, maxArchiveDownloadBytes)
	if err != nil {
		return "", fmt.Errorf("下载更新包失败: %w", err)
	}
	if !strings.EqualFold(gotHash, expectedHash) {
		return "", errors.New("更新包 SHA256 校验不一致，已拒绝安装")
	}

	cleanupOnErr = false
	return pkgName, nil
}

func (s *Service) downloadBytesWithFallback(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	do := func(via string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, &nonRetryableError{err: err}
		}
		req.Header.Set("User-Agent", "PolicyGate/"+s.currentVersion())
		resp, err := s.httpClient(via, 45*time.Second).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, &httpStatusError{code: resp.StatusCode, msg: fmt.Sprintf("HTTP %d", resp.StatusCode)}
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, &nonRetryableError{err: errors.New("校验文件超出大小限制")}
		}
		return data, nil
	}
	via := s.proxyURL()
	if via != "" {
		data, err := doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]byte, error) {
			return do(via)
		})
		if err == nil {
			return data, nil
		}
		if !shouldFallbackDirect(ctx, err) {
			return nil, err
		}
		if direct, directErr := do(""); directErr == nil {
			return direct, nil
		}
		return nil, err
	}
	return doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]byte, error) {
		return do("")
	})
}

func (s *Service) downloadFileWithFallback(ctx context.Context, rawURL, dstPath string, limit int64) (string, error) {
	do := func(via string) (string, error) {
		_ = os.Remove(dstPath)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return "", &nonRetryableError{err: err}
		}
		req.Header.Set("User-Agent", "PolicyGate/"+s.currentVersion())
		resp, err := s.httpClient(via, 4*time.Minute).Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return "", &httpStatusError{code: resp.StatusCode, msg: fmt.Sprintf("HTTP %d", resp.StatusCode)}
		}
		f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return "", &nonRetryableError{err: err}
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(nonRetryableWriter{w: f}, h), io.LimitReader(resp.Body, limit+1))
		closeErr := f.Close()
		if copyErr != nil {
			_ = os.Remove(dstPath)
			return "", copyErr
		}
		if closeErr != nil {
			_ = os.Remove(dstPath)
			return "", &nonRetryableError{err: closeErr}
		}
		if n > limit {
			_ = os.Remove(dstPath)
			return "", &nonRetryableError{err: errors.New("更新包超出大小限制")}
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	via := s.proxyURL()
	if via != "" {
		sum, err := doWithTransientRetry(ctx, s.transientRetryDelay(), func() (string, error) {
			return do(via)
		})
		if err == nil {
			return sum, nil
		}
		if !shouldFallbackDirect(ctx, err) {
			return "", err
		}
		if direct, directErr := do(""); directErr == nil {
			return direct, nil
		}
		return "", err
	}
	return doWithTransientRetry(ctx, s.transientRetryDelay(), func() (string, error) {
		return do("")
	})
}

func parseSHA256ForFile(content, fileName string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == fileName && sha256HexRe.MatchString(fields[0]) {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS 中未找到目标文件 %s 的校验摘要", fileName)
}

// RunTick 由后台定时器每 10 分钟调用一次：
// 1. 每 12 小时自动刷新一次 Release 缓存；
// 2. 每天本地时间凌晨 04:00（仅执行一次/日）检查并按护栏自动更新同主版本稳定版。
func (s *Service) RunTick(ctx context.Context) {
	// 先消费可能已结束的后台升级状态，确保告警与跳过版本及时落盘
	_ = s.effectiveTask()

	now := s.now()
	cache := s.loadCache()
	lastAttempt := cache.LastAttemptAt
	if lastAttempt == "" {
		lastAttempt = cache.CheckedAt
	}
	needCheck := lastAttempt == ""
	if !needCheck {
		if t, err := time.Parse(time.RFC3339, lastAttempt); err != nil || now.Sub(t) >= autoCheckInterval {
			needCheck = true
		}
	}

	env := s.DetectEnv()
	cfg := s.loadConfig()
	today := now.Format("2006-01-02")
	isAutoWindow := env.CanSelfUpdate && cfg.AutoUpdate && now.Hour() == autoUpdateLocalHour && cfg.LastAutoDate != today

	if needCheck || isAutoWindow {
		if _, err := s.CheckNow(ctx); err != nil {
			log.Printf("sysupdate: 后台检查更新失败: %v", err)
			return
		}
	}

	// 按 12 小时节律刷新 sing-box 内核版本缓存；内核升级始终仅人工触发，绝不无人值守自动替换。
	s.refreshKernelCacheIfDue(ctx, now)

	if !isAutoWindow {
		return
	}

	// 记录当日已触发过凌晨自动更新窗口检查，避免一小时内重复尝试
	_ = s.updateConfig(func(c *Config) bool {
		c.LastAutoDate = today
		return true
	})
	cfg = s.loadConfig()

	cache = s.loadCache()
	if cache.Latest == nil {
		return
	}
	curVer := s.currentVersion()
	targetVer := cache.Latest.Version
	targetTag := cache.Latest.Tag

	// 护栏 1：仅同主版本且严格大于当前版本（跨主版本需手动确认；dev 开发版不自动更新）
	if !IsSameMajor(curVer, targetVer) || CompareSemver(targetVer, curVer) <= 0 {
		return
	}
	// 护栏 2：如果该版本此前升级异常回滚过（配置已记录或磁盘 status.json 仍有未消费回滚记录），直接跳过
	if cfg.SkippedVersion != "" && EnsureVTag(cfg.SkippedVersion) == targetTag {
		log.Printf("sysupdate: 跳过曾升级回退的故障版本 %s", targetTag)
		return
	}
	if disk := s.readDiskStatus(); disk != nil && disk.Action == "upgrade" && disk.State == "failed" && disk.RolledBack && EnsureVTag(disk.Target) == targetTag {
		if cfg.HandledStatusKey != disk.ID+"|"+disk.State+"|"+disk.UpdatedAt {
			log.Printf("sysupdate: 磁盘状态显示 %s 曾触发回退且状态尚未落盘，跳过自动重试", targetTag)
			return
		}
	}

	log.Printf("sysupdate: 凌晨 04:00 自动更新窗口触发，准备从 v%s 升级至 %s", curVer, targetTag)
	if _, err := s.StartUpgrade(targetTag, "auto"); err != nil {
		log.Printf("sysupdate: 自动更新未能启动: %v", err)
	}
}

func randomReqID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "upd-" + hex.EncodeToString(b[:])
}
