package sysupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/store"
)

const (
	defaultKernelDir               = "/opt/policygate/kernel"
	defaultSingBoxReleasesAPIURL   = "https://api.github.com/repos/SagerNet/sing-box/releases"
	defaultBootstrapConfigPath     = "/opt/policygate/current/etc/bootstrap-config.json"
	defaultGatewayConfigPath       = "/var/lib/policygate-gateway/config.json"
	updaterKernelCapabilityToken   = "kernel_v1"
	maxKernelLatestReleaseAPIBytes = 4 << 20   // 4 MiB 单条 /releases/latest 响应上限（可容纳 160+ 多架构资产）
	maxKernelReleasePageBytes      = 12 << 20  // 12 MiB 小页翻页响应上限（per_page=5）
	kernelReleasesPerPage          = 5         // 翻页回退时每页条数，避免单页超过预算
	maxKernelReleasePages          = 6         // 翻页回退最大页数（覆盖最近 30 个 Release）
	maxKernelArchiveDownloadBytes  = 80 << 20  // 80 MiB 归档大小上限
	maxKernelBinaryBytes           = 128 << 20 // 128 MiB 解压后单文件上限，防止压缩炸弹
	minKernelFreeSpaceBytes        = 300 << 20 // 300 MiB 最小可用磁盘空间要求
	maxKernelSlotsRetained         = 5
)

var (
	requiredSingBoxBuildTags = []string{
		"with_clash_api",
		"with_gvisor",
		"with_utls",
		"with_quic",
		"with_wireguard",
		"with_dhcp",
		"with_acme",
	}
	assetDigestRe   = regexp.MustCompile(`^sha256:([0-9a-fA-F]{64})$`)
	kernelSlotDirRe = regexp.MustCompile(`^v([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?)$`)
)

// KernelReleaseInfo 描述上游 SagerNet/sing-box 的单条正式稳定版 Release 及其静态 musl 资产。
type KernelReleaseInfo struct {
	Tag          string            `json:"tag"`
	Version      string            `json:"version"`
	PublishedAt  string            `json:"published_at"`
	Body         string            `json:"body"`
	AssetName    string            `json:"asset_name,omitempty"`
	AssetURL     string            `json:"asset_url,omitempty"`
	AssetDigest  string            `json:"asset_digest,omitempty"`
	AssetDigests map[string]string `json:"asset_digests,omitempty"`
	AssetSize    int64             `json:"asset_size,omitempty"`
}

// KernelReleaseCache 持久化保存在 <DataDir>/updater/kernel_release_cache.json。
type KernelReleaseCache struct {
	CheckedAt     string             `json:"checked_at"`
	LastAttemptAt string             `json:"last_attempt_at,omitempty"`
	Latest        *KernelReleaseInfo `json:"latest,omitempty"`
	LastError     string             `json:"last_error,omitempty"`
}

// KernelSlotMeta 对应 /opt/policygate/kernel/v<ver>/meta.json。
type KernelSlotMeta struct {
	Version     string   `json:"version"`
	SHA256      string   `json:"sha256"`
	InstalledAt string   `json:"installed_at"`
	LastUsedAt  string   `json:"last_used_at"`
	Tags        []string `json:"tags,omitempty"`
}

// KernelSlot 描述单个已保留的 sing-box 历史槽位，供前端展示与任选回滚。
type KernelSlot struct {
	Version      string   `json:"version"`
	Active       bool     `json:"active"`
	InstalledAt  string   `json:"installed_at"`
	LastUsedAt   string   `json:"last_used_at"`
	SHA256Prefix string   `json:"sha256_prefix"`
	Tags         []string `json:"tags,omitempty"`
}

// KernelEnvInfo 描述当前部署环境对 sing-box 内核原地更新的权限边界。
type KernelEnvInfo struct {
	CanUpdate       bool
	ReadonlyReason  string
	UpgradeCmd      string
	Enabled         bool
	Mode            string // native_systemd | docker | remote_gateway | disabled | unsupported
	RuntimeTopology string // stack | aio | docker_stack | docker_aio | remote_gateway | disabled | unsupported
	RestartsPanel   bool
}

type ghKernelAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	Size               int64  `json:"size"`
}

type ghKernelRelease struct {
	TagName     string          `json:"tag_name"`
	PublishedAt string          `json:"published_at"`
	Body        string          `json:"body"`
	Draft       bool            `json:"draft"`
	Prerelease  bool            `json:"prerelease"`
	Assets      []ghKernelAsset `json:"assets"`
}

func (s *Service) kernelDir() string {
	if s.KernelDir != "" {
		return s.KernelDir
	}
	return defaultKernelDir
}

func (s *Service) updaterScriptPath() string {
	if s.UpdaterScriptPath != "" {
		return s.UpdaterScriptPath
	}
	return filepath.Join(s.liveLinkPath(), "scripts", "policygate-updater.sh")
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxKernelBinaryBytes+1))
	if err != nil {
		return "", err
	}
	if n <= 0 || n > maxKernelBinaryBytes {
		return "", errors.New("文件体积超出安全上限")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func checkCurrentOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	wantUID := uint32(0)
	if euid := os.Geteuid(); euid > 0 {
		wantUID = uint32(euid)
	}
	if st.Uid != wantUID {
		return fmt.Errorf("文件属主异常（uid=%d，期望 uid=%d）", st.Uid, wantUID)
	}
	return nil
}

func (s *Service) checkSlotOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	wantUID := uint32(0)
	if s.ExpectedSlotUID != nil {
		wantUID = *s.ExpectedSlotUID
	} else if euid := os.Geteuid(); euid > 0 {
		wantUID = uint32(euid)
	}
	if st.Uid != wantUID {
		return fmt.Errorf("文件属主异常（uid=%d，期望 uid=%d）", st.Uid, wantUID)
	}
	return nil
}

// updaterSupportsKernel 校验当前宿主机已激活的独立更新执行器是否支持 kernel_v1 能力。
// 仅在 --full 安装或升级时随 /opt/policygate/current/scripts/policygate-updater.sh 一同更新；
// 执行 --panel-only 升级后旧执行器无此能力标记，面板将保持内核只读并引导先执行 --full 升级。
func (s *Service) updaterSupportsKernel() bool {
	p := s.updaterScriptPath()
	info, err := os.Lstat(p)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if err := checkCurrentOwner(info); err != nil {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "#"))
		if !strings.HasPrefix(trimmed, "POLICYGATE_UPDATER_CAPABILITIES=") {
			continue
		}
		caps := strings.Trim(strings.TrimPrefix(trimmed, "POLICYGATE_UPDATER_CAPABILITIES="), `"' `)
		for _, tok := range strings.FieldsFunc(caps, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if tok == updaterKernelCapabilityToken {
				return true
			}
		}
	}
	return false
}

func (s *Service) singBoxReleasesAPIURL() string {
	if s.SingBoxReleasesAPIURL != "" {
		return s.SingBoxReleasesAPIURL
	}
	return defaultSingBoxReleasesAPIURL
}

func (s *Service) kernelCachePath() string {
	return filepath.Join(s.updaterDir(), "kernel_release_cache.json")
}

func (s *Service) bootstrapConfigPath() string {
	if s.BootstrapConfigPath != "" {
		return s.BootstrapConfigPath
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_BOOTSTRAP_CONFIG")); v != "" {
		return v
	}
	return defaultBootstrapConfigPath
}

func (s *Service) gatewayConfigPath() string {
	if s.GatewayConfigPath != "" {
		return s.GatewayConfigPath
	}
	if v := strings.TrimSpace(os.Getenv("GATEWAY_CONFIG_PATH")); v != "" {
		return v
	}
	return defaultGatewayConfigPath
}

func (s *Service) isKernelEnabled() bool {
	if s.KernelEnabled != nil {
		return *s.KernelEnabled
	}
	if s.State != nil {
		return s.State.Config.SysUpdateKernelEnabled
	}
	return true
}

func (s *Service) freeSpaceBytes(targetPath string) (uint64, error) {
	if s.FreeSpaceFn != nil {
		return s.FreeSpaceFn(targetPath)
	}
	probe := targetPath
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(probe, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("无法识别文件系统块大小")
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

func (s *Service) checkKernelDiskSpace() error {
	avail, err := s.freeSpaceBytes(s.kernelDir())
	if err != nil {
		return fmt.Errorf("检查内核目录可用磁盘空间失败: %w", err)
	}
	if avail < minKernelFreeSpaceBytes {
		return fmt.Errorf("磁盘可用空间不足（当前约 %d MiB，更新 sing-box 至少需要 300 MiB 可用空间）", avail/(1<<20))
	}
	return nil
}

func (s *Service) notifyKernelChanged() {
	if s.OnKernelChanged != nil {
		s.OnKernelChanged()
		return
	}
	if s.Kernel != nil {
		_ = s.Kernel.InvalidateAndRefresh()
	}
}

// ClassifyUpgradeSpan 计算当前版本到目标版本的语义化升级跨度（patch / minor / major / ""）。
func ClassifyUpgradeSpan(current, target string) string {
	vc, vt := ParseSemver(current), ParseSemver(target)
	if !vc.Valid || !vt.Valid || CompareSemver(target, current) <= 0 {
		return ""
	}
	if vt.Major > vc.Major {
		return "major"
	}
	if vt.Minor > vc.Minor {
		return "minor"
	}
	return "patch"
}

func kernelAssetNameFor(version, arch string) string {
	return fmt.Sprintf("sing-box-%s-linux-%s-musl.tar.gz", NormalizeVersion(version), arch)
}

func parseAssetDigestSHA256(raw string) (string, bool) {
	m := assetDigestRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 2 {
		return "", false
	}
	return strings.ToLower(m[1]), true
}

func (s *Service) isTrustedKernelDownloadURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	// 生产默认：仅允许官方 GitHub SagerNet/sing-box HTTPS 下载地址
	if u.Scheme == "https" && strings.EqualFold(u.Hostname(), "github.com") &&
		strings.HasPrefix(u.Path, "/SagerNet/sing-box/") {
		return true
	}
	// 仅测试注入自定义 SingBoxReleasesAPIURL 时允许同源地址
	if s.SingBoxReleasesAPIURL != "" {
		if bu, err := url.Parse(s.SingBoxReleasesAPIURL); err == nil &&
			strings.EqualFold(bu.Scheme, u.Scheme) && strings.EqualFold(bu.Host, u.Host) {
			return true
		}
	}
	return false
}

func buildKernelLatestURL(apiURL string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil || u.Host == "" {
		return "", false
	}
	trimmed := strings.TrimRight(u.Path, "/")
	if trimmed != "/releases" && !strings.HasSuffix(trimmed, "/releases") {
		return "", false
	}
	u.Path = trimmed + "/latest"
	u.RawQuery = ""
	return u.String(), true
}

func parseKernelRelease(r ghKernelRelease, arch string) (KernelReleaseInfo, bool) {
	if r.Draft || r.Prerelease || !IsStableTag(r.TagName) {
		return KernelReleaseInfo{}, false
	}
	tag := EnsureVTag(r.TagName)
	ver := NormalizeVersion(r.TagName)
	pub := strings.TrimSpace(r.PublishedAt)
	if t, e := time.Parse(time.RFC3339, pub); e == nil {
		pub = t.UTC().Format(time.RFC3339)
	}
	wantAsset := kernelAssetNameFor(ver, arch)
	wantAMD64 := kernelAssetNameFor(ver, "amd64")
	wantARM64 := kernelAssetNameFor(ver, "arm64")
	item := KernelReleaseInfo{
		Tag:         tag,
		Version:     ver,
		PublishedAt: pub,
		Body:        ExtractReleaseMarkdown(r.Body),
	}
	digests := make(map[string]string, 2)
	for _, a := range r.Assets {
		digest := strings.TrimSpace(a.Digest)
		if a.Name == wantAMD64 && digest != "" {
			digests["amd64"] = digest
		}
		if a.Name == wantARM64 && digest != "" {
			digests["arm64"] = digest
		}
		if a.Name == wantAsset {
			item.AssetName = a.Name
			item.AssetURL = strings.TrimSpace(a.BrowserDownloadURL)
			item.AssetDigest = digest
			item.AssetSize = a.Size
		}
	}
	if len(digests) > 0 {
		item.AssetDigests = digests
	}
	return item, true
}

func (s *Service) isKernelReleaseAssetReady(item KernelReleaseInfo, arch string) bool {
	_, digestOK := parseAssetDigestSHA256(item.AssetDigest)
	return item.AssetName == kernelAssetNameFor(item.Version, arch) &&
		digestOK && s.isTrustedKernelDownloadURL(item.AssetURL)
}

// FetchSingBoxStableReleases 获取 SagerNet/sing-box 最新正式稳定版 Release：
//  1. 优先直查 /releases/latest（单条响应上限 4 MiB，可轻松容纳 160+ 多架构资产），
//     校验非 draft/prerelease、合法正式版本及目标架构静态 musl 资产与 SHA256 digest；
//  2. 若 /releases/latest 不可用或尚不满足要求，再以小页（per_page=5，单页上限 12 MiB，最多 6 页）
//     有界翻页回退，找到首个合格正式稳定版即止。
func (s *Service) FetchSingBoxStableReleases(ctx context.Context, client *http.Client, apiURL, arch, userAgent string) ([]KernelReleaseInfo, error) {
	if strings.TrimSpace(apiURL) == "" {
		apiURL = defaultSingBoxReleasesAPIURL
	}
	if userAgent == "" {
		userAgent = "PolicyGate"
	}
	if arch != "amd64" && arch != "arm64" {
		return nil, &nonRetryableError{err: fmt.Errorf("不支持的系统架构 %s", arch)}
	}

	var bestQualified *KernelReleaseInfo
	var bestAny *KernelReleaseInfo
	updateBest := func(item KernelReleaseInfo) {
		if bestAny == nil || CompareSemver(item.Version, bestAny.Version) > 0 {
			cp := item
			bestAny = &cp
		}
		if s.isKernelReleaseAssetReady(item, arch) {
			if bestQualified == nil || CompareSemver(item.Version, bestQualified.Version) > 0 {
				cp := item
				bestQualified = &cp
			}
		}
	}

	// Step 1: 优先直查 /releases/latest，避免拉取 30 条含 160+ 资产的超大列表
	if latestURL, ok := buildKernelLatestURL(apiURL); ok {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
		if err != nil {
			return nil, &nonRetryableError{err: err}
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", userAgent)

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		code := resp.StatusCode
		if code == http.StatusForbidden || code == http.StatusTooManyRequests {
			resp.Body.Close()
			return nil, &httpStatusError{code: code, msg: "GitHub API 请求频率受限，请稍后再试"}
		}
		if code == http.StatusOK {
			raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKernelLatestReleaseAPIBytes+1))
			resp.Body.Close()
			if err != nil {
				return nil, err
			}
			if len(raw) > maxKernelLatestReleaseAPIBytes {
				return nil, &nonRetryableError{err: errors.New("上游 sing-box 最新版本响应超出限制")}
			}
			trimmed := bytes.TrimSpace(raw)
			// 仅当返回有效 JSON 对象时按单条解析；若上游/测试桩返回空或数组则回退至小页列表接口
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var single ghKernelRelease
				if err := json.Unmarshal(trimmed, &single); err != nil {
					return nil, &nonRetryableError{err: fmt.Errorf("解析 sing-box 最新版本响应失败: %w", err)}
				}
				if item, ok := parseKernelRelease(single, arch); ok {
					updateBest(item)
					if bestQualified != nil {
						return []KernelReleaseInfo{*bestQualified}, nil
					}
				}
			}
		} else {
			resp.Body.Close()
			if code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
				return nil, &httpStatusError{code: code, msg: fmt.Sprintf("检查 sing-box 内核更新失败（上游返回 HTTP %d）", code)}
			}
		}
	}

	// Step 2: 小页有界翻页回退（per_page=5，最多 6 页，单页响应上限 12 MiB）
	seen := map[string]bool{}
	for page := 1; page <= maxKernelReleasePages; page++ {
		pageURL, err := buildReleasePageURL(apiURL, page, kernelReleasesPerPage)
		if err != nil {
			return nil, &nonRetryableError{err: err}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, &nonRetryableError{err: err}
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("User-Agent", userAgent)

		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
			code := resp.StatusCode
			resp.Body.Close()
			return nil, &httpStatusError{code: code, msg: "GitHub API 请求频率受限，请稍后再试"}
		}
		if resp.StatusCode != http.StatusOK {
			code := resp.StatusCode
			resp.Body.Close()
			return nil, &httpStatusError{code: code, msg: fmt.Sprintf("检查 sing-box 内核更新失败（上游返回 HTTP %d）", code)}
		}

		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxKernelReleasePageBytes+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if len(raw) > maxKernelReleasePageBytes {
			return nil, &nonRetryableError{err: errors.New("上游 sing-box 更新清单响应超出限制")}
		}

		var list []ghKernelRelease
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, &nonRetryableError{err: fmt.Errorf("解析 sing-box 更新清单失败: %w", err)}
		}
		if len(list) == 0 {
			break
		}

		for _, r := range list {
			item, ok := parseKernelRelease(r, arch)
			if !ok || seen[item.Tag] {
				continue
			}
			seen[item.Tag] = true
			updateBest(item)
		}

		perPage := kernelReleasesPerPage
		if u, e := url.Parse(pageURL); e == nil {
			if n, e2 := strconv.Atoi(u.Query().Get("per_page")); e2 == nil && n > 0 {
				perPage = n
			}
		}
		if bestQualified != nil || len(list) < perPage {
			break
		}
	}

	if bestQualified != nil {
		return []KernelReleaseInfo{*bestQualified}, nil
	}
	if bestAny != nil {
		return []KernelReleaseInfo{*bestAny}, nil
	}
	return []KernelReleaseInfo{}, nil
}

func (s *Service) fetchKernelReleasesWithFallback(ctx context.Context) ([]KernelReleaseInfo, error) {
	ua := "PolicyGate/" + s.currentVersion()
	arch := s.arch()
	apiURL := s.singBoxReleasesAPIURL()
	via := s.proxyURL()
	if via != "" {
		list, err := doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]KernelReleaseInfo, error) {
			return s.FetchSingBoxStableReleases(ctx, s.httpClient(via, 20*time.Second), apiURL, arch, ua)
		})
		if err == nil {
			return list, nil
		}
		if !shouldFallbackDirect(ctx, err) {
			return nil, err
		}
		directList, directErr := s.FetchSingBoxStableReleases(ctx, s.httpClient("", 15*time.Second), apiURL, arch, ua)
		if directErr == nil {
			return directList, nil
		}
		return nil, err
	}
	return doWithTransientRetry(ctx, s.transientRetryDelay(), func() ([]KernelReleaseInfo, error) {
		return s.FetchSingBoxStableReleases(ctx, s.httpClient("", 20*time.Second), apiURL, arch, ua)
	})
}

func (s *Service) loadKernelCache() KernelReleaseCache {
	var cache KernelReleaseCache
	raw, err := os.ReadFile(s.kernelCachePath())
	if err == nil {
		_ = json.Unmarshal(raw, &cache)
	}
	return cache
}

func (s *Service) saveKernelCache(cache KernelReleaseCache) error {
	if err := s.ensureUpdaterDir(); err != nil {
		return err
	}
	return store.WriteJSON(s.kernelCachePath(), cache)
}

// CheckKernelNow 立即联网检测 SagerNet/sing-box 最新正式稳定版并刷新缓存。
func (s *Service) CheckKernelNow(ctx context.Context) (api.M, error) {
	if !s.isKernelEnabled() {
		return s.View(), fmt.Errorf("%w: 已通过环境变量 SYSUPDATE_KERNEL_ENABLED=0 禁用在线内核检测与更新", ErrInvalidRequest)
	}

	s.mu.Lock()
	if call := s.inFlightKernelCheck; call != nil {
		s.mu.Unlock()
		select {
		case <-call.done:
			return s.View(), call.err
		case <-ctx.Done():
			return s.View(), ctx.Err()
		}
	}
	call := &checkCall{done: make(chan struct{})}
	s.inFlightKernelCheck = call
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.inFlightKernelCheck == call {
			s.inFlightKernelCheck = nil
		}
		s.mu.Unlock()
		close(call.done)
	}()

	releases, err := s.fetchKernelReleasesWithFallback(ctx)
	cache := s.loadKernelCache()
	nowStr := s.now().UTC().Format(time.RFC3339)

	if err != nil {
		call.err = err
		cache.LastAttemptAt = nowStr
		cache.LastError = err.Error()
		_ = s.saveKernelCache(cache)
		return s.View(), err
	}

	var latest *KernelReleaseInfo
	for i := range releases {
		if latest == nil || CompareSemver(releases[i].Version, latest.Version) > 0 {
			r := releases[i]
			latest = &r
		}
	}

	cache.CheckedAt = nowStr
	cache.LastAttemptAt = nowStr
	cache.Latest = latest
	cache.LastError = ""
	_ = s.saveKernelCache(cache)

	return s.View(), nil
}

func (s *Service) refreshKernelCacheIfDue(ctx context.Context, now time.Time) {
	if !s.isKernelEnabled() {
		return
	}
	cache := s.loadKernelCache()
	lastAttempt := cache.LastAttemptAt
	if lastAttempt == "" {
		lastAttempt = cache.CheckedAt
	}
	if lastAttempt != "" {
		if t, err := time.Parse(time.RFC3339, lastAttempt); err == nil && now.Sub(t) < autoCheckInterval {
			return
		}
	}
	if _, err := s.CheckKernelNow(ctx); err != nil {
		log.Printf("sysupdate: 后台检查 sing-box 内核更新失败: %v", err)
	}
}

func normalizedArchDigests(selfArch, fallbackDigest string, rawDigests map[string]string) map[string]string {
	out := make(map[string]string, 2)
	for _, a := range []string{"amd64", "arm64"} {
		if rawDigests != nil {
			if hexVal, ok := parseAssetDigestSHA256(rawDigests[a]); ok {
				out[a] = hexVal
			}
		}
	}
	if hexVal, ok := parseAssetDigestSHA256(fallbackDigest); ok {
		if selfArch == "amd64" || selfArch == "arm64" {
			if _, exists := out[selfArch]; !exists {
				out[selfArch] = hexVal
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (s *Service) buildDockerStackKernelCmd(targetVer, targetDigest string, assetDigests map[string]string) string {
	ver := NormalizeVersion(targetVer)
	if ver == "" {
		ver = "<X.Y.Z>"
	}
	arch := s.arch()
	digests := normalizedArchDigests(arch, targetDigest, assetDigests)
	sha := digests[arch]
	if sha == "" {
		if fallback, ok := parseAssetDigestSHA256(targetDigest); ok {
			sha = fallback
		} else {
			sha = "<OFFICIAL_ARCHIVE_SHA256>"
		}
	}
	cmd := fmt.Sprintf(
		"docker build --target gateway --build-arg SINGBOX_VERSION=%s --build-arg SINGBOX_SHA256=%s -t policygate-gateway:singbox-%s . && ./scripts/upgrade-gateway.sh --skip-pull --image policygate-gateway:singbox-%s --env-file .env.stack",
		ver, sha, ver, ver,
	)
	otherArch := "arm64"
	if arch == "arm64" {
		otherArch = "amd64"
	}
	if otherSHA := digests[otherArch]; otherSHA != "" {
		cmd += fmt.Sprintf("\n# 若网关宿主机为 %s，将 SINGBOX_SHA256 替换为 %s", otherArch, otherSHA)
	}
	return cmd
}

func (s *Service) buildDockerAIOKernelCmd(targetVer, targetDigest string, assetDigests map[string]string) string {
	ver := NormalizeVersion(targetVer)
	if ver == "" {
		ver = "<X.Y.Z>"
	}
	arch := s.arch()
	digests := normalizedArchDigests(arch, targetDigest, assetDigests)
	sha := digests[arch]
	if sha == "" {
		if fallback, ok := parseAssetDigestSHA256(targetDigest); ok {
			sha = fallback
		} else {
			sha = "<OFFICIAL_ARCHIVE_SHA256>"
		}
	}
	return fmt.Sprintf(
		"docker build --build-arg SINGBOX_VERSION=%s --build-arg SINGBOX_SHA256=%s -t policygate:singbox-%s . && AIO_IMAGE=policygate:singbox-%s docker compose --env-file .env.aio -f docker-compose.aio.yml up -d --no-build",
		ver, sha, ver, ver,
	)
}

func (s *Service) buildRemoteGatewayKernelCmd(targetVer, targetDigest string, assetDigests map[string]string) string {
	ver := NormalizeVersion(targetVer)
	if ver == "" {
		ver = "<X.Y.Z>"
	}
	digests := normalizedArchDigests(s.arch(), targetDigest, assetDigests)
	amd64SHA := digests["amd64"]
	if amd64SHA == "" {
		amd64SHA = "<OFFICIAL_AMD64_SHA256>"
	}
	arm64SHA := digests["arm64"]
	if arm64SHA == "" {
		arm64SHA = "<OFFICIAL_ARM64_SHA256>"
	}
	return strings.Join([]string{
		fmt.Sprintf("# sing-box v%s 官方静态 musl 归档摘要（按目标网关宿主机架构选择）", ver),
		fmt.Sprintf("#   amd64 SINGBOX_SHA256=%s", amd64SHA),
		fmt.Sprintf("#   arm64 SINGBOX_SHA256=%s", arm64SHA),
		fmt.Sprintf("# 原生 systemd 网关：校验归档并解包后执行 sudo policygate-manage kernel-install --file <sing-box-bin> --version %s", ver),
		fmt.Sprintf("# 容器网关：按目标机架构替换 <TARGET_ARCH_SHA256> 后执行 docker build --target gateway --build-arg SINGBOX_VERSION=%s --build-arg SINGBOX_SHA256=<TARGET_ARCH_SHA256> -t policygate-gateway:singbox-%s . 并按原部署方式升级", ver, ver),
	}, "\n")
}

// DetectKernelEnv 判定当前环境是否允许面板原地切换 sing-box 内核。
// Docker 容器与远端分离网关严格保持只读边界，仅提供版本检测与宿主机升级命令指引。
func (s *Service) DetectKernelEnv(latestVer string) KernelEnvInfo {
	return s.DetectKernelEnvWithDigests(latestVer, "", nil)
}

// DetectKernelEnvFor 结合单架构官方资产摘要判定只读指引（兼容旧调用方）。
func (s *Service) DetectKernelEnvFor(latestVer, latestDigest string) KernelEnvInfo {
	return s.DetectKernelEnvWithDigests(latestVer, latestDigest, nil)
}

// DetectKernelEnvWithDigests 结合双架构官方资产摘要按真实部署形态分流：
// 精确区分 remote_gateway、docker_aio、docker_stack 与原生 systemd（stack / aio）。
func (s *Service) DetectKernelEnvWithDigests(latestVer, latestDigest string, assetDigests map[string]string) KernelEnvInfo {
	env := s.DetectEnv()
	enabled := s.isKernelEnabled()

	embedded := false
	var rt config.Runtime
	if s.State != nil {
		embedded = s.State.Config.Embedded
		if s.State.Settings != nil {
			rt = s.State.Runtime()
		} else {
			rt = s.State.Config.Runtime
		}
	}

	isRemoteSplit := rt.DeploymentMode == "client_only" ||
		rt.GatewayDriver == "legacy_ssh" ||
		(rt.GatewayDriver == "native_agent" && strings.TrimSpace(rt.GatewayCtlURL) != "" && strings.TrimSpace(rt.GatewayCtlSocket) == "")
	if isRemoteSplit {
		return KernelEnvInfo{
			CanUpdate:       false,
			ReadonlyReason:  "当前为远端分离、SSH 外部网关或客户端订阅模式，面板对 sing-box 内核保持只读；目标网关可能与面板架构不同，请按目标机架构与部署形态在网关宿主机升级。",
			UpgradeCmd:      s.buildRemoteGatewayKernelCmd(latestVer, latestDigest, assetDigests),
			Enabled:         enabled,
			Mode:            "remote_gateway",
			RuntimeTopology: "remote_gateway",
			RestartsPanel:   false,
		}
	}

	if env.DeploymentKind == "docker" {
		if embedded {
			return KernelEnvInfo{
				CanUpdate:       false,
				ReadonlyReason:  "当前运行在 Docker AIO 单容器环境中，镜像内核保持只读边界；请在宿主机重新构建默认 AIO 镜像并用 docker-compose.aio.yml 重建容器（重建期间转发、DNS 与面板将短暂中断）。",
				UpgradeCmd:      s.buildDockerAIOKernelCmd(latestVer, latestDigest, assetDigests),
				Enabled:         enabled,
				Mode:            "docker",
				RuntimeTopology: "docker_aio",
				RestartsPanel:   false,
			}
		}
		return KernelEnvInfo{
			CanUpdate:       false,
			ReadonlyReason:  "当前运行在 Docker 双容器栈（stack）环境中，镜像内核保持只读边界，请在宿主机按网关架构重新构建 gateway 镜像并通过 upgrade-gateway.sh 升级网关容器。",
			UpgradeCmd:      s.buildDockerStackKernelCmd(latestVer, latestDigest, assetDigests),
			Enabled:         enabled,
			Mode:            "docker",
			RuntimeTopology: "docker_stack",
			RestartsPanel:   false,
		}
	}

	if !enabled {
		return KernelEnvInfo{
			CanUpdate:       false,
			ReadonlyReason:  "已通过环境变量 SYSUPDATE_KERNEL_ENABLED=0 禁用在线内核更新。",
			Enabled:         false,
			Mode:            "disabled",
			RuntimeTopology: "disabled",
			RestartsPanel:   false,
		}
	}

	if !env.CanSelfUpdate {
		reason := env.SelfUpdateReason
		if reason == "" {
			reason = "当前部署方式不支持面板内更新 sing-box 内核"
		}
		return KernelEnvInfo{
			CanUpdate:       false,
			ReadonlyReason:  reason,
			Enabled:         true,
			Mode:            "unsupported",
			RuntimeTopology: "unsupported",
			RestartsPanel:   false,
		}
	}

	topology := s.currentMode()
	if topology == "" {
		topology = "stack"
	}
	if !s.updaterSupportsKernel() {
		return KernelEnvInfo{
			CanUpdate:       false,
			ReadonlyReason:  "当前系统更新执行器尚未升级（例如仅执行了 --panel-only 升级），暂不支持独立 sing-box 内核更新；请先在宿主机执行 sudo policygate-manage upgrade --full 升级完整组件后启用。",
			UpgradeCmd:      "sudo policygate-manage upgrade --full",
			Enabled:         true,
			Mode:            "unsupported",
			RuntimeTopology: topology,
			RestartsPanel:   topology == "aio",
		}
	}
	return KernelEnvInfo{
		CanUpdate:       true,
		Enabled:         true,
		Mode:            "native_systemd",
		RuntimeTopology: topology,
		RestartsPanel:   topology == "aio",
	}
}

// ScanKernelSlots 扫描 /opt/policygate/kernel/v* 槽位并返回按最近使用时间倒序排列的历史列表。
func (s *Service) ScanKernelSlots() ([]KernelSlot, string) {
	kdir := s.kernelDir()
	entries, err := os.ReadDir(kdir)
	if err != nil {
		return []KernelSlot{}, ""
	}

	activeDir := ""
	currentLink := filepath.Join(kdir, "current")
	if resolved, err := filepath.EvalSymlinks(currentLink); err == nil {
		activeDir = filepath.Clean(resolved)
	} else if raw, err := os.Readlink(currentLink); err == nil {
		if filepath.IsAbs(raw) {
			activeDir = filepath.Clean(raw)
		} else {
			activeDir = filepath.Clean(filepath.Join(kdir, raw))
		}
	}

	slots := make([]KernelSlot, 0, maxKernelSlotsRetained)
	activeVer := ""

	for _, entry := range entries {
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		m := kernelSlotDirRe.FindStringSubmatch(entry.Name())
		if len(m) != 2 {
			continue
		}
		slotDir := filepath.Join(kdir, entry.Name())
		binPath := filepath.Join(slotDir, "sing-box")
		binInfo, err := os.Lstat(binPath)
		if err != nil || !binInfo.Mode().IsRegular() || binInfo.Mode()&os.ModeSymlink != 0 {
			continue
		}

		ver := m[1]
		var meta KernelSlotMeta
		if raw, err := os.ReadFile(filepath.Join(slotDir, "meta.json")); err == nil {
			_ = json.Unmarshal(raw, &meta)
		}
		if NormalizeVersion(meta.Version) != "" {
			ver = NormalizeVersion(meta.Version)
		}
		installedAt := strings.TrimSpace(meta.InstalledAt)
		lastUsedAt := strings.TrimSpace(meta.LastUsedAt)
		if installedAt == "" {
			installedAt = binInfo.ModTime().UTC().Format(time.RFC3339)
		}
		if lastUsedAt == "" {
			lastUsedAt = installedAt
		}
		shaPrefix := strings.ToLower(strings.TrimSpace(meta.SHA256))
		if len(shaPrefix) > 12 {
			shaPrefix = shaPrefix[:12]
		}

		realSlot := filepath.Clean(slotDir)
		if resolved, err := filepath.EvalSymlinks(slotDir); err == nil {
			realSlot = filepath.Clean(resolved)
		}
		isActive := activeDir != "" && realSlot == activeDir
		if isActive {
			activeVer = ver
		}

		slots = append(slots, KernelSlot{
			Version:      ver,
			Active:       isActive,
			InstalledAt:  installedAt,
			LastUsedAt:   lastUsedAt,
			SHA256Prefix: shaPrefix,
			Tags:         meta.Tags,
		})
	}

	sort.SliceStable(slots, func(i, j int) bool {
		if slots[i].LastUsedAt != slots[j].LastUsedAt {
			return slots[i].LastUsedAt > slots[j].LastUsedAt
		}
		if slots[i].Active != slots[j].Active {
			return slots[i].Active
		}
		return CompareSemver(slots[i].Version, slots[j].Version) > 0
	})

	return slots, activeVer
}

func (s *Service) currentKernelVersion(activeSlotVer string) string {
	if s.KernelVersionFn != nil {
		if v := NormalizeVersion(s.KernelVersionFn()); v != "" {
			return v
		}
	}
	if s.Kernel != nil {
		snap := s.Kernel.Resolve(false, false)
		if v := NormalizeVersion(api.S(snap, "detected_version")); v != "" {
			return v
		}
		if v := NormalizeVersion(api.S(snap, "local_panel_version")); v != "" {
			return v
		}
	}
	return NormalizeVersion(activeSlotVer)
}

// KernelView 返回嵌入 GET /api/system/update 响应中的 sing-box 内核更新与历史槽位视图。
func (s *Service) KernelView() api.M {
	cache := s.loadKernelCache()
	slots, activeSlotVer := s.ScanKernelSlots()
	curVer := s.currentKernelVersion(activeSlotVer)

	latestVer := ""
	latestTag := ""
	latestDigest := ""
	var latestDigests map[string]string
	hasUpdate := false
	updateSpan := ""
	assetReady := false
	if cache.Latest != nil {
		latestVer = cache.Latest.Version
		latestTag = cache.Latest.Tag
		latestDigest = cache.Latest.AssetDigest
		latestDigests = cache.Latest.AssetDigests
		if ParseSemver(curVer).Valid && CompareSemver(latestVer, curVer) > 0 {
			hasUpdate = true
			updateSpan = ClassifyUpgradeSpan(curVer, latestVer)
		}
		_, digestOK := parseAssetDigestSHA256(cache.Latest.AssetDigest)
		assetReady = cache.Latest.AssetName == kernelAssetNameFor(latestVer, s.arch()) &&
			digestOK && s.isTrustedKernelDownloadURL(cache.Latest.AssetURL)
	}

	kEnv := s.DetectKernelEnvWithDigests(latestVer, latestDigest, latestDigests)
	if kEnv.Mode != "native_systemd" {
		slots = []KernelSlot{}
	}
	exposedDigests := normalizedArchDigests(s.arch(), latestDigest, latestDigests)

	var notesRel api.M
	if cache.Latest != nil {
		notesRel = api.M{
			"tag":          cache.Latest.Tag,
			"version":      cache.Latest.Version,
			"published_at": cache.Latest.PublishedAt,
			"body":         cache.Latest.Body,
		}
	}

	view := api.M{
		"current_version":  curVer,
		"latest_version":   latestVer,
		"latest_tag":       latestTag,
		"has_update":       hasUpdate,
		"update_span":      updateSpan,
		"asset_ready":      assetReady,
		"can_update":       kEnv.CanUpdate,
		"readonly_reason":  kEnv.ReadonlyReason,
		"upgrade_cmd":      kEnv.UpgradeCmd,
		"mode":             kEnv.Mode,
		"runtime_topology": kEnv.RuntimeTopology,
		"restarts_panel":   kEnv.RestartsPanel,
		"enabled":          kEnv.Enabled,
		"checked_at":       cache.CheckedAt,
		"check_error":      cache.LastError,
		"release_notes":    notesRel,
		"max_slots":        maxKernelSlotsRetained,
		"slots":            slots,
	}
	if len(exposedDigests) > 0 {
		view["asset_digests"] = exposedDigests
	}
	return view
}

// StartKernelUpgrade 仅由管理员手动一键触发：完成磁盘检查、官方资产下载、asset.digest 强校验、
// tar 安全解包、静态 musl ELF/架构校验、version+7 Tags 校验与 sing-box check 预检后再交付守护进程切换。
func (s *Service) StartKernelUpgrade(targetVersion string) (TaskStatus, error) {
	cache := s.loadKernelCache()
	latestVer := ""
	if cache.Latest != nil {
		latestVer = cache.Latest.Version
	}
	kEnv := s.DetectKernelEnv(latestVer)
	if !kEnv.CanUpdate {
		return TaskStatus{}, errors.New(kEnv.ReadonlyReason)
	}
	if err := s.checkKernelDiskSpace(); err != nil {
		return TaskStatus{}, err
	}
	if cache.Latest == nil {
		return TaskStatus{}, errors.New("尚未获取到 sing-box 最新稳定版，请先点击检查更新")
	}

	wantVer := NormalizeVersion(targetVersion)
	if wantVer == "" {
		wantVer = cache.Latest.Version
	}
	if !IsStableTag(wantVer) {
		return TaskStatus{}, fmt.Errorf("%w: 仅允许更新至 sing-box 官方正式稳定版", ErrInvalidRequest)
	}
	if wantVer != cache.Latest.Version {
		return TaskStatus{}, fmt.Errorf("%w: 目标内核版本 v%s 与当前最新稳定版 v%s 不一致，请先重新检查更新", ErrInvalidRequest, wantVer, cache.Latest.Version)
	}

	_, activeSlotVer := s.ScanKernelSlots()
	curVer := s.currentKernelVersion(activeSlotVer)
	if ParseSemver(curVer).Valid && CompareSemver(wantVer, curVer) <= 0 {
		return TaskStatus{}, fmt.Errorf("%w: 当前 sing-box 版本 v%s 已不低于目标版本 v%s，无需重复更新", ErrInvalidRequest, curVer, wantVer)
	}

	rel := *cache.Latest
	wantAsset := kernelAssetNameFor(rel.Version, s.arch())
	if rel.AssetName != wantAsset {
		return TaskStatus{}, fmt.Errorf("%w: 官方 Release 缺少目标架构静态 musl 资产 %s", ErrInvalidRequest, wantAsset)
	}
	if _, ok := parseAssetDigestSHA256(rel.AssetDigest); !ok {
		return TaskStatus{}, fmt.Errorf("%w: 官方 Release 缺少合法的 sha256 资产摘要（asset.digest），已拒绝更新", ErrInvalidRequest)
	}
	if !s.isTrustedKernelDownloadURL(rel.AssetURL) {
		return TaskStatus{}, fmt.Errorf("%w: 资产下载地址不在受信任的官方源白名单内", ErrInvalidRequest)
	}
	if rel.AssetSize > maxKernelArchiveDownloadBytes {
		return TaskStatus{}, fmt.Errorf("%w: 官方资产体积超过 80 MiB 安全上限", ErrInvalidRequest)
	}

	reqID := randomReqID()
	targetTag := EnsureVTag(rel.Version)
	initial := &TaskStatus{
		ID:        reqID,
		Action:    "kernel_upgrade",
		State:     "running",
		Target:    targetTag,
		Progress:  12,
		Message:   "正在下载 sing-box 静态 musl 发行包并核验官方 SHA256 摘要...",
		Source:    "manual",
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}

	// 与 PolicyGate 主程序升级/回退共享同一互斥锁与磁盘状态检查，杜绝并发踩踏
	s.mu.Lock()
	if s.inFlight != nil && s.inFlight.State == "running" {
		existing := *s.inFlight
		s.mu.Unlock()
		return existing, errors.New("当前已有系统或内核更新任务正在进行，请稍候")
	}
	if disk := s.readDiskStatus(); disk != nil && disk.State == "running" {
		s.mu.Unlock()
		return *disk, errors.New("当前已有系统或内核更新任务正在进行，请稍候")
	}
	s.inFlight = initial
	s.mu.Unlock()

	go s.runKernelUpgradePipeline(reqID, rel, kEnv.RestartsPanel)
	return *initial, nil
}

func (s *Service) runKernelUpgradePipeline(reqID string, rel KernelReleaseInfo, restartsPanel bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	targetTag := EnsureVTag(rel.Version)
	if err := s.checkKernelDiskSpace(); err != nil {
		s.setInFlight(reqID, "kernel_upgrade", "failed", targetTag, 0, "磁盘空间不足，已中止内核更新", "manual", err.Error())
		return
	}

	expectedArchiveSHA, ok := parseAssetDigestSHA256(rel.AssetDigest)
	if !ok {
		s.setInFlight(reqID, "kernel_upgrade", "failed", targetTag, 0, "官方资产 SHA256 摘要无效，已拒绝更新", "manual", "asset.digest 缺失或格式非法")
		return
	}

	dlDir := filepath.Join(s.updaterDir(), "kernel-downloads", reqID)
	if err := os.MkdirAll(dlDir, 0o700); err != nil {
		s.setInFlight(reqID, "kernel_upgrade", "failed", targetTag, 0, "创建临时下载目录失败", "manual", err.Error())
		return
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(dlDir)
		}
	}()
	fail := func(msg, detail string) {
		cleanupOnErr = false
		_ = os.RemoveAll(dlDir)
		s.setInFlight(reqID, "kernel_upgrade", "failed", targetTag, 0, msg, "manual", detail)
	}

	archivePath := filepath.Join(dlDir, rel.AssetName)
	gotArchiveSHA, err := s.downloadFileWithFallback(ctx, rel.AssetURL, archivePath, maxKernelArchiveDownloadBytes)
	if err != nil {
		fail("下载 sing-box 发行包失败", err.Error())
		return
	}
	if !strings.EqualFold(gotArchiveSHA, expectedArchiveSHA) {
		fail("sing-box 归档 SHA256 校验失败，已拒绝安装", "下载文件的 SHA256 与官方 asset.digest 不一致")
		return
	}

	s.setInFlight(reqID, "kernel_upgrade", "running", targetTag, 28, "归档摘要校验通过，正在校验静态 musl ELF、构建标签并预检现网配置...", "manual", "")
	binSHA, failure, err := s.verifyKernelArchive(ctx, archivePath, rel.Version)
	if err != nil {
		fail(failure, err.Error())
		return
	}

	handoffMsg := "预检通过，正在交由独立守护进程原子切换内核并仅重启网关（面板保持在线）..."
	if restartsPanel {
		handoffMsg = "预检通过，正在交由独立守护进程原子切换内核并重启 AIO 一体化服务（面板将短暂断连数秒后自动恢复）..."
	}
	handoff := TaskStatus{
		ID:        reqID,
		Action:    "kernel_upgrade",
		State:     "running",
		Target:    targetTag,
		Progress:  40,
		Message:   handoffMsg,
		Source:    "manual",
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}
	_ = s.writeStatusFile(handoff)

	reqBody := fmt.Sprintf(
		"ID=%s\nACTION=kernel_upgrade\nVERSION=%s\nKERNEL_DIR=%s\nARCHIVE_FILE=%s\nARCHIVE_SHA256=%s\nKERNEL_SHA256=%s\nSOURCE=manual\n",
		reqID, rel.Version, reqID, rel.AssetName, expectedArchiveSHA, binSHA,
	)
	if err := s.writeRequestAtomically(reqBody); err != nil {
		fail("触发内核更新守护进程失败", err.Error())
		return
	}
	cleanupOnErr = false
	s.setInFlight(reqID, "kernel_upgrade", "running", targetTag, 40, handoff.Message, "manual", "")
}

// StartKernelRollback 从已保留的最近 5 个历史槽位中任选一个非当前版本，
// 先执行 sing-box check 预检再触发守护进程原子回滚。
func (s *Service) StartKernelRollback(targetVersion string) (TaskStatus, error) {
	kEnv := s.DetectKernelEnv("")
	if !kEnv.CanUpdate {
		return TaskStatus{}, errors.New(kEnv.ReadonlyReason)
	}

	ver := NormalizeVersion(targetVersion)
	if !ParseSemver(ver).Valid {
		return TaskStatus{}, fmt.Errorf("%w: 目标历史内核版本号格式不合法", ErrInvalidRequest)
	}

	slots, _ := s.ScanKernelSlots()
	var matched *KernelSlot
	for i := range slots {
		if slots[i].Version == ver {
			cp := slots[i]
			matched = &cp
			break
		}
	}
	if matched == nil {
		return TaskStatus{}, fmt.Errorf("%w: 未找到已保留的历史内核槽位 v%s", ErrInvalidRequest, ver)
	}
	if matched.Active {
		return TaskStatus{}, fmt.Errorf("%w: 内核 v%s 当前已处于激活状态，无需回滚", ErrInvalidRequest, ver)
	}

	slotDir := filepath.Join(s.kernelDir(), "v"+ver)
	fi, err := os.Lstat(slotDir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 不存在或状态异常", ErrInvalidRequest, ver)
	}
	if err := s.checkSlotOwner(fi); err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 权限异常（%s）", ErrInvalidRequest, ver, err.Error())
	}
	binPath := filepath.Join(slotDir, "sing-box")
	bfi, err := os.Lstat(binPath)
	if err != nil || !bfi.Mode().IsRegular() || bfi.Mode()&os.ModeSymlink != 0 {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 缺少有效二进制文件", ErrInvalidRequest, ver)
	}
	if err := s.checkSlotOwner(bfi); err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 二进制属主异常（%s）", ErrInvalidRequest, ver, err.Error())
	}
	metaPath := filepath.Join(slotDir, "meta.json")
	mfi, err := os.Lstat(metaPath)
	if err != nil || !mfi.Mode().IsRegular() || mfi.Mode()&os.ModeSymlink != 0 {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 缺少有效的完整性元数据 meta.json，已拒绝回滚", ErrInvalidRequest, ver)
	}
	if err := s.checkSlotOwner(mfi); err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 元数据属主异常（%s）", ErrInvalidRequest, ver, err.Error())
	}
	metaRaw, err := os.ReadFile(metaPath)
	if err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 读取历史内核槽位 v%s 元数据失败", ErrInvalidRequest, ver)
	}
	var slotMeta KernelSlotMeta
	if err := json.Unmarshal(metaRaw, &slotMeta); err != nil || !sha256HexRe.MatchString(strings.TrimSpace(slotMeta.SHA256)) {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 元数据缺少合法的 sha256 摘要，已拒绝回滚", ErrInvalidRequest, ver)
	}
	actualBinSHA, err := sha256File(binPath)
	if err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 计算历史内核槽位 v%s 二进制摘要失败", ErrInvalidRequest, ver)
	}
	if !strings.EqualFold(actualBinSHA, strings.TrimSpace(slotMeta.SHA256)) {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 二进制 SHA256 与 meta.json 不一致，已拒绝回滚", ErrInvalidRequest, ver)
	}
	if err := validateStaticELF(binPath, s.arch()); err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 历史内核槽位 v%s 二进制校验失败（%s）", ErrInvalidRequest, ver, err.Error())
	}

	// 回滚前同样强制执行配置预检，防止高版本配置语法导致回滚到旧版时启动失败
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.preflightSingBoxConfigs(ctx, binPath); err != nil {
		return TaskStatus{}, fmt.Errorf("%w: 目标历史内核 v%s 无法通过现网配置预检（%s）", ErrInvalidRequest, ver, err.Error())
	}

	reqID := randomReqID()
	targetTag := EnsureVTag(ver)
	rollbackMsg := "预检通过，正在交由独立守护进程回滚 sing-box 内核（仅重启网关，面板保持在线）..."
	if kEnv.RestartsPanel {
		rollbackMsg = "预检通过，正在交由独立守护进程回滚 sing-box 内核（AIO 模式下将重启一体化服务，面板将短暂断连数秒后自动恢复）..."
	}
	st := TaskStatus{
		ID:        reqID,
		Action:    "kernel_rollback",
		State:     "running",
		Target:    targetTag,
		Progress:  35,
		Message:   rollbackMsg,
		Source:    "manual",
		UpdatedAt: s.now().UTC().Format(time.RFC3339),
	}

	s.mu.Lock()
	if s.inFlight != nil && s.inFlight.State == "running" {
		existing := *s.inFlight
		s.mu.Unlock()
		return existing, errors.New("当前已有系统或内核更新任务正在进行，请稍候")
	}
	if disk := s.readDiskStatus(); disk != nil && disk.State == "running" {
		s.mu.Unlock()
		return *disk, errors.New("当前已有系统或内核更新任务正在进行，请稍候")
	}
	if err := s.writeStatusFile(st); err != nil {
		s.mu.Unlock()
		return TaskStatus{}, err
	}
	s.inFlight = &st
	s.mu.Unlock()

	reqBody := fmt.Sprintf("ID=%s\nACTION=kernel_rollback\nVERSION=%s\nSOURCE=manual\n", reqID, ver)
	if err := s.writeRequestAtomically(reqBody); err != nil {
		st.State = "failed"
		st.Progress = 0
		st.Message = "触发内核回滚失败"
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

func extractSingBoxFromArchive(archivePath, extractDir string) (string, string, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return "", "", err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", "", fmt.Errorf("解压 gzip 失败: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var foundPath string
	var foundSHA string
	foundCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", "", fmt.Errorf("读取 tar 归档失败: %w", err)
		}
		name := hdr.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
			return "", "", fmt.Errorf("归档包含非法路径条目: %s", name)
		}
		for _, seg := range strings.Split(name, "/") {
			if seg == ".." {
				return "", "", fmt.Errorf("归档包含非法路径穿越条目: %s", name)
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg:
			// 仅提取单一常规文件 sing-box，忽略 LICENSE / README 等附属常规文件
		default:
			return "", "", fmt.Errorf("归档包含被禁止的特殊条目类型（%q）: %s", hdr.Typeflag, name)
		}

		if filepath.Base(filepath.Clean(name)) != "sing-box" {
			continue
		}
		foundCount++
		if foundCount > 1 {
			return "", "", errors.New("归档包含多个 sing-box 二进制文件，已拒绝安装")
		}
		if hdr.Size <= 0 || hdr.Size > maxKernelBinaryBytes {
			return "", "", errors.New("sing-box 二进制文件体积超出安全上限")
		}

		dstPath := filepath.Join(extractDir, "sing-box")
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
		if err != nil {
			return "", "", err
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(tr, maxKernelBinaryBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			_ = os.Remove(dstPath)
			return "", "", copyErr
		}
		if closeErr != nil {
			_ = os.Remove(dstPath)
			return "", "", closeErr
		}
		if n <= 0 || n > maxKernelBinaryBytes {
			_ = os.Remove(dstPath)
			return "", "", errors.New("sing-box 解压大小超出安全上限")
		}
		foundPath = dstPath
		foundSHA = hex.EncodeToString(h.Sum(nil))
	}

	if foundCount != 1 || foundPath == "" {
		return "", "", errors.New("归档中未找到有效的 sing-box 二进制文件")
	}
	return foundPath, foundSHA, nil
}

// validateStaticELF 使用标准库 debug/elf 强校验候选二进制为目标架构的 64 位静态链接 ELF（无 PT_INTERP）。
func validateStaticELF(binPath, arch string) error {
	ef, err := elf.Open(binPath)
	if err != nil {
		return fmt.Errorf("候选 sing-box 不是合法的 ELF 二进制: %w", err)
	}
	defer ef.Close()

	if ef.Class != elf.ELFCLASS64 {
		return fmt.Errorf("候选 sing-box 非 64 位 ELF（class=%v）", ef.Class)
	}

	var wantMachine elf.Machine
	switch arch {
	case "amd64":
		wantMachine = elf.EM_X86_64
	case "arm64":
		wantMachine = elf.EM_AARCH64
	default:
		return fmt.Errorf("不支持的目标架构: %s", arch)
	}
	if ef.Machine != wantMachine {
		return fmt.Errorf("候选 sing-box 架构不匹配（got=%v, want=%v）", ef.Machine, wantMachine)
	}

	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP {
			return errors.New("候选 sing-box 为动态链接二进制（含 PT_INTERP），仅允许静态 musl 二进制")
		}
	}
	return nil
}

func parseSingBoxVersionAndTags(output string) (string, []string) {
	var ver string
	var tags []string
	for _, rawLine := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "sing-box version ") {
			fields := strings.Fields(line[len("sing-box version "):])
			if len(fields) > 0 {
				ver = NormalizeVersion(fields[0])
			}
		} else if strings.HasPrefix(low, "tags:") {
			rest := strings.TrimSpace(line[len("tags:"):])
			tags = strings.Fields(strings.ReplaceAll(rest, ",", " "))
		}
	}
	return ver, tags
}

// DATA_DIR may be mounted noexec. Prefer the managed application volume
// and fall back to the private download directory on restricted installations.
func (s *Service) kernelVerifyDir(dlDir string) (string, error) {
	dir, err := os.MkdirTemp(filepath.Dir(s.liveLinkPath()), ".kernel-verify-")
	if err != nil {
		return os.MkdirTemp(dlDir, "verify-")
	}
	return dir, nil
}

// Remove the executable before publishing any failure or handing the verified
// archive to the updater, which may restart this process immediately.
func (s *Service) verifyKernelArchive(ctx context.Context, archivePath, version string) (binSHA, failure string, err error) {
	dir, err := s.kernelVerifyDir(filepath.Dir(archivePath))
	if err != nil {
		return "", "创建内核预检目录失败", err
	}
	defer os.RemoveAll(dir)

	binPath, binSHA, err := extractSingBoxFromArchive(archivePath, dir)
	if err != nil {
		return "", "sing-box 归档安全解包失败，已拒绝安装", err
	}
	if err := validateStaticELF(binPath, s.arch()); err != nil {
		return "", "sing-box 二进制静态链接或架构校验失败", err
	}
	if err := verifySingBoxVersionAndTags(ctx, binPath, version); err != nil {
		return "", "sing-box 版本或必需构建标签校验失败", err
	}
	if err := s.preflightSingBoxConfigs(ctx, binPath); err != nil {
		return "", "现网配置预检未通过，已中止内核更新", err
	}
	return binSHA, "", nil
}

func verifySingBoxVersionAndTags(ctx context.Context, binPath, expectedVersion string) error {
	tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(tctx, binPath, "version").CombinedOutput()
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("无法执行 sing-box version，请检查预检目录权限及所在卷的 noexec 挂载限制: %w", err)
	}
	if err != nil {
		return fmt.Errorf("执行 sing-box version 失败: %w", err)
	}
	gotVer, tags := parseSingBoxVersionAndTags(string(out))
	if gotVer == "" {
		return errors.New("无法解析候选 sing-box 输出的版本号")
	}
	if expectedVersion != "" && gotVer != NormalizeVersion(expectedVersion) {
		return fmt.Errorf("候选 sing-box 版本不匹配（实际 v%s，预期 v%s）", gotVer, NormalizeVersion(expectedVersion))
	}
	tagSet := make(map[string]bool, len(tags))
	for _, t := range tags {
		tagSet[t] = true
	}
	var missing []string
	for _, req := range requiredSingBoxBuildTags {
		if !tagSet[req] {
			missing = append(missing, req)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("候选 sing-box 缺少 PolicyGate 必需的构建标签: %s", strings.Join(missing, ", "))
	}
	return nil
}

func (s *Service) preflightSingBoxConfigs(ctx context.Context, binPath string) error {
	checkOne := func(label, cfgPath string) error {
		if strings.TrimSpace(cfgPath) == "" {
			return nil
		}
		fi, err := os.Stat(cfgPath)
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) {
				return nil
			}
			return nil
		}
		if fi.IsDir() {
			return nil
		}
		tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(tctx, binPath, "check", "-c", cfgPath).CombinedOutput()
		if err != nil {
			msg := strings.TrimSpace(string(out))
			if msg == "" {
				msg = err.Error()
			}
			if len(msg) > 260 {
				msg = msg[:260]
			}
			return fmt.Errorf("%s 预检失败: %s", label, msg)
		}
		return nil
	}
	if err := checkOne("bootstrap-config.json", s.bootstrapConfigPath()); err != nil {
		return err
	}
	if err := checkOne("config.json", s.gatewayConfigPath()); err != nil {
		return err
	}
	return nil
}
