// Package sysupdate 实现系统版本检测、真实 Release 更新日志提取、
// 每天凌晨 04:00 自动更新调度以及受控的 systemd 原子升级/回退触发。
package sysupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultReleasesAPIURL  = "https://api.github.com/repos/jsl9208/policygate/releases?per_page=10"
	defaultDownloadBaseURL = "https://github.com/jsl9208/policygate/releases/download"
	maxReleaseAPIBytes     = 1 << 20 // 1 MiB 上限，防止异常响应耗尽内存
)

// ReleaseInfo 表示精简缓存的单次 GitHub Release 信息。
type ReleaseInfo struct {
	Tag         string `json:"tag"`
	Version     string `json:"version"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
}

// Semver 表示标准语义化版本，用于准确比较带预发布后缀的版本（如 2.1.0-socks5.2 < 2.1.0）。
type Semver struct {
	Major int
	Minor int
	Patch int
	Pre   string
	Valid bool
}

var (
	semverRe        = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z.-]+))?$`)
	stableTagRe     = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
	changedHeaderRe = regexp.MustCompile(`(?i)^##\s+(what's changed|changelog|更新内容|更新日志)\s*$`)
	skipSectionRe   = regexp.MustCompile(`(?i)^##\s+(container images|linux binaries\b.*|new contributors)\s*$`)
	ghPullURLRe     = regexp.MustCompile(`https?://github\.com/[^/\s]+/[^/\s]+/(?:pull|issues)/(\d+)`)
)

// NormalizeVersion 去掉前导 v 并清理首尾空白。
func NormalizeVersion(raw string) string {
	return strings.TrimPrefix(strings.TrimSpace(raw), "v")
}

// EnsureVTag 确保版本号以 v 开头（空值返回空）。
func EnsureVTag(raw string) string {
	v := NormalizeVersion(raw)
	if v == "" {
		return ""
	}
	return "v" + v
}

// ParseSemver 解析语义化版本号。
func ParseSemver(raw string) Semver {
	m := semverRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 5 {
		return Semver{}
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return Semver{}
	}
	return Semver{Major: maj, Minor: min, Patch: pat, Pre: m[4], Valid: true}
}

// IsStableTag 判断是否为不含预发布后缀的正式稳定版（如 v2.1.0）。
func IsStableTag(raw string) bool {
	return stableTagRe.MatchString(strings.TrimSpace(raw))
}

// CompareSemver 按 SemVer 2.0 规则比较 a 与 b：a > b 返回 1，a < b 返回 -1，相等返回 0。
func CompareSemver(a, b string) int {
	va, vb := ParseSemver(a), ParseSemver(b)
	if !va.Valid || !vb.Valid {
		return 0
	}
	if va.Major != vb.Major {
		if va.Major > vb.Major {
			return 1
		}
		return -1
	}
	if va.Minor != vb.Minor {
		if va.Minor > vb.Minor {
			return 1
		}
		return -1
	}
	if va.Patch != vb.Patch {
		if va.Patch > vb.Patch {
			return 1
		}
		return -1
	}
	// 相同主次补丁号下：无预发布标识（正式版）大于带预发布标识的版本
	switch {
	case va.Pre == "" && vb.Pre == "":
		return 0
	case va.Pre == "":
		return 1
	case vb.Pre == "":
		return -1
	}
	pa := strings.Split(va.Pre, ".")
	pb := strings.Split(vb.Pre, ".")
	n := len(pa)
	if len(pb) < n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		if pa[i] == pb[i] {
			continue
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na > nb {
				return 1
			}
			return -1
		case ea == nil:
			return -1
		case eb == nil:
			return 1
		default:
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	if len(pa) > len(pb) {
		return 1
	}
	if len(pa) < len(pb) {
		return -1
	}
	return 0
}

// IsSameMajor 判断两个版本是否同主版本且均合法（用于自动升级护栏，跨主版本需手动确认）。
func IsSameMajor(current, target string) bool {
	vc, vt := ParseSemver(current), ParseSemver(target)
	return vc.Valid && vt.Valid && vc.Major == vt.Major
}

// ExtractReleaseMarkdown 保留 Release 更新正文原貌：
// 1. 跳过自动生成的 Container images / Linux binaries 校验块、New Contributors 及末尾 Full Changelog 行；
// 2. 保留 What's Changed 与作者手写的任意标题、段落、列表及贡献者标注（如 by @Alano-i in #18），不改写原文；
// 3. 仅按 GitHub 页面渲染习惯将完整 PR/Issue URL 还原为 #编号。
func ExtractReleaseMarkdown(rawBody string) string {
	if strings.TrimSpace(rawBody) == "" {
		return ""
	}
	normalized := strings.ReplaceAll(rawBody, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	type section struct {
		heading string
		lines   []string
	}
	var sections []section
	cur := section{}
	inCodeFence := false

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "```") {
			inCodeFence = !inCodeFence
			cur.lines = append(cur.lines, raw)
			continue
		}
		if !inCodeFence && strings.HasPrefix(trimmed, "## ") {
			if cur.heading != "" || len(cur.lines) > 0 {
				sections = append(sections, cur)
			}
			cur = section{heading: trimmed}
			continue
		}
		if !inCodeFence && strings.HasPrefix(strings.ToLower(trimmed), "**full changelog**") {
			continue
		}
		cur.lines = append(cur.lines, raw)
	}
	if cur.heading != "" || len(cur.lines) > 0 {
		sections = append(sections, cur)
	}

	var kept []section
	for _, sec := range sections {
		if sec.heading != "" && skipSectionRe.MatchString(sec.heading) {
			continue
		}
		bodyText := strings.TrimSpace(strings.Join(sec.lines, "\n"))
		if bodyText == "" {
			continue
		}
		kept = append(kept, sec)
	}
	if len(kept) == 0 {
		return ""
	}

	var blocks []string
	for _, sec := range kept {
		var blockLines []string
		// 若整篇正文只有单个 What's Changed / 更新日志 标题，外层已展示版本号更新日志标题，避免重复一行
		if sec.heading != "" && !(len(kept) == 1 && changedHeaderRe.MatchString(sec.heading)) {
			blockLines = append(blockLines, sec.heading)
		}
		for _, line := range sec.lines {
			cleaned := ghPullURLRe.ReplaceAllString(line, "#$1")
			blockLines = append(blockLines, cleaned)
		}
		block := strings.TrimSpace(strings.Join(blockLines, "\n"))
		if block != "" {
			blocks = append(blocks, block)
		}
	}
	return strings.TrimSpace(strings.Join(blocks, "\n\n"))
}

type ghRelease struct {
	TagName     string `json:"tag_name"`
	PublishedAt string `json:"published_at"`
	Body        string `json:"body"`
	Draft       bool   `json:"draft"`
	Prerelease  bool   `json:"prerelease"`
}

// FetchStableReleases 从 GitHub Releases API 拉取正式稳定版列表，过滤草稿与预发布版。
func FetchStableReleases(ctx context.Context, client *http.Client, apiURL, userAgent string) ([]ReleaseInfo, error) {
	if strings.TrimSpace(apiURL) == "" {
		apiURL = defaultReleasesAPIURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	} else {
		req.Header.Set("User-Agent", "PolicyGate")
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests {
		return nil, errors.New("GitHub API 请求频率受限，请稍后再试")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("检查更新失败（上游返回 HTTP %d）", resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseAPIBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxReleaseAPIBytes {
		return nil, errors.New("上游更新清单响应超出限制")
	}

	var list []ghRelease
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("解析上游更新清单失败: %w", err)
	}

	out := make([]ReleaseInfo, 0, len(list))
	for _, r := range list {
		if r.Draft || r.Prerelease || !IsStableTag(r.TagName) {
			continue
		}
		tag := EnsureVTag(r.TagName)
		ver := NormalizeVersion(r.TagName)
		pub := strings.TrimSpace(r.PublishedAt)
		if t, e := time.Parse(time.RFC3339, pub); e == nil {
			pub = t.UTC().Format(time.RFC3339)
		}
		out = append(out, ReleaseInfo{
			Tag:         tag,
			Version:     ver,
			PublishedAt: pub,
			Body:        ExtractReleaseMarkdown(r.Body),
		})
	}
	return out, nil
}
