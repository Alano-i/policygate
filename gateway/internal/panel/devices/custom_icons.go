package devices

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/fetchproxy"
)

const (
	maxCustomIconBytes      = 1024 * 1024 // 1 MiB
	maxCustomIconUploadBody = 1536 * 1024 // 1.5 MiB multipart envelope cap
	customIconImportTimeout = 15 * time.Second
	maxCustomIconRedirects  = 3
	maxCustomIconFiles      = 256
	customIconDirName       = "custom"
	customIconURLPrefix     = "/api/devices/icon/custom/"
	customIconSVGCSP        = "default-src 'none'; sandbox"
)

var (
	errCustomIconTooLarge      = errors.New("图片体积超过 1 MB 上限")
	errCustomIconUnsupported   = errors.New("不支持的图片格式或文件已损坏，仅支持 PNG/WebP/JPEG/GIF/ICO/SVG")
	errCustomIconLimit         = errors.New("自定义图标已达 256 个上限，请先删除不再使用的图标")
	errCustomIconUnsafeSVG     = errors.New("SVG 包含不安全的脚本、外部对象或事件属性，已拒绝导入")
	errCustomIconBlockedTarget = errors.New("已拦截不安全的目标地址（回环、链路本地或元数据地址不允许访问）")
	errCustomIconTooManyRedirs = errors.New("图片链接重定向次数过多")
	svgEventAttrRE             = regexp.MustCompile(`(?i)(?:^|[\s/"'>])on[a-z]+\s*=`)
	svgOpenTagRE               = regexp.MustCompile(`(?i)<svg(?:[\s>/]|$)`)
)

var customIconContentTypes = map[string]string{
	"png":  "image/png",
	"webp": "image/webp",
	"jpg":  "image/jpeg",
	"gif":  "image/gif",
	"ico":  "image/x-icon",
	"svg":  "image/svg+xml",
}

// validCustomIconFile strictly validates <32-lowercase-hex>.<whitelisted-ext>.
func validCustomIconFile(file string) (hash, ext string, ok bool) {
	if file == "" || strings.Contains(file, "..") || strings.ContainsAny(file, `/\?#: `) {
		return "", "", false
	}
	dot := strings.IndexByte(file, '.')
	if dot != 32 || strings.LastIndexByte(file, '.') != dot {
		return "", "", false
	}
	hash = file[:32]
	ext = file[33:]
	for i := 0; i < 32; i++ {
		c := hash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", "", false
		}
	}
	if _, allowed := customIconContentTypes[ext]; !allowed {
		return "", "", false
	}
	return hash, ext, true
}

// CustomIconURL formats a validated panel-local URL for a locally imported/uploaded custom icon.
func CustomIconURL(file string) string {
	f := strings.TrimSpace(file)
	if _, _, ok := validCustomIconFile(f); !ok {
		return ""
	}
	return customIconURLPrefix + f
}

func validateSVGContent(data []byte) error {
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return errCustomIconUnsupported
	}
	s := string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || !svgOpenTagRE.MatchString(trimmed) {
		return errCustomIconUnsupported
	}
	lower := strings.ToLower(trimmed)
	for _, forbidden := range []string{
		"<script",
		"</script",
		"foreignobject",
		"<iframe",
		"<object",
		"<embed",
		"<!entity",
		"javascript:",
		"vbscript:",
		"data:text/html",
	} {
		if strings.Contains(lower, forbidden) {
			return errCustomIconUnsafeSVG
		}
	}
	if svgEventAttrRE.MatchString(trimmed) {
		return errCustomIconUnsafeSVG
	}
	return nil
}

// detectAndValidateCustomIcon identifies image format strictly by magic bytes (or sanitized SVG),
// ignoring URL extensions and HTTP Content-Type headers.
func detectAndValidateCustomIcon(data []byte) (string, error) {
	if len(data) == 0 {
		return "", errCustomIconUnsupported
	}
	if len(data) > maxCustomIconBytes {
		return "", errCustomIconTooLarge
	}
	switch {
	case bytes.HasPrefix(data, pngMagic):
		if !validIconPNG(data) {
			return "", errCustomIconUnsupported
		}
		return "png", nil
	case len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")):
		return "webp", nil
	case len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF:
		return "jpg", nil
	case len(data) >= 6 && (bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a"))):
		return "gif", nil
	case len(data) >= 6 && bytes.Equal(data[0:4], []byte{0x00, 0x00, 0x01, 0x00}) && (uint16(data[4])|uint16(data[5])<<8) > 0:
		return "ico", nil
	default:
		if err := validateSVGContent(data); err != nil {
			return "", err
		}
		return "svg", nil
	}
}

// Cloud metadata services that live inside otherwise allowed private ranges.
var customImportMetadataIPs = []netip.Addr{
	netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("fd00:ec2::254"),
}

// isPrivateImportIP matches home LAN and overlay network addresses:
// RFC1918, CGNAT 100.64.0.0/10 and IPv6 ULA fc00::/7.
func isPrivateImportIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() && addr.Zone() == "" && !slices.Contains(customImportMetadataIPs, addr) &&
		(addr.IsPrivate() || in(addr, "100.64.0.0/10"))
}

// isAllowedCustomImportIP allows public global unicast and private LAN addresses.
// Loopback, unspecified, link-local, cloud metadata, multicast and reserved
// addresses are always refused.
func isAllowedCustomImportIP(addr netip.Addr) bool {
	return isPrivateImportIP(addr) || isPublicIconIP(addr)
}

func validateCustomImportURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\t") {
		return nil, errors.New("请提供有效的图片链接")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("图片链接格式无效")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errors.New("仅支持 http:// 或 https:// 图片链接")
	}
	if u.User != nil {
		return nil, errors.New("图片链接不允许包含用户名或密码")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return nil, errors.New("图片链接缺少有效主机名")
	}
	return u, nil
}

// customImportTransport validates the resolved addresses of every request,
// including redirect hops, and then connects only to those exact addresses.
// Purely public targets use the fetch proxy when one is configured; a target
// with any private address is always dialed directly.
type customImportTransport struct {
	proxyFunc func() string
	lookup    func(ctx context.Context, network, host string) ([]netip.Addr, error)
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	tlsConfig *tls.Config // tests only
}

func (t *customImportTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ips, err := t.lookup(r.Context(), "ip", r.URL.Hostname())
	if err != nil {
		return nil, err
	}
	public := true
	for _, ip := range ips {
		if !isAllowedCustomImportIP(ip) {
			return nil, errCustomIconBlockedTarget
		}
		public = public && !isPrivateImportIP(ip)
	}
	if len(ips) == 0 {
		return nil, errCustomIconBlockedTarget
	}
	// Prefer IPv4: the proxy's exit may have no IPv6 route.
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
	via := ""
	if public && t.proxyFunc != nil {
		if raw := strings.TrimSpace(t.proxyFunc()); validIconProxy(raw) {
			via = raw
		}
	}
	return (&http.Transport{
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        t.tlsConfig,
		TLSHandshakeTimeout:    5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if via != "" {
				// The proxy gets a checked literal address, so its own DNS
				// cannot turn a public name into a private target.
				proxyCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				conn, err := fetchproxy.Dial(proxyCtx, net.JoinHostPort(ips[0].Unmap().String(), port), via)
				cancel()
				if err == nil {
					return conn, nil
				}
			}
			for _, ip := range ips {
				var conn net.Conn
				if conn, err = t.dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port)); err == nil {
					return conn, nil
				}
			}
			return nil, err
		},
	}).RoundTrip(r)
}

func newCustomImportClient(proxyFunc func() string) *http.Client {
	return &http.Client{
		Timeout: customIconImportTimeout,
		Transport: &customImportTransport{
			proxyFunc: proxyFunc,
			lookup:    net.DefaultResolver.LookupNetIP,
			dial:      (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// via already holds the original request, so its length is this hop's number.
			if len(via) > maxCustomIconRedirects {
				return errCustomIconTooManyRedirs
			}
			if _, err := validateCustomImportURL(req.URL.String()); err != nil {
				return errors.Join(errCustomIconBlockedTarget, err)
			}
			return nil
		},
	}
}

func (c *IconCache) customDir() string {
	return filepath.Join(c.dir, customIconDirName)
}

func writePrivateFileAtomic(dir, targetPath string, data []byte) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0700)
	tmp, err := os.CreateTemp(dir, ".custom-icon-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	ok = true
	return nil
}

// hasCustomIcon reports whether a custom icon URL still points to a stored file.
func (c *IconCache) hasCustomIcon(iconURL string) bool {
	info, err := os.Lstat(filepath.Join(c.customDir(), strings.TrimPrefix(iconURL, customIconURLPrefix)))
	return err == nil && info.Mode().IsRegular()
}

func countCustomIconFiles(dir string) int {
	entries, _ := os.ReadDir(dir)
	n := 0
	for _, entry := range entries {
		if _, _, ok := validCustomIconFile(entry.Name()); ok {
			n++
		}
	}
	return n
}

// customIconSaveFailure maps a SaveCustomIcon error to a response, hiding
// internal errors such as file paths.
func customIconSaveFailure(err error) (int, error) {
	switch {
	case errors.Is(err, errCustomIconTooLarge):
		return http.StatusRequestEntityTooLarge, err
	case errors.Is(err, errCustomIconUnsupported), errors.Is(err, errCustomIconUnsafeSVG):
		return http.StatusBadRequest, err
	case errors.Is(err, errCustomIconLimit):
		return http.StatusConflict, err
	}
	return http.StatusInternalServerError, errors.New("保存自定义图标失败")
}

// SaveCustomIcon validates image content by magic bytes / SVG safety rules and writes it
// content-addressed under <IconCache.dir>/custom/<sha256[:32]>.<ext> (0700/0600 atomic).
func (c *IconCache) SaveCustomIcon(data []byte) (fileName, iconURL, format string, size int, err error) {
	ext, err := detectAndValidateCustomIcon(data)
	if err != nil {
		return "", "", "", 0, err
	}
	sum := sha256.Sum256(data)
	fileName = hex.EncodeToString(sum[:16]) + "." + ext
	dir := c.customDir()
	targetPath := filepath.Join(dir, fileName)
	c.customMu.Lock()
	defer c.customMu.Unlock()
	// Re-importing identical content reuses its file and needs no free slot.
	if _, statErr := os.Lstat(targetPath); statErr != nil && countCustomIconFiles(dir) >= maxCustomIconFiles {
		return "", "", "", 0, errCustomIconLimit
	}
	if err := writePrivateFileAtomic(dir, targetPath, data); err != nil {
		return "", "", "", 0, err
	}
	return fileName, CustomIconURL(fileName), ext, len(data), nil
}

// ImportCustomIconURL fetches an image from a validated public or home-LAN HTTP(S) URL
// and persists it locally under custom/.
func (c *IconCache) ImportCustomIconURL(ctx context.Context, rawURL string) (fileName, iconURL, format string, size int, status int, err error) {
	u, err := validateCustomImportURL(rawURL)
	if err != nil {
		return "", "", "", 0, http.StatusBadRequest, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", "", "", 0, http.StatusBadRequest, errors.New("图片链接格式无效")
	}
	req.Header.Set("Accept", "image/png,image/webp,image/jpeg,image/gif,image/x-icon,image/svg+xml,image/*;q=0.8")
	req.Header.Set("User-Agent", "PolicyGate-IconImporter/1.0")
	resp, err := c.customImportClient.Do(req)
	if err != nil {
		if errors.Is(err, errCustomIconBlockedTarget) {
			return "", "", "", 0, http.StatusBadRequest, errCustomIconBlockedTarget
		}
		if errors.Is(err, errCustomIconTooManyRedirs) {
			return "", "", "", 0, http.StatusBadRequest, errCustomIconTooManyRedirs
		}
		return "", "", "", 0, http.StatusBadGateway, errors.New("无法拉取目标图片链接，请检查地址与网络连通性")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", "", 0, http.StatusBadGateway, errors.New("目标地址未返回有效图片（HTTP " + http.StatusText(resp.StatusCode) + "）")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCustomIconBytes+1))
	if err != nil {
		return "", "", "", 0, http.StatusBadGateway, errors.New("读取图片内容失败")
	}
	if len(data) > maxCustomIconBytes {
		return "", "", "", 0, http.StatusRequestEntityTooLarge, errCustomIconTooLarge
	}
	fileName, iconURL, format, size, err = c.SaveCustomIcon(data)
	if err != nil {
		status, err = customIconSaveFailure(err)
		return "", "", "", 0, status, err
	}
	return fileName, iconURL, format, size, http.StatusOK, nil
}

// CustomIconEntry describes one locally stored custom icon under custom/.
type CustomIconEntry struct {
	File      string `json:"file"`
	IconURL   string `json:"icon_url"`
	Format    string `json:"format"`
	Bytes     int64  `json:"bytes"`
	UpdatedAt string `json:"updated_at"`

	modTime time.Time
}

func (c *IconCache) ListCustomIcons() []CustomIconEntry {
	dir := c.customDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []CustomIconEntry{}
	}
	out := make([]CustomIconEntry, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		_, ext, ok := validCustomIconFile(name)
		if !ok {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCustomIconBytes {
			continue
		}
		out = append(out, CustomIconEntry{
			File:      name,
			IconURL:   CustomIconURL(name),
			Format:    ext,
			Bytes:     info.Size(),
			UpdatedAt: info.ModTime().UTC().Format(time.RFC3339),
			modTime:   info.ModTime(),
		})
	}
	slices.SortFunc(out, func(a, b CustomIconEntry) int {
		return cmp.Or(b.modTime.Compare(a.modTime), strings.Compare(a.File, b.File))
	})
	return out
}

func (c *IconCache) ServeCustomIcon(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	_, ext, ok := validCustomIconFile(file)
	if !ok {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid custom icon filename"})
		return
	}
	path := filepath.Join(c.customDir(), file)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxCustomIconBytes {
		auth.WriteJSON(w, http.StatusNotFound, map[string]string{"detail": "Custom icon not found"})
		return
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || len(data) > maxCustomIconBytes {
		auth.WriteJSON(w, http.StatusNotFound, map[string]string{"detail": "Custom icon not found"})
		return
	}
	detected, err := detectAndValidateCustomIcon(data)
	if err != nil || detected != ext {
		auth.WriteJSON(w, http.StatusNotFound, map[string]string{"detail": "Custom icon invalid"})
		return
	}
	w.Header().Set("Content-Type", customIconContentTypes[ext])
	w.Header().Set("Cache-Control", "private, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if ext == "svg" {
		w.Header().Set("Content-Security-Policy", customIconSVGCSP)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (d *DeviceRegistry) handleImportCustomIconURL(r *http.Request, body M) (M, *api.Failure) {
	rawURL := api.S(body, "url")
	fileName, iconURL, format, size, status, err := d.icons.ImportCustomIconURL(r.Context(), rawURL)
	if err != nil {
		return api.Fail(status, err.Error())
	}
	return M{
		"ok":       true,
		"file":     fileName,
		"icon_url": iconURL,
		"format":   format,
		"bytes":    size,
	}, nil
}

func (d *DeviceRegistry) handleUploadCustomIcon(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCustomIconUploadBody)
	if err := r.ParseMultipartForm(maxCustomIconBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			auth.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"detail": errCustomIconTooLarge.Error()})
			return
		}
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "请以 multipart/form-data 上传 file 字段"})
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "缺少上传图片字段 file"})
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxCustomIconBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			auth.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"detail": errCustomIconTooLarge.Error()})
			return
		}
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "读取上传文件失败"})
		return
	}
	if len(data) > maxCustomIconBytes {
		auth.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"detail": errCustomIconTooLarge.Error()})
		return
	}
	fileName, iconURL, format, size, err := d.icons.SaveCustomIcon(data)
	if err != nil {
		status, err := customIconSaveFailure(err)
		auth.WriteJSON(w, status, map[string]string{"detail": err.Error()})
		return
	}
	auth.WriteJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"file":     fileName,
		"icon_url": iconURL,
		"format":   format,
		"bytes":    size,
	})
}

func (d *DeviceRegistry) handleListCustomIcons(_ *http.Request, _ M) (M, *api.Failure) {
	items := d.icons.ListCustomIcons()
	return M{"items": items, "count": len(items)}, nil
}

func (d *DeviceRegistry) handleDeleteCustomIcon(r *http.Request, _ M) (M, *api.Failure) {
	file := r.PathValue("file")
	if _, _, ok := validCustomIconFile(file); !ok {
		return api.Bad("无效的自定义图标文件名")
	}
	targetURL := CustomIconURL(file)
	// Hold the lock through the removal so SetIconOverride cannot assign this
	// icon between the in-use check and the deletion.
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.iconOverrides {
		if v == targetURL {
			return api.Fail(http.StatusConflict, "该图标正在被设备或容器使用，请先更换或恢复默认后再删除")
		}
	}
	path := filepath.Join(d.icons.customDir(), file)
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return M{"ok": true, "deleted": false}, nil
		}
		return api.Fail(http.StatusInternalServerError, "删除自定义图标失败")
	}
	return M{"ok": true, "deleted": true}, nil
}
