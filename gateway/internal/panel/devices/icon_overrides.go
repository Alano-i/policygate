package devices

import (
	"maps"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"unicode"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/store"
)

const iconOverridesFile = "device_icon_overrides.json"

// DeviceIconKey builds the canonical override key for a physical/LAN device IP.
func DeviceIconKey(ip string) string {
	raw := clean(ip)
	if raw == "" {
		return ""
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return "ip:" + addr.Unmap().String()
}

func cleanContainerSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 {
		return ""
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == 0 {
			return ""
		}
	}
	return strings.ToLower(s)
}

// Hosts are free-form agent labels and may be IPv6 or host:port, so the key
// delimiter is escaped inside segments. Segments without ":" or "%" are stored
// unchanged, which keeps existing keys valid.
var (
	containerSegmentEscaper   = strings.NewReplacer("%", "%25", ":", "%3a")
	containerSegmentUnescaper = strings.NewReplacer("%25", "%", "%3a", ":")
)

func unescapeContainerSegment(s string) string {
	if raw := containerSegmentUnescaper.Replace(s); containerSegmentEscaper.Replace(raw) == s {
		return raw
	}
	return s // saved before escaping was introduced
}

// parseContainerIconKey splits the part after "container:". Keys saved before
// escaping may contain extra ":"; those belong to the host because Docker
// container names cannot contain one.
func parseContainerIconKey(rest string) (host, name string) {
	idx := strings.LastIndexByte(rest, ':')
	if idx < 0 {
		return "", ""
	}
	host, name = rest[:idx], rest[idx+1:]
	if strings.Contains(host, ":") {
		return host, name
	}
	return unescapeContainerSegment(host), unescapeContainerSegment(name)
}

// ContainerIconKey builds the canonical override key for a Docker container.
// Normalization ensures DevicesCenter, TrafficDashboard, and Connections always agree.
func ContainerIconKey(host, name string) string {
	h := cleanContainerSegment(host)
	n := cleanContainerSegment(name)
	if h == "" || n == "" {
		return ""
	}
	return "container:" + containerSegmentEscaper.Replace(h) + ":" + containerSegmentEscaper.Replace(n)
}

func resolveIconOverrideKey(kind, ip, containerHost, containerName string) (string, *api.Failure) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" {
		if strings.TrimSpace(containerHost) != "" || strings.TrimSpace(containerName) != "" {
			k = "container"
		} else {
			k = "device"
		}
	}
	switch k {
	case "device":
		key := DeviceIconKey(ip)
		if key == "" {
			return "", &api.Failure{Status: 400, Detail: "请提供有效的设备 IP 地址"}
		}
		return key, nil
	case "container":
		key := ContainerIconKey(containerHost, containerName)
		if key == "" {
			return "", &api.Failure{Status: 400, Detail: "请提供有效的容器宿主机与容器名称"}
		}
		return key, nil
	default:
		return "", &api.Failure{Status: 400, Detail: "无效的目标类型，仅支持 device 或 container"}
	}
}

func (d *DeviceRegistry) loadIconOverrides() map[string]string {
	out := map[string]string{}
	if file, err := store.OpenFile(d.DataDir, iconOverridesFile); err == nil {
		_ = file.Chmod(0600)
		_ = file.Close()
	}
	var raw map[string]string
	if store.ReadJSON(d.DataDir, iconOverridesFile, &raw) != nil {
		return out
	}
	for k, v := range raw {
		normalizedURL, ok := NormalizeSafeIconURL(v)
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if strings.HasPrefix(key, "ip:") {
			if canonical := DeviceIconKey(strings.TrimPrefix(key, "ip:")); canonical != "" {
				out[canonical] = normalizedURL
			}
		} else if strings.HasPrefix(key, "container:") {
			if canonical := ContainerIconKey(parseContainerIconKey(strings.TrimPrefix(key, "container:"))); canonical != "" {
				out[canonical] = normalizedURL
			}
		} else if canonical := DeviceIconKey(key); canonical != "" {
			out[canonical] = normalizedURL
		}
	}
	return out
}

func (d *DeviceRegistry) SetIconOverride(kind, ip, containerHost, containerName, rawIconURL string) (string, string, *api.Failure) {
	key, fail := resolveIconOverrideKey(kind, ip, containerHost, containerName)
	if fail != nil {
		return "", "", fail
	}
	iconURL, ok := NormalizeSafeIconURL(rawIconURL)
	if !ok {
		return "", "", &api.Failure{Status: 400, Detail: "无效的图标路径，仅允许使用受控站内图标地址"}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Checked under the lock shared with handleDeleteCustomIcon, so a saved
	// override never points to an icon that was just deleted.
	if strings.HasPrefix(iconURL, customIconURLPrefix) && !d.icons.hasCustomIcon(iconURL) {
		return "", "", &api.Failure{Status: 409, Detail: "该自定义图标已被删除，请重新选择或导入"}
	}
	next := maps.Clone(d.iconOverrides)
	if next == nil {
		next = map[string]string{}
	}
	next[key] = iconURL
	if store.WriteJSON(filepath.Join(d.DataDir, iconOverridesFile), next) != nil {
		return "", "", &api.Failure{Status: 500, Detail: "保存自定义图标失败"}
	}
	d.iconOverrides = next
	return key, iconURL, nil
}

func (d *DeviceRegistry) DeleteIconOverride(kind, ip, containerHost, containerName string) (string, bool, *api.Failure) {
	key, fail := resolveIconOverrideKey(kind, ip, containerHost, containerName)
	if fail != nil {
		return "", false, fail
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, exists := d.iconOverrides[key]; !exists {
		return key, false, nil
	}
	next := maps.Clone(d.iconOverrides)
	delete(next, key)
	if store.WriteJSON(filepath.Join(d.DataDir, iconOverridesFile), next) != nil {
		return "", false, &api.Failure{Status: 500, Detail: "移除自定义图标失败"}
	}
	d.iconOverrides = next
	return key, true, nil
}

func (d *DeviceRegistry) handleIconOverride(r *http.Request, body M) (M, *api.Failure) {
	q := r.URL.Query()
	kind := api.Or(api.S(body, "kind"), q.Get("kind"))
	ip := api.Or(api.S(body, "ip"), q.Get("ip"))
	host := api.Or(api.S(body, "container_host"), q.Get("container_host"))
	name := api.Or(api.S(body, "container_name"), q.Get("container_name"))

	if r.Method == http.MethodDelete {
		key, removed, fail := d.DeleteIconOverride(kind, ip, host, name)
		if fail != nil {
			return nil, fail
		}
		return M{"ok": true, "key": key, "removed": removed}, nil
	}
	key, iconURL, fail := d.SetIconOverride(kind, ip, host, name, api.S(body, "icon_url"))
	if fail != nil {
		return nil, fail
	}
	return M{"ok": true, "key": key, "icon_url": iconURL}, nil
}
