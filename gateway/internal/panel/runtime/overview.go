package runtime

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
	"policygate/gateway/pkg/render"
)

func Clash(ctx context.Context, v config.Runtime, path string, timeout time.Duration) (api.M, error) {
	if !gwdriver.ValidURL(v.GatewayAPIURL) || v.DeploymentMode == "client_only" {
		return nil, gwdriver.ErrUnavailable
	}
	r, e := http.NewRequestWithContext(ctx, "GET", v.GatewayAPIURL+"/"+path, nil)
	if e != nil {
		return nil, e
	}
	r.Header = gwdriver.Bearer(v.GatewayAPISecret)
	var out api.M
	e = gwdriver.JSON(gwdriver.Client(timeout), r, &out)
	api.Redact(out, v.GatewayAPISecret)
	return out, e
}

func (s *Service) delay(r *http.Request, b api.M) (api.M, *api.Failure) {
	rt := s.Runtime()
	target, typed := b["url"].(string)
	if !typed && b["url"] != nil {
		return api.Fail(422, "测速 URL 无效")
	}
	target = api.Or(target, rt.DelayTestURL)
	ms := api.Int(api.Default(b["timeout_ms"], 5000))
	names := api.Arr(b["names"])
	if len(names) == 0 || ms < 500 || ms > 30000 || !config.ValidDelayURL(target) {
		return api.Fail(422, "测速参数无效")
	}
	for _, n := range names {
		if _, ok := n.(string); !ok {
			return api.Fail(422, "节点名称无效")
		}
	}
	proxies := proxyMetadata(r, rt)
	results := probeDelays(r, rt, api.Strings(names), ms, func(name string) string {
		if isDirect(proxies, name) {
			return rt.DirectDelayTestURL
		}
		return target
	})
	if s.OnDelaySample != nil {
		samples := map[string]*int{}
		for name, result := range results {
			if !Sampleable(name, api.Obj(proxies[name])) {
				continue
			}
			samples[name] = nil
			if delay := api.Int(api.Obj(result)["delay_ms"]); delay > 0 {
				samples[name] = &delay
			}
			if len(samples) == 500 {
				break
			}
		}
		s.OnDelaySample(samples)
	}
	return api.M{"results": results}, nil
}

// Sampleable restricts both manual and scheduled history to real proxy leaves.
func Sampleable(name string, p api.M) bool {
	if p == nil || name == "" || p["all"] != nil || api.S(p, "now") != "" {
		return false
	}
	for _, v := range []string{name, api.S(p, "type")} {
		switch strings.ToLower(v) {
		case "direct", "reject", "rejectdrop", "reject-drop", "block", "pass", "selector", "urltest", "url-test", "fallback", "loadbalance", "load-balance", "relay", "compatible":
			return false
		}
	}
	return true
}

func latest(p api.M) (any, any) {
	h := api.Arr(p["history"])
	if len(h) == 0 {
		return nil, nil
	}
	last := api.Obj(h[len(h)-1])
	if d := api.Int(last["delay"]); d > 0 {
		return d, last["time"]
	}
	return nil, last["time"]
}

// LiveExit follows the current selector chain in a single Clash snapshot.
func LiveExit(proxies api.M, target string) (now, node string, delay any) {
	group := api.Obj(proxies[target])
	if group == nil {
		return "", "", nil
	}
	now = api.S(group, "now")
	node = resolveProxy(proxies, target)
	delay, _ = latest(api.Obj(proxies[node]))
	if delay == nil {
		delay, _ = latest(group)
	}
	return
}

func normalizeConfiguredGroupType(raw, defaultType string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "fallback":
		return "fallback"
	case "urltest", "url-test":
		return "urltest"
	case "selector", "select":
		return "selector"
	default:
		return defaultType
	}
}

var strippedSystemPolicyNames = map[string]string{
	"手动选择": "🐸 手动选择",
	"自动选择": "♻️ 自动选择",
	"延迟辅助": "🍃 延迟辅助",
	"全球直连": "🎯 全球直连",
}

func Topology(proxies, policy api.M) ([]api.M, api.M) {
	groups := []api.M{}
	leaf := api.M{}
	categories := map[string]string{}
	type policyGroupMeta struct {
		canonicalName string
		kind          string
		policyType    string
		icon          any
	}
	metaByName := map[string]policyGroupMeta{}
	exactPolicyNames := map[string]bool{}
	for _, v := range api.Arr(policy["scenes"]) {
		if n := api.S(api.Obj(v), "name"); n != "" {
			exactPolicyNames[n] = true
		}
	}
	for _, v := range api.Arr(api.Obj(policy["regions"])["list"]) {
		if n := api.S(api.Obj(v), "name"); n != "" {
			exactPolicyNames[n] = true
		}
	}

	stripEnabled := api.Obj(policy["group_icons"])["strip_emoji"] == true
	order := []string{}
	add := func(name, kind string) {
		if categories[name] == "" && len(api.Arr(api.Obj(proxies[name])["all"])) > 0 {
			categories[name] = kind
			order = append(order, name)
		}
	}
	registerPolicyGroup := func(name, kind, pType string, icon any) {
		if name == "" {
			return
		}
		meta := policyGroupMeta{canonicalName: name, kind: kind, policyType: pType, icon: icon}
		metaByName[name] = meta
		stripped := render.StripLeadingGroupEmoji(name)
		hasAlias := false
		if stripEnabled && stripped != "" && stripped != name && !exactPolicyNames[stripped] && metaByName[stripped].canonicalName == "" {
			metaByName[stripped] = meta
			hasAlias = true
		}
		if len(api.Arr(api.Obj(proxies[name])["all"])) > 0 {
			add(name, kind)
		} else if hasAlias && len(api.Arr(api.Obj(proxies[stripped])["all"])) > 0 {
			add(stripped, kind)
		}
	}

	for _, v := range api.Arr(policy["scenes"]) {
		sc := api.Obj(v)
		name := api.S(sc, "name")
		if name != "" {
			registerPolicyGroup(name, "scene", normalizeConfiguredGroupType(api.S(sc, "type"), "selector"), sc["icon"])
		}
	}
	for _, v := range api.Arr(api.Obj(policy["regions"])["list"]) {
		reg := api.Obj(v)
		name := api.S(reg, "name")
		if name != "" && metaByName[name].canonicalName == "" {
			registerPolicyGroup(name, "region", normalizeConfiguredGroupType(api.S(reg, "type"), "fallback"), reg["icon"])
		}
	}
	names := slices.Sorted(maps.Keys(proxies))
	for _, name := range names {
		p := api.Obj(proxies[name])
		if p == nil {
			continue
		}
		if len(api.Arr(p["all"])) > 0 {
			isHelper := strings.HasPrefix(name, "🍃") || (stripEnabled && name == "延迟辅助" && !exactPolicyNames["延迟辅助"])
			if name != "GLOBAL" && !isHelper {
				add(name, "utility")
			}
			continue
		}
		delay, at := latest(p)
		leaf[name] = api.M{"name": name, "type": api.S(p, "type"), "delay": delay, "alive": alive(p, delay), "last_tested_at": at}
	}
	for _, name := range names {
		add(name, "system")
	}
	for _, name := range order {
		p := api.Obj(proxies[name])
		node := resolveProxy(proxies, name)
		end := api.Obj(proxies[node])
		d, _ := latest(end)
		own, _ := latest(p)
		rtType := api.S(p, "type")
		meta := metaByName[name]
		pType := meta.policyType
		if pType == "" {
			pType = normalizeConfiguredGroupType(rtType, "")
		}
		canonical := meta.canonicalName
		if canonical == "" && stripEnabled && !exactPolicyNames[name] {
			canonical = strippedSystemPolicyNames[name]
		}
		entry := api.M{
			"name":          name,
			"type":          rtType,
			"category":      categories[name],
			"now":           api.S(p, "now"),
			"all":           p["all"],
			"resolved_node": node,
			"delay":         api.Default(own, d),
			"alive":         alive(end, api.Default(d, own)),
			"selectable":    strings.EqualFold(rtType, "selector"),
		}
		if pType != "" {
			entry["policy_type"] = pType
		}
		if canonical != "" && canonical != name {
			entry["policy_name"] = canonical
		}
		if meta.icon != nil && meta.icon != "" {
			entry["icon"] = meta.icon
		}
		groups = append(groups, entry)
	}
	return groups, leaf
}

func alive(p api.M, delay any) bool {
	if v, ok := p["alive"].(bool); ok {
		return v
	}
	switch strings.ToLower(api.S(p, "type")) {
	case "direct", "block", "reject":
		return true
	}
	return delay != nil
}

func (s *Service) overview(r *http.Request, _ api.M) (api.M, *api.Failure) {
	gen := s.Settings.Generation()
	rt := s.Runtime()
	out := api.M{
		"online":               false,
		"clash_mode":           "",
		"clash_mode_supported": false,
		"version":              nil,
		"momo_api_url":         rt.GatewayAPIURL,
		"gateway_api_url":      rt.GatewayAPIURL,
		"gateway_driver":       rt.GatewayDriver,
		"deployment_mode":      rt.DeploymentMode,
		"gateway_configured":   rt.GatewayAPIURL != "",
		"groups":               []any{},
		"proxies":              api.M{},
		"connections_count":    0,
		"upload_total":         0,
		"download_total":       0,
		"memory_bytes":         0,
		"failover_logs":        []any{},
		"error":                nil,
	}
	if rt.GatewayAPIURL == "" || rt.DeploymentMode == "client_only" {
		return out, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var data [5]api.M
	var wg sync.WaitGroup
	for i, path := range []string{"version", "proxies", "connections", "/v1/logs?source=all&tail=30", "configs"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if i == 3 {
				d := s.ForCurrent(rt)
				if d.Metadata()["control_available"] == true {
					data[i], _ = d.Call(ctx, "GET", path, nil)
				}
			} else if path == "configs" {
				data[i], _ = Clash(ctx, rt, path, 900*time.Millisecond)
			} else {
				data[i], _ = Clash(ctx, rt, path, 5*time.Second)
			}
		}()
	}
	wg.Wait()
	out["clash_mode"], out["clash_mode_supported"] = modeStatus(data[4])
	proxies := api.Obj(data[1]["proxies"])
	if data[0] != nil {
		out["version"] = api.S(data[0], "version")
		s.Kernel.RecordClash(gen, api.S(data[0], "version"))
	}
	out["online"] = data[0] != nil || proxies != nil
	if out["online"] == false {
		out["error"] = "无法连接到网关 Clash API"
	}
	var policy api.M
	if s.DataDir != "" {
		s.Live.RLock()
		liveBytes, liveErr := store.ReadFile(s.DataDir, "live/policy.yaml")
		s.Live.RUnlock()
		if liveErr == nil && len(liveBytes) > 0 {
			_ = yaml.Unmarshal(liveBytes, &policy)
		}
	}
	if len(policy) == 0 && s.PolicyStore != nil {
		s.Draft.RLock()
		policy, _, _ = s.Policy()
		s.Draft.RUnlock()
	}
	out["groups"], out["proxies"] = Topology(proxies, policy)
	if gi := api.Obj(policy["group_icons"]); len(gi) > 0 {
		out["group_icons"] = gi
	}
	c := data[2]
	out["connections_count"] = len(api.Arr(c["connections"]))
	out["upload_total"] = api.Int(c["uploadTotal"])
	out["download_total"] = api.Int(c["downloadTotal"])
	out["memory_bytes"] = api.Int(c["memory"])
	logs := []api.M{}
	redact := s.Config.CollectSecrets()
	for _, v := range api.Arr(data[3]["entries"]) {
		entry := api.Obj(v)
		src := api.Or(api.S(entry, "source"), "agent")
		msg := redact(api.S(entry, "message"))
		logs = append(logs, api.M{
			"source":    src,
			"level":     api.Or(api.S(entry, "level"), "info"),
			"timestamp": api.S(entry, "timestamp"),
			"message":   msg,
			"raw":       "[" + src + "] " + msg,
		})
	}
	slices.Reverse(logs)
	out["failover_logs"] = logs[:min(len(logs), 30)]
	return out, nil
}
