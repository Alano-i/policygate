package dns

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
	"policygate/gateway/internal/panel/store"
)

const rewritesFile = "dns_rewrites.json"
const upstreamsFile = "dns_upstreams.json"

func (m *Manager) saveMirror(path string, data api.M) error {
	if path == "upstreams" {
		var u gateway.DNSUpstreams
		u.Upstream = api.S(data, "upstream")
		u.FallbackUpstreams = api.Strings(data["fallback_upstreams"])
		if u.Validate() != nil {
			return os.ErrInvalid
		}
		return store.WriteJSON(filepath.Join(m.DataDir, upstreamsFile), u)
	}
	var items []gateway.DNSRewrite
	raw, _ := json.Marshal(data["items"])
	if json.Unmarshal(raw, &items) != nil || gateway.ValidateDNSRewrites(items) != nil {
		return os.ErrInvalid
	}
	return store.WriteJSON(filepath.Join(m.DataDir, rewritesFile), items)
}

// Commit the desired pooled state before sending it to the primary. Keep
// this snapshot on transport failure so /sync can safely replay the edit.
func (m *Manager) mutatePool(ctx context.Context, p provider, path, method string, body, result api.M) (api.M, *api.Failure) {
	if path == "rewrites" {
		data, _, err := m.snapshot(ctx, path)
		if err != nil {
			return api.Fail(502, "无法读取内置 DNS 重写快照，请检查主网关后重试")
		}
		pair := func(v api.M) *gateway.DNSRewrite {
			return &gateway.DNSRewrite{Domain: api.S(v, "domain"), Answer: api.S(v, "answer")}
		}
		var target, update *gateway.DNSRewrite
		switch method {
		case "POST":
			update = pair(body)
		case "DELETE":
			target = pair(body)
		case "PUT":
			target, update = pair(api.Obj(body["target"])), pair(api.Obj(body["update"]))
		}
		current, _ := data["items"].([]gateway.DNSRewrite)
		items, e := gateway.EditDNSRewrites(current, target, update)
		if e != nil {
			return api.Bad("重写记录无效、冲突或已变更，请刷新后重试")
		}
		if store.WriteJSON(filepath.Join(m.DataDir, rewritesFile), items) != nil {
			return api.Fail(500, "保存 DNS 重写快照失败，请检查目录权限后重试")
		}
		if update != nil {
			result["item"] = api.M{"domain": update.Domain, "answer": update.Answer, "enabled": true}
		}
	} else {
		u := gateway.DNSUpstreams{Upstream: api.S(body, "upstream"), FallbackUpstreams: api.Strings(body["fallback_upstreams"])}
		if e := u.Validate(); e != nil {
			return api.Bad(formatUpstreamInvalidError(e.Error()))
		}
		if store.WriteJSON(filepath.Join(m.DataDir, upstreamsFile), u) != nil {
			return api.Fail(500, "保存 DNS 上游快照失败，请检查目录权限后重试")
		}
		result["upstream"], result["fallback_upstreams"], result["upstreams_source"] = u.Upstream, u.FallbackUpstreams, "file"
	}
	data, _, e := m.snapshot(ctx, path)
	if e != nil {
		return api.Fail(500, "读取 DNS 快照失败，请检查存储后重试同步")
	}
	endpoint := "/v1/dns/" + path
	if path == "rewrites" {
		endpoint += "/sync"
	}
	out, err := p.driver.Call(ctx, "PUT", endpoint, data)
	if err != nil || out["ok"] != true {
		if path == "upstreams" && errors.Is(err, gwdriver.ErrInvalid) {
			if m.saveMirror(path, p.status) != nil {
				return api.Fail(502, "主网关拒绝 DNS 上游且快照恢复失败，请修正上游后重试")
			}
			return api.Bad(formatUpstreamInvalidError(api.S(out, "error")))
		}
		return api.Fail(502, "已保存 DNS 快照，主网关未确认，请检查服务后重试同步")
	}
	return m.fan(ctx, result, "", path)
}

// Bootstrap from the authoritative primary before first sync. An unreadable
// snapshot must never turn into a request to delete all records.
func (m *Manager) snapshot(ctx context.Context, path string) (api.M, string, error) {
	if path == "rewrites" {
		var items []gateway.DNSRewrite
		err := store.ReadJSON(m.DataDir, rewritesFile, &items)
		if os.IsNotExist(err) {
			data, e := m.Primary().Call(ctx, "GET", "/v1/dns/rewrites", nil)
			if e != nil || m.saveMirror(path, data) != nil {
				return nil, "", os.ErrInvalid
			}
			err = store.ReadJSON(m.DataDir, rewritesFile, &items)
		}
		if err != nil || gateway.ValidateDNSRewrites(items) != nil {
			return nil, "", os.ErrInvalid
		}
		return api.M{"items": items}, gateway.DNSDigest(items), nil
	}
	var u gateway.DNSUpstreams
	err := store.ReadJSON(m.DataDir, upstreamsFile, &u)
	if os.IsNotExist(err) {
		data, e := m.Primary().Call(ctx, "GET", "/v1/dns/status", nil)
		if e != nil || m.saveMirror(path, data) != nil {
			return nil, "", os.ErrInvalid
		}
		err = store.ReadJSON(m.DataDir, upstreamsFile, &u)
	}
	if err != nil || u.Validate() != nil {
		return nil, "", os.ErrInvalid
	}
	return api.M{"upstream": u.Upstream, "fallback_upstreams": u.FallbackUpstreams}, gateway.DNSDigest(u), nil
}

func (m *Manager) syncOne(ctx context.Context, g gwdriver.GatewayEntry, only string) error {
	if g.Maintenance || !g.Enabled || g.Driver != "native_agent" {
		return gwdriver.ErrOffline
	}
	d := m.ForCurrent(g.Runtime(m.Runtime()))
	status, err := d.Call(ctx, "GET", "/v1/dns/status", nil)
	if err != nil {
		return err
	}
	if status["enabled"] != true {
		return errDisabled
	}
	if only == "cache/clear" {
		_, err = d.Call(ctx, "POST", "/v1/dns/cache/clear", nil)
		return err
	}
	for _, path := range []string{"rewrites", "upstreams"} {
		if only != "" && path != only {
			continue
		}
		data, hash, e := m.snapshot(ctx, path)
		if e != nil {
			return e
		}
		if status[path+"_sha256"] == hash {
			continue
		}
		endpoint := "/v1/dns/" + path
		if path == "rewrites" {
			endpoint += "/sync"
		}
		out, e := d.Call(ctx, "PUT", endpoint, data)
		if e != nil || out["ok"] != true {
			return gwdriver.ErrUnavailable
		}
	}
	return nil
}

var errDisabled = errors.New("内置 DNS 未启用")

func (m *Manager) SyncGateway(ctx context.Context, g gwdriver.GatewayEntry) error {
	m.writes.Lock()
	defer m.writes.Unlock()
	err := m.syncOne(ctx, g, "")
	if errors.Is(err, errDisabled) {
		p := m.resolveRuntime(ctx, false, false, m.Runtime())
		if p.effective == "adguard" || p.configured == "disabled" || p.configured == "auto" && p.status["enabled"] == false {
			return nil
		}
	}
	return err
}

func (m *Manager) fan(ctx context.Context, out api.M, id, path string) (api.M, *api.Failure) {
	defer m.Refresh()
	targets := m.Targets(false)
	if id != "" && id != "all" {
		targets = slices.DeleteFunc(targets, func(g gwdriver.GatewayEntry) bool { return g.ID != id })
	}
	if len(targets) == 0 || targets[0].Driver != "native_agent" {
		return api.Bad("请选择已启用的原生网关")
	}
	statuses := api.M{}
	partial := false
	rows := gwdriver.Each(ctx, targets, 8*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) error {
		if path != "" && g.ID == gwdriver.PrimaryID {
			return nil
		}
		return m.syncOne(ctx, g, path)
	})
	for i, e := range rows {
		g := targets[i]
		row := api.M{"ok": true, "status": "synced"}
		if e == errDisabled && id == "" {
			row["status"] = "disabled"
		} else if e != nil {
			if g.ID == gwdriver.PrimaryID {
				return api.Fail(502, "主网关内置 DNS 同步失败，请检查服务后重试同步")
			}
			partial = true
			cause := "内置 DNS 不可用，请检查网络与服务后重试同步"
			if g.Maintenance {
				cause = "维护中，退出维护后请同步 DNS"
			}
			row = api.M{"ok": false, "status": "pending_sync", "error": cause}
		}
		statuses[g.ID] = row
	}
	out["dns_sync_status"], out["partial_sync"] = statuses, partial
	return out, nil
}

func (m *Manager) syncRoute(r *http.Request, b api.M) (api.M, *api.Failure) {
	m.writes.Lock()
	defer m.writes.Unlock()
	id := api.Or(api.S(b, "gateway_id"), r.URL.Query().Get("gateway_id"))
	return m.fan(r.Context(), api.M{"ok": true}, id, "")
}

func (m *Manager) StatusFor(ctx context.Context, id string) api.M {
	rt, ok := m.Select(id)
	if !ok {
		return nil
	}
	if id != gwdriver.PrimaryID && id != "" {
		rt.DNSProvider = "builtin"
	}
	return m.status(ctx, m.resolveRuntime(ctx, false, false, rt))
}

func (m *Manager) readPool(r *http.Request, path, id string) (api.M, *api.Failure) {
	if id != "all" {
		rt, ok := m.Select(id)
		if !ok {
			return api.Bad("未找到指定网关，请刷新列表")
		}
		if path == "status" {
			return m.StatusFor(r.Context(), id), nil
		}
		if id != gwdriver.PrimaryID {
			rt.DNSProvider = "builtin"
		}
		p := m.resolveRuntime(r.Context(), false, false, rt)
		return m.query(r, p, p.effective == "disabled" || p.effective == "adguard" && p.agh.base == "")
	}
	targets := m.Targets(false)
	type response struct {
		row  api.M
		fail *api.Failure
	}
	rows := gwdriver.Each(r.Context(), targets, 6*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) response {
		if path == "status" {
			return response{m.StatusFor(ctx, g.ID), nil}
		}
		rt := g.Runtime(m.Runtime())
		rt.DNSProvider = "builtin"
		row, f := m.query(r.WithContext(ctx), m.resolveRuntime(ctx, false, false, rt), false)
		return response{row, f}
	})
	statuses := api.M{}
	items := []api.M{}
	total, scanned := 0, 0
	for i, v := range rows {
		g := targets[i]
		if v.fail != nil {
			if v.fail.Status == 422 {
				return nil, v.fail
			}
			statuses[g.ID] = api.M{"error": v.fail.Detail}
			continue
		}
		if path == "status" {
			statuses[g.ID] = v.row
			continue
		}
		list, _ := v.row["items"].([]api.M)
		for _, row := range list {
			row["gateway_id"], row["gateway_name"] = g.ID, g.Name
			items = append(items, row)
		}
		total += api.Int(v.row["total"])
		scanned += api.Int(v.row["scanned_count"])
	}
	if path == "status" {
		return api.M{"gateways": statuses}, nil
	}
	slices.SortStableFunc(items, func(a, b api.M) int {
		x, _ := time.Parse(time.RFC3339Nano, api.S(a, "time"))
		y, _ := time.Parse(time.RFC3339Nano, api.S(b, "time"))
		return y.Compare(x)
	})
	oldest := ""
	if total > len(items) && len(items) > 0 {
		oldest = api.S(items[len(items)-1], "time")
	}
	return api.M{"configured": true, "mode": api.Or(r.URL.Query().Get("mode"), "fast"), "items": items, "total": total, "scanned_count": scanned, "oldest": oldest, "errors": statuses}, nil
}
