package publish

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

const (
	selectorSyncTimeout    = 3 * time.Second
	selectorSyncRetryDelay = 250 * time.Millisecond
)

type selectorDefaultChange struct {
	Group  string
	Before string
	After  string
}

type prevGroupMeta struct {
	typ   string
	first string
}

// detectChangedSelectorDefaults 对比上一版已发布 rules.json 与本次新编译 rules.json 中的场景组（groups），
// 仅筛选本次发布中类型生效为 selector 且第 1 项（★ 首选项）发生变化的已存在场景组，并校验其在 sing-box 渲染产物中实际可用。
func detectChangedSelectorDefaults(prevLiveRules, nextRules api.M, singboxRendered string) []selectorDefaultChange {
	if len(prevLiveRules) == 0 || len(nextRules) == 0 {
		return nil
	}
	prevNorm := normalize(prevLiveRules)
	nextNorm := normalize(nextRules)

	prevGroups := map[string]prevGroupMeta{}
	for _, raw := range api.Arr(prevNorm["groups"]) {
		g := api.Obj(raw)
		id := strings.TrimSpace(api.S(g, "id"))
		if id == "" {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(api.Or(api.S(g, "type"), "selector")))
		children := api.Strings(g["children"])
		first := ""
		if len(children) > 0 {
			first = children[0]
		}
		prevGroups[id] = prevGroupMeta{typ: typ, first: first}
	}

	var sbSelectors map[string]map[string]bool
	if strings.TrimSpace(singboxRendered) != "" {
		var sbDoc struct {
			Outbounds []struct {
				Type      string   `json:"type"`
				Tag       string   `json:"tag"`
				Outbounds []string `json:"outbounds"`
			} `json:"outbounds"`
		}
		if json.Unmarshal([]byte(singboxRendered), &sbDoc) == nil {
			sbSelectors = make(map[string]map[string]bool, len(sbDoc.Outbounds))
			for _, ob := range sbDoc.Outbounds {
				if strings.EqualFold(ob.Type, "selector") && ob.Tag != "" {
					members := make(map[string]bool, len(ob.Outbounds))
					for _, m := range ob.Outbounds {
						members[m] = true
					}
					sbSelectors[ob.Tag] = members
				}
			}
		}
	}

	var changes []selectorDefaultChange
	for _, raw := range api.Arr(nextNorm["groups"]) {
		g := api.Obj(raw)
		id := strings.TrimSpace(api.S(g, "id"))
		if id == "" {
			continue
		}
		nextType := strings.ToLower(strings.TrimSpace(api.Or(api.S(g, "type"), "selector")))
		if nextType != "selector" {
			continue
		}
		nextChildren := api.Strings(g["children"])
		if len(nextChildren) == 0 || strings.TrimSpace(nextChildren[0]) == "" {
			continue
		}
		nextFirst := nextChildren[0]

		prev, existed := prevGroups[id]
		// 已存在的 selector 场景组若 ★ 首选项未发生变化，严禁重置运行时选择；
		// 新增或刚从 urltest/fallback 切换为 selector 的场景组则同步首选项（同时清理 cache.db 可能残留的同名旧记录）。
		if existed && prev.typ == "selector" && prev.first == nextFirst {
			continue
		}

		if sbSelectors != nil {
			members, ok := sbSelectors[id]
			if !ok || !members[nextFirst] {
				continue
			}
		}

		changes = append(changes, selectorDefaultChange{
			Group:  id,
			Before: prev.first,
			After:  nextFirst,
		})
	}
	return changes
}

func switchGatewaySelector(ctx context.Context, rt config.Runtime, group, target string) error {
	baseURL := strings.TrimRight(strings.TrimSpace(rt.GatewayAPIURL), "/")
	reqCtx, cancel := context.WithTimeout(ctx, selectorSyncTimeout)
	defer cancel()
	req, err := gwdriver.Request(reqCtx, "PUT", baseURL+"/proxies/"+url.PathEscape(group), api.M{"name": target})
	if err != nil {
		return err
	}
	maps.Copy(req.Header, gwdriver.Bearer(rt.GatewayAPISecret))
	return gwdriver.JSON(gwdriver.Client(selectorSyncTimeout), req, nil)
}

func (s *Service) validSelectorGeneration() bool {
	return s.Drivers == nil || s.Settings == nil || s.Settings.Generation() == s.generation
}

func (s *Service) withGenerationCancel(parent context.Context) (context.Context, context.CancelFunc) {
	if s.Drivers == nil || s.Settings == nil {
		return context.WithCancel(parent)
	}
	ctx, cancel := context.WithCancel(parent)
	if !s.validSelectorGeneration() {
		cancel()
		return ctx, cancel
	}
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !s.validSelectorGeneration() {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

func (s *Service) syncSelectorDefaults(ctx context.Context, changes []selectorDefaultChange, logFn func(int, string, string)) []api.M {
	if len(changes) == 0 || s == nil || s.State == nil || !s.validSelectorGeneration() {
		return nil
	}
	rt := s.Runtime()
	if strings.EqualFold(strings.TrimSpace(rt.DeploymentMode), "client_only") || !gwdriver.ValidURL(strings.TrimSpace(rt.GatewayAPIURL)) {
		return nil
	}
	retryWait := s.selectorRetryDelay
	if retryWait <= 0 {
		retryWait = selectorSyncRetryDelay
	}
	genCtx, genCancel := s.withGenerationCancel(ctx)
	defer genCancel()

	results := make([]api.M, 0, len(changes))
	for _, ch := range changes {
		if genCtx.Err() != nil || !s.validSelectorGeneration() {
			break
		}
		err := switchGatewaySelector(genCtx, rt, ch.Group, ch.After)
		if err != nil && genCtx.Err() == nil && s.validSelectorGeneration() {
			timer := time.NewTimer(retryWait)
			select {
			case <-genCtx.Done():
				timer.Stop()
			case <-timer.C:
				if s.validSelectorGeneration() {
					err = switchGatewaySelector(genCtx, rt, ch.Group, ch.After)
				}
			}
		}
		if genCtx.Err() != nil && !s.validSelectorGeneration() {
			break
		}
		if err == nil {
			if logFn != nil {
				logFn(5, "info", fmt.Sprintf("已同步策略组「%s」运行时首选项 → %s", ch.Group, ch.After))
			}
			results = append(results, api.M{"group": ch.Group, "from": ch.Before, "to": ch.After, "ok": true})
		} else {
			if logFn != nil {
				logFn(5, "warn", fmt.Sprintf("策略组「%s」运行时首选项同步未就绪，可在实时总览手动切换", ch.Group))
			}
			results = append(results, api.M{"group": ch.Group, "from": ch.Before, "to": ch.After, "ok": false})
		}
	}
	return results
}
