package runtime

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/gwdriver"
)

func normalizeMode(raw string) string {
	switch mode := strings.ToLower(raw); mode {
	case "rule", "global", "direct":
		return mode
	default:
		return ""
	}
}

func modeStatus(data api.M) (string, bool) {
	mode := normalizeMode(api.S(data, "mode"))
	if _, exists := data["mode-list"]; exists {
		modes := api.Strings(data["mode-list"])
		for _, target := range []string{"rule", "global", "direct"} {
			if !slices.ContainsFunc(modes, func(value string) bool { return normalizeMode(value) == target }) {
				return mode, false
			}
		}
	}
	return mode, mode != ""
}

func (s *Service) mode(r *http.Request, b api.M) (api.M, *api.Failure) {
	id := api.Or(r.URL.Query().Get("gateway_id"), s.ActiveID())
	rt, found := s.Select(id)
	if !found {
		return api.Bad("未找到指定网关，请刷新列表")
	}
	var requested string
	if r.Method == http.MethodPatch {
		raw, _ := b["mode"].(string)
		requested = normalizeMode(raw)
		if requested == "" || len(b) != 1 {
			return api.Fail(400, "运行模式仅支持 rule、global 或 direct")
		}
		if rt.DeploymentMode == "client_only" || !gwdriver.ValidURL(rt.GatewayAPIURL) {
			return api.Fail(502, "未配置可用的代理网关")
		}
		req, err := gwdriver.Request(r.Context(), "PATCH", rt.GatewayAPIURL+"/configs", api.M{"mode": requested})
		if err != nil {
			return api.Fail(502, "网关地址无效")
		}
		req.Header = gwdriver.Bearer(rt.GatewayAPISecret)
		req.Header.Set("Content-Type", "application/json")
		if gwdriver.JSON(gwdriver.Client(3*time.Second), req, nil) != nil {
			return api.Fail(502, "无法切换运行模式，请检查网关连接与 Clash API 设置")
		}
	}
	// A successful PATCH can still mean the requested mode was ignored.
	data, err := Clash(r.Context(), rt, "configs", 2*time.Second)
	if err != nil {
		return api.Fail(502, "无法读取运行模式，请检查网关连接与 Clash API 设置")
	}
	mode, supported := modeStatus(data)
	if requested != "" && mode != requested {
		return api.Fail(502, "网关未切换到指定模式，请检查运行配置中的模式规则")
	}
	if requested != "" && s.Replicate(r.Context(), id, func(ctx context.Context, v config.Runtime) error {
		if v.GatewayAPIURL == "" {
			return nil
		}

		req, err := gwdriver.Request(ctx, "PATCH", v.GatewayAPIURL+"/configs", api.M{"mode": requested})
		if err != nil {
			return err
		}
		req.Header = gwdriver.Bearer(v.GatewayAPISecret)
		req.Header.Set("Content-Type", "application/json")
		return gwdriver.JSON(gwdriver.Client(3*time.Second), req, nil)
	}) != nil {
		return api.Fail(502, "主网关切换失败，请重试")
	}
	return api.M{"mode": mode, "supported": supported}, nil
}
