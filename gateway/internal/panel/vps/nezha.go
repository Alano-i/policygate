package vps

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"time"

	"policygate/gateway/internal/panel/api"
)

// Nezha meters the NIC of any host running its agent, so it covers VPSes whose
// vendor has no API. Its cycle-transfer alert rules already carry the allowance
// and the billing period; monitors only name the dashboard and server ID.
const nezhaProvider = "nezha"

var nezhaID = regexp.MustCompile(`^[1-9][0-9]{0,17}$`)

func nezha(data []byte, m M) (M, error) {
	return nezhaAt(data, m, time.Now())
}

func nezhaAt(data []byte, m M, now time.Time) (M, error) {
	var v M
	if json.Unmarshal(data, &v) != nil || v == nil {
		return nil, errors.New("哪吒返回数据格式异常")
	}
	// Nezha reports auth failures as HTTP 200 with an error field.
	if msg := api.S(v, "error"); msg != "" {
		if msg == "ApiErrorUnauthorized" {
			return nil, errors.New("哪吒：面板要求登录，请填写有效的 API Token")
		}
		return nil, errors.New("哪吒返回错误，请检查面板地址与 API Token")
	}
	d := api.Obj(v["data"])
	if v["success"] != true || d == nil {
		return nil, errors.New("哪吒返回数据格式异常")
	}
	id := api.S(m, "veid")
	var best M
	plan, used, unmetered, matched := 0.0, 0.0, 0.0, false
	for _, row := range api.Obj(d["cycle_transfer_stats"]) {
		r := api.Obj(row)
		name, listed := api.Obj(r["server_name"])[id]
		n, counted := api.Obj(r["transfer"])[id].(float64)
		if !listed && !counted {
			continue
		}
		matched = true
		limit, ok := r["max"].(float64)
		if !ok || limit < 1 {
			continue
		}
		// A missing counter must not look like a billing reset.
		if !counted || n < 0 || n >= math.MaxInt64 || limit >= math.MaxInt64 {
			unmetered = max(unmetered, limit)
			continue
		}
		// Early-warning rules use a lower limit; the largest one is the allowance.
		// Prefer the higher counter on a tie so the result is stable and cautious.
		if limit > plan || limit == plan && n > used {
			best, plan, used = r, limit, n
			best["_host"], _ = name.(string)
		}
	}
	if !matched {
		return nil, errors.New("哪吒中没有该服务器的周期流量规则，请先在告警规则里添加")
	}
	// Never let a lower early-warning rule stand in for an unusable allowance.
	if best == nil || unmetered > plan {
		return nil, errors.New("哪吒流量规则缺少有效的额度或用量")
	}
	reset, err := time.Parse(time.RFC3339, api.S(best, "to"))
	if err != nil || !reset.After(now) {
		return nil, errors.New("哪吒流量周期无效或已过期")
	}
	u := usage(nezhaProvider, int64(plan), int64(used))
	u["hostname"] = clean(m, api.S(best, "_host"))
	u["next_reset_ts"] = reset.Unix()
	u["next_reset_iso"] = reset.UTC().Format("2006-01-02T15:04:05-07:00")
	u["days_until_reset"] = int(math.Ceil(reset.Sub(now).Hours() / 24))
	return u, nil
}
