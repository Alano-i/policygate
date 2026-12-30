package vps

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

// DStatus meters the NIC of any host running its agent and exposes per-node
// cycle traffic quotas on its public /api/allnode_status endpoint.
const dstatusProvider = "dstatus"

var dstatusID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func dstatusFault(status int) error {
	switch status {
	case 401:
		return errors.New("DStatus：面板已开启口令保护，公开接口无法匿名访问")
	case 403:
		return errors.New("DStatus：面板已设为严格私有或无访问权限")
	default:
		return nil
	}
}

func dstatus(data []byte, m M) (M, error) {
	return dstatusAt(data, m, time.Now())
}

func dstatusInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		return 0, false
	}
	return i, true
}

func dstatusAt(data []byte, m M, now time.Time) (M, error) {
	var v M
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if dec.Decode(&v) != nil || v == nil {
		return nil, errors.New("DStatus 返回数据格式异常")
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return nil, errors.New("DStatus 返回数据格式异常")
	}
	nodes := api.Obj(v["data"])
	if v["success"] != true || nodes == nil {
		return nil, errors.New("DStatus 返回数据格式异常")
	}
	node := api.Obj(nodes[api.S(m, "veid")])
	if node == nil {
		return nil, errors.New("DStatus 中未找到该节点，请确认节点 ID 且已在面板设为公开")
	}
	ts := api.Obj(node["traffic_stats"])
	if ts == nil {
		return nil, errors.New("DStatus 节点缺少流量统计数据")
	}
	// Never let missing, mistyped, or failed readings look like a billing reset.
	state, ok := ts["readState"].(string)
	if !ok || state != "ok" {
		return nil, errors.New("DStatus 节点暂无有效流量数据")
	}
	unlimited, ok := ts["unlimited"].(bool)
	if !ok {
		return nil, errors.New("DStatus 节点流量状态数据无效")
	}
	if unlimited {
		return nil, errors.New("DStatus 节点未设置周期流量上限，请先在账单与流量中配置")
	}
	limit, ok := dstatusInt(ts["limit"])
	if !ok || limit < 0 {
		return nil, errors.New("DStatus 节点流量额度数据无效")
	}
	if limit < 1 {
		return nil, errors.New("DStatus 节点未设置周期流量上限，请先在账单与流量中配置")
	}
	used, ok := dstatusInt(ts["used"])
	if !ok || used < 0 {
		return nil, errors.New("DStatus 节点流量用量数据无效")
	}
	var reset time.Time
	hasReset := false
	if rawReset, present := ts["next_reset"]; present && rawReset != nil {
		sec, ok := dstatusInt(rawReset)
		if !ok || sec <= 0 {
			return nil, errors.New("DStatus 节点流量重置时间无效")
		}
		reset = time.Unix(sec, 0).UTC()
		if reset.Year() > 9999 {
			return nil, errors.New("DStatus 节点流量重置时间无效")
		}
		if !reset.After(now) {
			return nil, errors.New("DStatus 节点流量周期已过期")
		}
		hasReset = true
	}
	u := usage(dstatusProvider, limit, used)
	u["hostname"] = clean(m, api.S(node, "name"))
	if loc := api.Obj(api.Obj(node["data"])["location"]); loc != nil {
		if code := api.S(loc, "code"); code != "" && !strings.EqualFold(code, "UNKNOWN") {
			u["location"] = clean(m, code)
		}
	}
	if hasReset {
		u["next_reset_ts"] = reset.Unix()
		u["next_reset_iso"] = reset.Format("2006-01-02T15:04:05-07:00")
		u["days_until_reset"] = int(math.Ceil(reset.Sub(now).Hours() / 24))
	}
	return u, nil
}
