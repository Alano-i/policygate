// Package vps monitors provider quotas without exposing stored credentials.
package vps

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/gwdriver"
)

type M = api.M

var providerClient = gwdriver.Client(12 * time.Second)

const kiwiURL = "https://api.64clouds.com/v1/getServiceInfo"

var scheme = regexp.MustCompile("(?i)^https?://")

func host(raw string) string {
	h, _, _ := strings.Cut(scheme.ReplaceAllString(raw, ""), "/")
	if !gwdriver.ValidURL("https://"+h) || strings.ContainsAny(h, "@?#") {
		return ""
	}
	return h
}

func clean(m M, s string) string {
	for _, k := range []string{"api_key", "api_hash"} {
		if v := api.S(m, k); v != "" {
			s = strings.NewReplacer(v, "***", url.QueryEscape(v), "***", url.PathEscape(v), "***", strings.ReplaceAll(url.QueryEscape(v), "+", "%20"), "***").Replace(s)
		}
	}
	return s
}

func number(v any) float64 {
	f, _ := strconv.ParseFloat(fmt.Sprint(v), 64)
	if math.IsInf(f, 0) || math.IsNaN(f) {
		return 0
	}
	return f
}

func usage(provider string, plan, used int64) M {
	pct := 0.0
	if plan > 0 {
		pct = math.RoundToEven(float64(used)/float64(plan)*1000) / 10
	}
	return M{
		"provider":         provider,
		"plan_bytes":       plan,
		"raw_used_bytes":   used,
		"used_bytes":       used,
		"remaining_bytes":  max(0, plan-used),
		"used_pct":         pct,
		"multiplier":       1.0,
		"next_reset_ts":    0,
		"next_reset_iso":   nil,
		"days_until_reset": nil,
		"datacenter":       "",
		"location":         "",
		"plan":             "",
		"hostname":         "",
		"suspended":        false,
		"fetched_at":       api.Now(),
	}
}

func kiwi(data []byte, m M) (M, error) {
	var v M
	if json.Unmarshal(data, &v) != nil || v == nil {
		return nil, errors.New("KiwiVM 返回数据格式异常")
	}
	code := api.Default(v["error"], -1)
	if code != float64(0) {
		return nil, errors.New(clean(m, fmt.Sprintf("KiwiVM API 错误 (%v): %s", code, api.Or(api.S(v, "message"), fmt.Sprint("error=", code)))))
	}
	mult := number(v["monthly_data_multiplier"])
	if mult <= 0 {
		mult = 1
	}
	// Missing counters must not look like a billing reset.
	counter, err := strconv.ParseFloat(fmt.Sprint(v["data_counter"]), 64)
	if err != nil || math.IsNaN(counter) || counter < 0 || counter*mult >= math.MaxInt64 {
		return nil, errors.New("KiwiVM 用量数据无效")
	}
	raw := int64(counter)
	u := usage("kiwivm", int64(number(v["plan_monthly_data"])), int64(math.RoundToEven(float64(raw)*mult)))
	u["raw_used_bytes"] = raw
	u["multiplier"] = mult
	u["suspended"] = v["suspended"] == true || number(v["suspended"]) != 0
	for _, k := range []string{"plan", "hostname", "node_location", "node_datacenter"} {
		u[strings.TrimPrefix(k, "node_")] = clean(m, api.S(v, k))
	}
	if reset := int64(number(v["data_next_reset"])); reset > 0 {
		u["next_reset_ts"] = reset
		u["next_reset_iso"] = time.Unix(reset, 0).UTC().Format("2006-01-02T15:04:05-07:00")
		u["days_until_reset"] = max(0, int(math.Ceil(time.Until(time.Unix(reset, 0)).Hours()/24)))
	}
	return u, nil
}

var invalidXML = errors.New("非 SolusVM XML 响应（请确认 API Host 是否正确）")

func solus(data []byte, m M) (M, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("SolusVM 返回空响应")
	}
	// Token streams handle both fragments and documents, including namespaces.
	dec := xml.NewDecoder(bytes.NewReader(data))
	tags := map[string]string{}
	var buf strings.Builder
	leaf := false
	for {
		tok, e := dec.Token()
		if e == io.EOF {
			break
		}
		if e != nil {
			return nil, invalidXML
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, invalidXML
		case xml.StartElement:
			if strings.EqualFold(t.Name.Local, "html") {
				return nil, invalidXML
			}
			leaf = true
			buf.Reset()
		case xml.CharData:
			if leaf {
				buf.Write(t)
			}
		case xml.EndElement:
			if leaf {
				tags[strings.ToLower(t.Name.Local)] = strings.TrimSpace(buf.String())
			}
			leaf = false
		}
	}
	if tags["status"] == "" {
		return nil, invalidXML
	}
	if !strings.EqualFold(tags["status"], "success") {
		return nil, errors.New("SolusVM API 错误: " + clean(m, api.Or(tags["statusmsg"], "unknown error")))
	}
	parts := []float64{}
	for _, p := range strings.Split(tags["bw"], ",") {
		if strings.TrimSpace(p) == "" {
			continue
		}
		n, err := strconv.ParseFloat(strings.TrimSpace(p), 64)
		if err != nil || math.IsInf(n, 0) || math.IsNaN(n) || math.Abs(n) >= math.MaxInt64 {
			return nil, errors.New("SolusVM <bw> 数值解析失败")
		}
		parts = append(parts, n)
		if len(parts) == 4 {
			break
		}
	}
	if len(parts) < 3 {
		return nil, errors.New("SolusVM 响应缺少有效 <bw> 字段")
	}
	u := usage("solusvm", int64(parts[0]), int64(parts[1]))
	u["remaining_bytes"] = max(0, int64(parts[2]))
	if len(parts) > 3 {
		u["used_pct"] = math.RoundToEven(parts[3]*10) / 10
	}
	u["hostname"] = clean(m, tags["hostname"])
	return u, nil
}

func fetch(ctx context.Context, m M) (M, error) {
	key, hash, id := api.S(m, "api_key"), api.S(m, "api_hash"), api.S(m, "veid")
	base, name, parse := kiwiURL, "KiwiVM", kiwi
	provider := api.Or(api.S(m, "provider"), "kiwivm")
	q := url.Values{"veid": {id}, "api_key": {key}}
	switch provider {
	case "solusvm":
		h := host(api.S(m, "api_host"))
		if h == "" {
			return nil, errors.New("SolusVM api_host 格式无效")
		}
		if key == "" || hash == "" {
			return nil, errors.New("SolusVM 监控需要提供 API Host、API Key 与 API Hash")
		}
		base, name, parse = "https://"+h+"/api/client/command.php", "SolusVM", solus
		q = url.Values{"key": {key}, "hash": {hash}, "action": {"info"}, "bw": {"true"}}
	case cdtProvider:
		if key == "" || hash == "" {
			return nil, errors.New("阿里云 CDT 监控需要提供 AccessKey ID 与 AccessKey Secret")
		}
		name, parse = "阿里云 CDT", cdt
	case nezhaProvider:
		h := host(api.S(m, "api_host"))
		if h == "" {
			return nil, errors.New("哪吒面板地址格式无效")
		}
		if !nezhaID.MatchString(id) {
			return nil, errors.New("哪吒监控需要提供服务器 ID（数字）")
		}
		base, name, parse, q = "https://"+h+"/api/v1/service", "哪吒", nezha, nil
	case dstatusProvider:
		h := host(api.S(m, "api_host"))
		if h == "" {
			return nil, errors.New("DStatus 面板地址格式无效")
		}
		if !dstatusID.MatchString(id) {
			return nil, errors.New("DStatus 监控需要提供有效的节点 ID")
		}
		base, name, parse, q = "https://"+h+"/api/allnode_status", "DStatus", dstatus, nil
	case "kiwivm":
		if key == "" || id == "" {
			return nil, errors.New("KiwiVM 监控需要提供 VEID 与 API Key")
		}
	default:
		return nil, errors.New("不支持的 VPS 监控类型")
	}
	if len(q) > 0 {
		base += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, "GET", base, nil)
	if provider == cdtProvider {
		req, err = cdtRequest(ctx, key, hash)
	}
	if err != nil {
		return nil, errors.New("请求 " + name + " 失败")
	}
	if provider == nezhaProvider && key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if provider == dstatusProvider {
		req.Header.Set("Accept", "application/json")
	}
	resp, err := providerClient.Do(req)
	if err != nil {
		return nil, errors.New("请求 " + name + " 失败")
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	if resp.StatusCode != 200 {
		// Alibaba Cloud reports credential and permission faults in 4xx bodies.
		if provider == cdtProvider {
			if e := cdtFault(data, m); e != nil {
				return nil, e
			}
		}
		if provider == dstatusProvider {
			if e := dstatusFault(resp.StatusCode); e != nil {
				return nil, e
			}
		}
		return nil, fmt.Errorf("%s HTTP %d", name, resp.StatusCode)
	}
	if err != nil || len(data) > 2<<20 {
		return nil, errors.New(name + " 返回数据格式异常")
	}
	return parse(data, m)
}
