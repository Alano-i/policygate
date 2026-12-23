package vps

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

// Alibaba Cloud CDT meters outbound internet traffic per account and region.
// The API knows nothing about the allowance, so the monitor carries it.
const (
	cdtProvider = "aliyun_cdt"
	cdtURL      = "https://cdt.aliyuncs.com/"
	cdtOverseas = "overseas"
	cdtMainland = "mainland"
	cdtMaxGB    = 1 << 20
)

// CDT bills by calendar month in China Standard Time, which has no DST.
var cdtZone = time.FixedZone("CST", 8*3600)

// cdtDefaultGB is the free monthly allowance of each independent region pool.
func cdtDefaultGB(scope string) float64 {
	if scope == cdtMainland {
		return 20
	}
	return 200
}

func cdtMainlandRegion(id string) bool {
	return strings.HasPrefix(id, "cn-") && id != "cn-hongkong"
}

func cdtSign(q url.Values, secret string) string {
	// url.Values.Encode is sorted and RFC 3986 apart from the space.
	canonical := strings.ReplaceAll(q.Encode(), "+", "%20")
	h := hmac.New(sha1.New, []byte(secret+"&"))
	h.Write([]byte("POST&%2F&" + url.QueryEscape(canonical)))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func cdtRequest(ctx context.Context, key, secret string) (*http.Request, error) {
	return aliyunRequest(ctx, cdtURL, "2021-08-13", "ListCdtInternetTraffic", key, secret, nil)
}

func aliyunRequest(ctx context.Context, endpoint, version, action, key, secret string, params map[string]string) (*http.Request, error) {
	q := url.Values{
		"Action":           {action},
		"Format":           {"JSON"},
		"Version":          {version},
		"AccessKeyId":      {key},
		"SignatureMethod":  {"HMAC-SHA1"},
		"SignatureVersion": {"1.0"},
		"SignatureNonce":   {api.ID()},
		"Timestamp":        {time.Now().UTC().Format(time.RFC3339)},
	}
	for k, v := range params {
		q.Set(k, v)
	}
	q.Set("Signature", cdtSign(q, secret))
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(q.Encode()))
	if err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return req, err
}

// cdtFault never forwards the upstream message: a signature mismatch echoes
// the signed request, including the AccessKey ID.
func cdtFault(data []byte, m M) error {
	var v M
	if json.Unmarshal(data, &v) != nil {
		return nil
	}
	code := api.S(v, "Code")
	switch {
	case code == "":
		return nil
	case strings.HasPrefix(code, "InvalidAccessKeyId"):
		return errors.New("阿里云 CDT：AccessKey ID 不存在或已禁用")
	case code == "SignatureDoesNotMatch" || code == "IncompleteSignature":
		return errors.New("阿里云 CDT：AccessKey Secret 不正确")
	case strings.HasPrefix(code, "NoPermission") || strings.HasPrefix(code, "Forbidden"):
		return errors.New("阿里云 CDT：该 AccessKey 没有查询 CDT 流量的权限")
	case strings.HasPrefix(code, "Throttling"):
		return errors.New("阿里云 CDT：请求过于频繁，请稍后再试")
	}
	return errors.New(clean(m, "阿里云 CDT API 错误: "+code[:min(len(code), 80)]))
}

func cdt(data []byte, m M) (M, error) {
	return cdtAt(data, m, time.Now())
}

func cdtAt(data []byte, m M, now time.Time) (M, error) {
	if err := cdtFault(data, m); err != nil {
		return nil, err
	}
	var v M
	if json.Unmarshal(data, &v) != nil {
		return nil, errors.New("阿里云 CDT 返回数据格式异常")
	}
	// An empty list is a fresh month, but a missing one must not look like it.
	rows, ok := v["TrafficDetails"].([]any)
	if !ok {
		return nil, errors.New("阿里云 CDT 返回数据缺少流量明细")
	}
	scope := api.Or(api.S(m, "cdt_scope"), cdtOverseas)
	total, regions := 0.0, []string{}
	for _, row := range rows {
		r := api.Obj(row)
		region := api.S(r, "BusinessRegionId")
		n, err := strconv.ParseFloat(fmt.Sprint(r["Traffic"]), 64)
		if region == "" || err != nil || math.IsNaN(n) || n < 0 {
			return nil, errors.New("阿里云 CDT 用量数据无效")
		}
		if cdtMainlandRegion(region) != (scope == cdtMainland) {
			continue
		}
		total += n
		if !slices.Contains(regions, region) {
			regions = append(regions, region)
		}
	}
	gb := number(m["quota_gb"])
	if gb <= 0 {
		gb = cdtDefaultGB(scope)
	}
	if total >= math.MaxInt64 || gb > cdtMaxGB {
		return nil, errors.New("阿里云 CDT 用量数据无效")
	}
	u := usage(cdtProvider, int64(gb*(1<<30)), int64(total))
	u["datacenter"] = "非中国内地"
	if scope == cdtMainland {
		u["datacenter"] = "中国内地"
	}
	slices.Sort(regions)
	u["location"] = clean(m, strings.Join(regions, ", "))
	local := now.In(cdtZone)
	reset := time.Date(local.Year(), local.Month()+1, 1, 0, 0, 0, 0, cdtZone)
	u["next_reset_ts"] = reset.Unix()
	u["next_reset_iso"] = reset.UTC().Format("2006-01-02T15:04:05-07:00")
	u["days_until_reset"] = int(math.Ceil(reset.Sub(now).Hours() / 24))
	return u, nil
}
