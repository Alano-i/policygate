package remoteaccess

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"policygate/gateway/internal/panel/api"
)

var fields = map[string][]string{"cloudflare": {"api_token"}, "alidns": {"access_key_id", "access_key_secret"}, "tencentcloud": {"secret_id", "secret_key"}}

func (a *Service) credentials(method string, b M) (M, *api.Failure) {
	a.Remote.Lock()
	defer a.Remote.Unlock()
	if method == "DELETE" {
		err := os.Remove(a.path("dns_credentials.json"))
		if err != nil && !errors.Is(err, os.ErrNotExist) || syncDir(a.path("")) != nil {
			return storage()
		}
		return M{"ok": true, "cleared": err == nil, "dns_credentials_summary": a.dnsSummary()}, nil
	}
	p := str(b, "provider")
	creds := M{}
	if fields[p] == nil {
		return invalid()
	}
	for _, k := range fields[p] {
		s := str(b, k)
		if s != b[k] || !clean(s) || len(s) < 4 || len(s) > 512 || k == "secret_id" && strings.Contains(s, ",") {
			return failure(422, "DNS_CREDENTIALS_INVALID")
		}
		creds[k] = s
	}
	for k, v := range b {
		if k != "provider" && creds[k] == nil && v != nil && v != "" {
			return failure(422, "DNS_CREDENTIALS_INVALID")
		}
	}
	doc := M{"provider": p, "credentials": creds}
	doc["credential_fingerprint_short"] = digest([]byte("policygate:ra:dns-cred-fp:v1:" + canonical(doc)))[:8]
	doc["schema_version"] = 1
	doc["updated_at"] = now()
	if a.save("dns_credentials", doc) != nil {
		return storage()
	}
	return M{"ok": true, "dns_credentials_summary": a.dnsSummary()}, nil
}

func (a *Service) dnsSummary() M {
	d := a.load("dns_credentials")
	return M{
		"configured":        d != nil,
		"provider":          str(d, "provider"),
		"fields_present":    append([]string{}, slices.Sorted(maps.Keys(obj(d["credentials"])))...),
		"fingerprint_short": d["credential_fingerprint_short"],
		"updated_at":        d["updated_at"],
	}
}

type provider struct {
	a        *Service
	ctx      context.Context
	kind     string
	creds    M
	snapshot string
	retry    int
}

func (a *Service) provider(ctx context.Context) *provider {
	d := a.load("dns_credentials")
	k := str(d, "provider")
	if fields[k] == nil {
		return nil
	}
	for _, f := range fields[k] {
		if str(obj(d["credentials"]), f) == "" {
			return nil
		}
	}
	return &provider{a: a, ctx: ctx, kind: k, creds: obj(d["credentials"]), snapshot: digest([]byte(canonical(d)))}
}

func (p *provider) fresh() bool {
	return p.ctx.Err() == nil && !p.a.AdminLocked() && p.snapshot == digest([]byte(canonical(p.a.load("dns_credentials"))))
}

func mac(key []byte, s string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(s))
	return h.Sum(nil)
}

func retrySeconds(v string) int {
	if n, e := strconv.Atoi(v); e == nil {
		return min(max(0, n), int((time.Duration(1<<63-1))/time.Second))
	}
	if t, e := http.ParseTime(v); e == nil {
		return min(int((time.Duration(1<<63-1))/time.Second), max(0, int(time.Until(t).Seconds())+1))
	}
	return 0
}

// AliDNS POP signs the RFC 3986 form twice, first the individual keys and
// values, then the canonical query as one string.
func percentEncode(s string) string {
	const digits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}
func aliQuery(q url.Values) string {
	parts := []string{}
	for _, k := range slices.Sorted(maps.Keys(q)) {
		for _, v := range q[k] {
			parts = append(parts, percentEncode(k)+"="+percentEncode(v))
		}
	}
	return strings.Join(parts, "&")
}
func aliSignature(q url.Values, secret string) string {
	sign := hmac.New(sha1.New, []byte(secret+"&"))
	sign.Write([]byte("POST&%2F&" + percentEncode(aliQuery(q))))
	return base64.StdEncoding.EncodeToString(sign.Sum(nil))
}

var dnsErr = errors.New("DNS_PROVIDER_ERROR")

func (p *provider) request(action string, b M) (M, error) {
	t := time.Now().UTC()
	method := "POST"
	body := canonical(b)
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	var target string
	switch p.kind {
	case "cloudflare":
		var path string
		method, path, _ = strings.Cut(action, " ")
		target = "https://api.cloudflare.com/client/v4" + path
		h.Set("Authorization", "Bearer "+str(p.creds, "api_token"))
		if b == nil {
			body = ""
		}
	case "alidns":
		target = "https://alidns.aliyuncs.com/"
		q := url.Values{
			"Action":           {action},
			"Format":           {"JSON"},
			"Version":          {"2015-01-09"},
			"AccessKeyId":      {str(p.creds, "access_key_id")},
			"SignatureMethod":  {"HMAC-SHA1"},
			"Timestamp":        {t.Format(time.RFC3339)},
			"SignatureNonce":   {strings.ReplaceAll(uuid(), "-", "")},
			"SignatureVersion": {"1.0"},
		}
		for k, v := range b {
			q.Set(k, fmt.Sprint(v))
		}
		q.Set("Signature", aliSignature(q, str(p.creds, "access_key_secret")))
		body = aliQuery(q)
		h.Set("Content-Type", "application/x-www-form-urlencoded")
	case "tencentcloud":
		const host = "dnspod.tencentcloudapi.com"
		const content = "application/json; charset=utf-8"
		const headers = "content-type;host;x-tc-action"
		target = "https://" + host + "/"
		day := t.Format("2006-01-02")
		ts := strconv.FormatInt(t.Unix(), 10)
		scope := day + "/dnspod/tc3_request"
		canon := "POST\n/\n\ncontent-type:" + content + "\nhost:" + host + "\nx-tc-action:" + strings.ToLower(action) + "\n\n" + headers + "\n" + digest([]byte(body))
		key := mac(mac(mac([]byte("TC3"+str(p.creds, "secret_key")), day), "dnspod"), "tc3_request")
		sig := mac(key, "TC3-HMAC-SHA256\n"+ts+"\n"+scope+"\n"+digest([]byte(canon)))
		h.Set("Authorization", fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", str(p.creds, "secret_id"), scope, headers, sig))
		h.Set("X-TC-Action", action)
		h.Set("X-TC-Version", "2021-03-23")
		h.Set("X-TC-Timestamp", ts)
		h.Set("Content-Type", content)
	default:
		return nil, dnsErr
	}
	req, e := http.NewRequestWithContext(p.ctx, method, target, strings.NewReader(body))
	if e != nil {
		return nil, dnsErr
	}
	req.Header = h
	resp, e := p.a.client.Do(req)
	if e != nil {
		return nil, errors.New("DNS_NETWORK_ERROR")
	}
	defer resp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(resp.Body, 2<<20+1))
	var out M
	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		p.retry = retrySeconds(resp.Header.Get("Retry-After"))
		return nil, errors.New("DNS_RATE_LIMITED")
	}
	if resp.StatusCode == 401 {
		return nil, errors.New("DNS_AUTH_FAILED")
	}
	if resp.StatusCode == 403 {
		return nil, errors.New("DNS_PERMISSION_DENIED")
	}
	if e != nil || len(data) > 2<<20 || json.Unmarshal(data, &out) != nil || out == nil {
		return nil, dnsErr
	}
	// Normalize provider failures before persisting state or returning an error.
	// No upstream message or request material enters the diagnostics.
	classify := func(code string) error {
		switch {
		case one(code, "6003", "6111", "9103", "9106", "9109", "InvalidAccessKeyId.NotFound", "SignatureDoesNotMatch", "IncompleteSignature", "InvalidTimeStamp.Expired") || strings.HasPrefix(code, "AuthFailure"):
			return errors.New("DNS_AUTH_FAILED")
		case one(code, "10000", "10001", "NoPermission", "DomainRecordNotBelongToUser") || strings.HasPrefix(code, "Forbidden") || strings.HasPrefix(code, "UnauthorizedOperation"):
			return errors.New("DNS_PERMISSION_DENIED")
		case code == "971" || strings.HasPrefix(code, "RequestLimitExceeded") || strings.HasPrefix(code, "LimitExceeded") || strings.Contains(code, "Throttling") || strings.Contains(code, "FlowControl"):
			p.retry = retrySeconds(resp.Header.Get("Retry-After"))
			return errors.New("DNS_RATE_LIMITED")
		}
		return dnsErr
	}
	switch p.kind {
	case "cloudflare":
		if errs := arr(out["errors"]); len(errs) > 0 {
			return nil, classify(stringID(obj(errs[0])["code"]))
		}
		if out["success"] != true {
			return nil, dnsErr
		}
	case "alidns":
		if out["Code"] != nil {
			return nil, classify(str(out, "Code"))
		}
	case "tencentcloud":
		out = obj(out["Response"])
		if out == nil {
			return nil, dnsErr
		}
		if er := obj(out["Error"]); er != nil {
			if action == "DescribeRecordList" && (one(er["Code"], "ResourceNotFound.NoDataOfRecord", "InvalidParameter.RecordIdInvalid") ||
				strings.Contains(str(er, "Code"), "RecordNotExists")) {
				return M{"RecordList": []any{}}, nil
			}
			return nil, classify(str(er, "Code"))
		}
	}
	if resp.StatusCode/100 != 2 {
		return nil, dnsErr
	}
	return out, nil
}

func stringID(x any) string {
	switch y := x.(type) {
	case string:
		return y
	case float64:
		return strconv.FormatFloat(y, 'f', 0, 64)
	}
	return ""
}

func rr(fq, z string) string {
	if fq == z {
		return "@"
	}
	return strings.TrimSuffix(fq, "."+z)
}

func (p *provider) list(z M, name string) ([]M, error) {
	all := []M{}
	expected, totalPages, perPage := -1, 0, 100
	if p.kind == "cloudflare" && z == nil {
		perPage = 50
	}
	for page := 1; page <= 20; page++ {
		var action string
		var b M
		var items []any
		var total any
		switch p.kind {
		case "cloudflare":
			action = "GET /zones?per_page=50&page=" + strconv.Itoa(page)
			if z != nil {
				action = "GET /zones/" + str(z, "zone_id") + "/dns_records?name=" + url.QueryEscape(name) + "&per_page=100&page=" + strconv.Itoa(page)
			}
		case "alidns":
			action = "DescribeDomains"
			b = M{"PageNumber": page, "PageSize": 100}
			if z != nil {
				action = "DescribeDomainRecords"
				b["DomainName"] = z["zone_name"]
				b["RRKeyWord"] = rr(name, str(z, "zone_name"))
				b["SearchMode"] = "EXACT"
			}
		case "tencentcloud":
			action = "DescribeDomainList"
			b = M{"Offset": 100 * (page - 1), "Limit": 100}
			if z != nil {
				action = "DescribeRecordList"
				b["Domain"] = z["zone_name"]
				b["Subdomain"] = rr(name, str(z, "zone_name"))
			}
		}
		if z != nil && name == "" {
			switch p.kind {
			case "cloudflare":
				action = strings.Replace(action, "?name=&", "?type=NS&", 1)
			case "tencentcloud":
				delete(b, "Subdomain")
				b["RecordType"] = "NS"
			case "alidns":
				delete(b, "RRKeyWord")
				delete(b, "SearchMode")
				b["Type"] = "NS"
			}
		}
		out, e := p.request(action, b)
		if e != nil {
			return nil, e
		}
		switch p.kind {
		case "cloudflare":
			items = arr(out["result"])
			info := obj(out["result_info"])
			total = info["total_count"]
			totalPages = max(totalPages, num(info["total_pages"]))
			if size := num(info["per_page"]); size > 0 {
				perPage = size
			}
		case "alidns":
			items = arr(obj(out["Domains"])["Domain"])
			if z != nil {
				items = arr(obj(out["DomainRecords"])["Record"])
			}
			total = out["TotalCount"]
		case "tencentcloud":
			items = arr(out["DomainList"])
			total = obj(out["DomainCountInfo"])["AllTotal"]
			if z != nil {
				items = arr(out["RecordList"])
				total = obj(out["RecordCountInfo"])["TotalCount"]
			}
		}
		if items == nil {
			return nil, dnsErr
		}
		for _, item := range items {
			if obj(item) == nil {
				return nil, dnsErr
			}
			all = append(all, obj(item))
		}
		if total != nil {
			expected = max(expected, num(total))
		}
		more := page < totalPages || len(all) < expected
		if p.kind == "cloudflare" && expected < 0 && totalPages == 0 && len(items) >= perPage {
			more = true
		}
		if !more {
			return all, nil
		}
		if len(items) == 0 {
			break
		}
	}
	return nil, errors.New("DNS_PAGINATION_TRUNCATED")
}

func (p *provider) zone(fq string) (M, error) {
	zones, e := p.list(nil, "")
	if e != nil {
		return nil, e
	}
	name, id := "", ""
	for _, z := range zones {
		n := strings.TrimSuffix(strings.ToLower(api.Or(str(z, "name"), str(z, "DomainName"), str(z, "Name"))), ".")
		if !domain(n) || len(n) <= len(name) || fq != n && !strings.HasSuffix(fq, "."+n) || one(z["Status"], "PAUSE", "SPAM") ||
			p.kind == "cloudflare" && z["status"] != nil && z["status"] != "active" {
			continue
		}
		name = n
		id = api.Or(str(z, "id"), stringID(z["DomainId"]))
		if p.kind != "cloudflare" && id == "" {
			id = n
		}
	}
	if name == "" || !api.Device(id) {
		return nil, errors.New("DNS_ZONE_NOT_FOUND")
	}
	z := M{"provider": p.kind, "zone_name": name, "zone_id": id, "rr_name": rr(fq, name), "fqdn": fq}
	ns, err := p.list(z, "")
	if err != nil {
		return nil, err
	}
	for _, x := range ns {
		if !strings.EqualFold(api.Or(str(x, "type"), str(x, "Type")), "NS") {
			continue
		}
		child := strings.TrimSuffix(strings.ToLower(str(x, "name")), ".")
		if p.kind != "cloudflare" {
			sub := strings.ToLower(api.Or(str(x, "RR"), str(x, "Name")))
			if sub == "" || sub == "@" {
				continue
			}
			child = sub + "." + name
		}
		if child != name && (fq == child || strings.HasSuffix(fq, "."+child)) {
			return nil, errors.New("DNS_ZONE_DELEGATED_UNOWNED")
		}
	}
	return z, nil
}

func (p *provider) records(z M, fq string) ([]M, error) {
	rows, e := p.list(z, fq)
	if e != nil {
		return nil, e
	}
	records := []M{}
	sub := rr(fq, str(z, "zone_name"))
	for _, x := range rows {
		if p.kind == "cloudflare" {
			if !strings.EqualFold(strings.TrimSuffix(str(x, "name"), "."), fq) {
				continue
			}
		} else if !strings.EqualFold(api.Or(str(x, "RR"), str(x, "Name")), sub) {
			continue
		}
		id := api.Or(str(x, "id"), stringID(x["RecordId"]))
		typ := strings.ToUpper(api.Or(str(x, "type"), str(x, "Type")))
		if !refRE.MatchString(id) || typ == "" {
			return nil, dnsErr
		}
		records = append(records, M{
			"record_id": id,
			"name":      fq,
			"rr_name":   sub,
			"type":      typ,
			"value":     api.Or(str(x, "content"), str(x, "Value")),
			"ttl":       num(api.Default(x["ttl"], x["TTL"])),
			"proxied":   x["proxied"] == true,
			"line":      str(x, "Line"),
		})
	}
	return records, nil
}

func (p *provider) write(z M, fq, typ, value, id string, ttl int) (string, error) {
	if !p.fresh() || id != "" && !refRE.MatchString(id) {
		return "", dnsErr
	}
	sub := rr(fq, str(z, "zone_name"))
	del := value == ""
	if !del && (ttl < 60 || p.kind != "cloudflare" && ttl < 600) {
		return "", errors.New("DNS_TTL_TOO_LOW")
	}
	var action string
	var b M
	switch p.kind {
	case "cloudflare":
		path := "/zones/" + str(z, "zone_id") + "/dns_records"
		action = "POST " + path
		b = M{"name": fq, "type": typ, "content": value, "ttl": ttl, "proxied": false}
		if id != "" {
			action = "PUT " + path + "/" + id
		}
		if del {
			action = "DELETE " + path + "/" + id
			b = nil
		}
	case "alidns":
		action = "AddDomainRecord"
		b = M{"DomainName": z["zone_name"], "RR": sub, "Type": typ, "Value": value, "TTL": ttl}
		if id != "" {
			action = "UpdateDomainRecord"
			delete(b, "DomainName")
			b["RecordId"] = id
		}
		if del {
			action = "DeleteDomainRecord"
			b = M{"RecordId": id}
		}
	case "tencentcloud":
		action = "CreateRecord"
		b = M{"Domain": z["zone_name"], "SubDomain": sub, "RecordType": typ, "Value": value, "RecordLine": "默认", "TTL": ttl}
		if id != "" {
			rid, e := strconv.ParseInt(id, 10, 64)
			if e != nil {
				return "", dnsErr
			}
			action = "ModifyRecord"
			b["RecordId"] = rid
			if del {
				action = "DeleteRecord"
				b = M{"Domain": z["zone_name"], "RecordId": rid}
			}
		}
	}
	out, e := p.request(action, b)
	if e != nil {
		return "", e
	}
	rid := api.Or(str(obj(out["result"]), "id"), stringID(out["RecordId"]), id)
	if !refRE.MatchString(rid) {
		return "", dnsErr
	}
	return rid, nil
}

func preview(z M, records []M, f string, state M) M {
	typ := map[string]string{"ipv4": "A", "ipv6": "AAAA"}[f]
	same, cn, proxy := []M{}, []M{}, []M{}
	for _, r := range records {
		if r["type"] == typ {
			same = append(same, r)
		}
		if r["type"] == "CNAME" {
			cn = append(cn, r)
		}
		if one(r["type"], "A", "AAAA") && r["proxied"] == true {
			proxy = append(proxy, r)
		}
	}
	conflicts := []M{}
	code := ""
	owned := false
	switch {
	case len(cn) > 0:
		code = "DNS_RECORD_CONFLICT_CNAME"
		conflicts = cn
	case len(proxy) > 0:
		code = "DNS_RECORD_CONFLICT_PROXIED"
		conflicts = proxy
	case len(same) > 1:
		code = "DNS_RECORD_CONFLICT_MULTIPLE"
		conflicts = same
	case len(same) == 1:
		r := same[0]
		if !one(r["line"], "", "默认", "default", "Default") {
			code = "DNS_RECORD_CONFLICT_LINE"
			conflicts = same
		} else if state["owned_record_id"] == r["record_id"] && state["zone_id"] == z["zone_id"] && state["owned_fqdn"] == z["fqdn"] && state["owned_provider"] == z["provider"] {
			owned = true
			if last := str(state, "current_ip"); last != "" && !sameAddress(last, str(r, "value")) {
				code = "DNS_RECORD_MODIFIED_EXTERNALLY"
				conflicts = same
			}
		} else {
			code = "DNS_RECORD_TAKEOVER_REQUIRED"
			conflicts = same
		}
	}
	return M{
		"record_type":       typ,
		"existing_count":    len(same),
		"existing_records":  same,
		"conflicts":         conflicts,
		"conflict_code":     code,
		"owned":             owned,
		"takeover_required": one(code, "DNS_RECORD_TAKEOVER_REQUIRED", "DNS_RECORD_MODIFIED_EXTERNALLY"),
	}
}

func (a *Service) target() (M, string) {
	c := obj(a.load("active")["config"])
	if c["enabled"] == true && c["mode"] == "managed" {
		return c, "active"
	}
	return a.load("draft"), "draft"
}

func (a *Service) verifyProvider(ctx context.Context, b M) (M, *api.Failure) {
	p := a.provider(ctx)
	if p == nil {
		return failure(400, "DNS_CREDENTIALS_MISSING")
	}
	c, _ := a.target()
	fq := strings.ToLower(api.Str(api.Default(b["fqdn"], c["fqdn"])))
	if !domain(fq) {
		return invalid()
	}
	out := M{"ok": false, "read_only": true, "fqdn": fq, "provider": p.kind}
	z, e := p.zone(fq)
	var rows []M
	if e == nil {
		rows, e = p.records(z, fq)
	}
	if e != nil {
		out["error_code"] = e.Error()
		out["error"] = e.Error()
		if p.retry > 0 {
			out["retry_after"] = p.retry
		}
		return out, nil
	}
	out["zone"] = z
	out["ok"] = true
	safe := []M{}
	out["has_cname_conflict"] = false
	out["has_proxied_conflict"] = false
	for _, r := range rows {
		if r["type"] == "CNAME" {
			out["has_cname_conflict"] = true
		}
		if r["proxied"] == true && one(r["type"], "A", "AAAA") {
			out["has_proxied_conflict"] = true
		}
		if r["type"] != "TXT" {
			safe = append(safe, r)
		}
	}
	out["records"] = safe
	families := M{}
	states := obj(a.dnsState()["families"])
	for _, f := range api.Strings(c["families"]) {
		families[f] = preview(z, rows, f, obj(states[f]))
	}
	out["families_preview"] = families
	return out, nil
}
