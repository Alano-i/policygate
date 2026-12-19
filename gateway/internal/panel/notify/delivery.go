package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/fetchproxy"
)

type Event struct {
	Event     string `json:"event"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	Timestamp string `json:"timestamp"`
	Details   M      `json:"details"`
}

type Result struct {
	Channel  string `json:"channel"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Duration int64  `json:"duration_ms"`
}

func payload(name string, ch M, event Event) (string, any) {
	text := event.Title + "\n" + event.Message
	switch name {
	case "telegram":
		return strings.TrimRight(api.S(ch, "api_base"), "/") + "/bot" + url.PathEscape(api.S(ch, "bot_token")) + "/sendMessage", M{"chat_id": ch["chat_id"], "text": text}
	case "feishu":
		body := M{"msg_type": "text", "content": M{"text": text}}
		if secret := api.S(ch, "secret"); secret != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			mac := hmac.New(sha256.New, []byte(ts+"\n"+secret))
			body["timestamp"], body["sign"] = ts, base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		return api.S(ch, "webhook_url"), body
	case "bark":
		return strings.TrimRight(api.S(ch, "server_url"), "/") + "/push", M{"device_key": ch["device_key"], "group": ch["group"], "title": event.Title, "body": event.Message}
	default:
		return api.S(ch, "url"), event
	}
}

// TLS authenticates the original hostname. Never forward a redirect.
func client(ctx context.Context, name, via string, test *http.Client) *http.Client {
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10, DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		// Only Telegram's official endpoint may delegate DNS to the configured
		// proxy. Pin every other destination to a locally validated literal.
		if name == "telegram" && via != "" && strings.EqualFold(host, "api.telegram.org") && port == "443" {
			return fetchproxy.Dial(ctx, addr, via)
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if !fetchproxy.Allowed(ip, nil) {
				return nil, errors.New("非公网地址")
			}
		}
		for _, ip := range ips {
			c, err := fetchproxy.Dial(ctx, net.JoinHostPort(ip.Unmap().String(), port), via)
			if err == nil {
				return c, nil
			}
		}
		return nil, errors.New("连接失败")
	}}
	c := &http.Client{Transport: tr, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if test != nil {
		c.Transport = test.Transport
	}
	return c
}

func (e *Engine) send(ctx context.Context, name string, ch M, event Event) string {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	target, body := payload(name, ch, event)
	if !validURL(target, false, e.testClient != nil) {
		return "通知地址无效"
	}
	via := ""
	if ch["use_proxy"] == true {
		via = e.state.Runtime().SubFetchProxy
		if via == "" {
			return "尚未配置订阅代理"
		}
	}
	data, err := json.Marshal(body)
	if err != nil {
		return "通知内容无效"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(data))
	if err != nil {
		return "通知地址无效"
	}
	req.Header.Set("Content-Type", "application/json")
	if v := api.S(ch, "auth_header"); v != "" {
		req.Header.Set("Authorization", v)
	}
	res, err := client(ctx, name, via, e.testClient).Do(req)
	if err != nil {
		return "连接失败或超时，请检查地址和网络"
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Sprintf("渠道响应 HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<10))
	if err != nil {
		return "渠道响应读取失败"
	}
	if name == "webhook" {
		return ""
	}
	var status struct {
		OK     bool `json:"ok"`
		Code   *int `json:"code"`
		Status *int `json:"StatusCode"`
	}
	if json.Unmarshal(raw, &status) != nil {
		return "渠道响应格式无效"
	}
	if name == "telegram" && status.OK ||
		name == "feishu" && (status.Code != nil && *status.Code == 0 || status.Code == nil && status.Status != nil && *status.Status == 0) ||
		name == "bark" && status.Code != nil && *status.Code == 200 {
		return ""
	}
	return "渠道拒绝通知，请检查配置"
}

func (e *Engine) deliver(ctx context.Context, c M, event Event, only string) []Result {
	results := make([]Result, 0, len(channels))
	for _, name := range channels {
		if (only == "all" || only == name) && api.Obj(c[name])["enabled"] == true {
			results = append(results, Result{Channel: name})
		}
	}
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := &results[i]
			start := time.Now()
			r.Error = e.send(ctx, r.Channel, api.Obj(c[r.Channel]), event)
			r.OK, r.Duration = r.Error == "", time.Since(start).Milliseconds()
			e.record(entry{Result: *r, Event: event.Event, Timestamp: api.Now()})
		}()
	}
	wg.Wait()
	return results
}
