package gwdriver

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/api"
)

// The commands are optional on older routers. A missing table or utility
// should yield an empty section, not a failed SSH session.
const inspectPBR = `nft list tables 2>/dev/null || true
echo __PBR_TABLE__
nft list table inet pbr_return 2>/dev/null | head -n 40 || true
echo __IP_RULE__
ip rule show 2>/dev/null | head -n 30 || true`

func nonemptyLines(raw string) []string {
	lines := []string{}
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

func (d *LegacySSHDriver) pbr(ctx context.Context) (api.M, error) {
	raw, _, err := d.run(ctx, inspectPBR, nil, false)
	if err != nil {
		return nil, err
	}
	clean := api.Redact(string(raw), d.Runtime.GatewayAPISecret, d.Runtime.GatewayCtlToken).(string)
	tables, rest, _ := strings.Cut(clean, "__PBR_TABLE__")
	table, rules, _ := strings.Cut(rest, "__IP_RULE__")
	preview, all := nonemptyLines(table), nonemptyLines(rules)
	present := strings.Contains(tables, "pbr_return") || len(preview) > 0
	policy := []string{}
	for _, line := range all {
		s := strings.ToLower(line)
		if strings.Contains(s, "lookup main") || strings.Contains(s, "lookup local") || strings.Contains(s, "lookup default") {
			continue
		}
		if strings.Contains(s, "fwmark") || strings.Contains(s, "lookup") || strings.Contains(s, "from ") {
			policy = append(policy, line)
		}
	}
	status, summary := "warn", "网关可达，但未检测到 pbr_return 表或策略回程规则"
	switch {
	case present && len(policy) > 0:
		status, summary = "ok", fmt.Sprintf("已检测到 nftables pbr_return 表及 %d 条策略路由规则", len(policy))
	case present:
		status, summary = "ok", "已检测到 nftables pbr_return 表（只读校验正常）"
	case len(policy) > 0:
		summary = fmt.Sprintf("检测到 %d 条策略路由规则，但未发现 nftables pbr_return 表", len(policy))
	}
	details := api.M{
		"driver":                   "legacy_ssh",
		"pbr_return_table_present": present,
		"nft_tables_count":         len(nonemptyLines(tables)),
		"pbr_table_preview":        preview[:min(12, len(preview))],
		"policy_ip_rules":          policy[:min(12, len(policy))],
		"total_ip_rules":           len(all),
	}
	return api.M{"status": status, "summary": summary, "details": details}, nil
}

// Drivers are recreated for each settings snapshot. Keep just the last
// target's immutable lines on the manager, never holding its lock over SSH.
type failoverCache struct {
	mu     sync.Mutex
	target string
	at     time.Time
	lines  []string
}

func (d *LegacySSHDriver) failover(ctx context.Context) (api.M, error) {
	d.logsOnce.Do(func() {
		if d.logs == nil {
			d.logs = &failoverCache{}
		}
	})
	cache := d.logs
	target := d.Runtime.RouterSSH
	var lines []string
	cache.mu.Lock()
	if cache.target == target && time.Since(cache.at) < 15*time.Second {
		lines = cache.lines
	}
	cache.mu.Unlock()
	if lines == nil {
		raw, _, err := d.run(ctx, "logread | grep -i 'failover' | tail -n 30", nil, false)
		if err != nil {
			return nil, err
		}
		clean := api.Redact(string(raw), d.Runtime.GatewayAPISecret, d.Runtime.GatewayCtlToken).(string)
		lines = nonemptyLines(clean)
		cache.mu.Lock()
		cache.target, cache.at, cache.lines = target, time.Now(), lines
		cache.mu.Unlock()
	}
	entries := make([]any, 0, len(lines))
	for _, line := range lines {
		entries = append(entries, api.M{"message": api.Redact(line, d.Runtime.GatewayAPISecret, d.Runtime.GatewayCtlToken)})
	}
	return api.M{"entries": entries}, nil
}
