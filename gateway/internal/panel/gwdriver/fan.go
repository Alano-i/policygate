package gwdriver

import (
	"context"
	"log"
	"time"

	"policygate/gateway/internal/panel/config"
)

// Replicate a successful active mutation. Standby failures are recoverable,
// while the primary must confirm even when a different gateway owns the VIP.
func (m *Manager) Replicate(ctx context.Context, selected string, fn func(context.Context, config.Runtime) error) error {
	if selected == "" {
		selected = m.ActiveID()
	}
	targets := m.Online()
	rt := m.Runtime()
	errors := Each(ctx, targets, 3*time.Second, func(ctx context.Context, g GatewayEntry) error {
		if g.ID == selected {
			return nil
		}
		return fn(ctx, g.Runtime(rt))
	})
	for i, err := range errors {
		if err != nil {
			id := targets[i].ID
			if id == PrimaryID || id == m.ActiveID() {
				return err
			}
			log.Printf("备用网关 %s 运行设置未同步，请检查连接后重试切换", id)
			m.Refresh()
		}
	}
	return nil
}
