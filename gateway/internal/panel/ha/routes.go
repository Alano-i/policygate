package ha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"policygate/gateway/internal/gateway"
	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/auth"
	"policygate/gateway/internal/panel/gwdriver"
)

func (s *Service) deactivate(p []gwdriver.GatewayEntry) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	results := gwdriver.Each(ctx, p, 5*time.Second, func(ctx context.Context, g gwdriver.GatewayEntry) error {
		if e := s.action(ctx, g, "deactivate"); e != nil {
			return e
		}
		n := s.node(ctx, g)
		if !n.Online || n.State != "shadow_standby" && n.State != "disabled" {
			return errors.New("网关未退出高可用")
		}
		for _, v := range n.VIPBindings {
			if v.Bound {
				return errors.New("浮动 VIP 未释放")
			}
		}
		return nil
	})
	if errors.Join(results...) != nil {
		return errors.New("未能确认两端均已释放 VIP，请检查连接后重试停用")
	}
	return nil
}
func (s *Service) activate(ctx context.Context, c Config, p []gwdriver.GatewayEntry) (err error) {
	defer func() {
		if err != nil {
			if e := s.deactivate(p); e != nil {
				err = errors.Join(err, e)
			}
		}
	}()
	// Stage the exact preflighted revision. The action commits the mode
	// locally on each gateway, so a staged config alone cannot elect a node.
	for _, g := range []gwdriver.GatewayEntry{p[1], p[0]} {
		if s.call(ctx, g, "PUT", "ha/config", api.M{"mode": gateway.HAModeActive, "stage_only": true, "config_gen": c.Revision, "cluster_id": c.ClusterID, "node_id": g.ID, "vip_bindings": c.VIPBindings}, nil) != nil {
			return errors.New("主备待启用配置版本不一致，请重新保存")
		}
	}
	for _, g := range []gwdriver.GatewayEntry{p[1], p[0]} {
		if e := s.call(ctx, g, "POST", "ha/action", gateway.HAAction{Action: "activate", ConfigGen: c.Revision}, nil); e != nil {
			return errors.New("启用失败，请检查两端状态")
		}
	}
	if e := s.action(ctx, p[0], "promote"); e != nil {
		return errors.New("主网关接管 VIP 失败")
	}
	wait, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if e := s.waitOwner(wait, c, p[0]); e != nil {
		return e
	}
	if n := s.node(wait, p[1]); !n.Online || n.State != "standby" {
		return errors.New("备用网关未进入热备待命")
	}
	c.Enabled = true
	return s.save(c)
}
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/ha/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		auth.WriteJSON(w, 200, s.cache.Load())
	})
	for _, name := range []string{"config", "preflight", "activate", "deactivate", "drain", "resume", "switchback", "failover-test"} {
		method := "POST"
		if name == "config" {
			method = "PUT"
		}
		m.HandleFunc(method+" /api/ha/"+name, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			fail := func(code int, msg string) { auth.WriteJSON(w, code, api.M{"ok": false, "error": msg}) }
			var cfg Config
			var drill DrillRequest
			var target struct {
				GatewayID string `json:"gateway_id"`
			}
			var body any = &struct{}{}
			switch name {
			case "config":
				body = &cfg
			case "drain", "resume":
				body = &target
			case "failover-test":
				body = &drill
			}
			dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
			dec.DisallowUnknownFields()
			if e := dec.Decode(body); e != nil && e != io.EOF || dec.Decode(new(any)) != io.EOF {
				fail(400, "请求格式无效")
				return
			}
			if !s.op.TryLock() {
				fail(409, "高可用操作正在进行，请稍后重试")
				return
			}
			defer s.op.Unlock()
			if s.Begin != nil {
				end, ok := s.Begin()
				if !ok {
					fail(409, "策略发布或恢复正在进行，请稍后重试")
					return
				}
				defer end()
			}
			ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
			defer cancel()
			c := *s.config.Load()
			if name == "config" {
				if e := s.configure(ctx, cfg); e != nil {
					fail(400, e.Error())
					return
				}
			} else {
				if name == "activate" {
					// Finish any pool write that passed its guard before we select
					// members. Later writes see the guard throughout preflight and rollback.
					s.manager.ConfigWrite.Lock()
					s.activating.Store(true)
					s.manager.ConfigWrite.Unlock()
					defer s.activating.Store(false)
				}
				p, e := s.members(c)
				if e != nil || c.Revision == 0 {
					fail(409, "请先保存主备网关的高可用配置")
					return
				}
				if len(p) < 2 {
					fail(409, "网关池缺少已配置的备用网关，请先恢复网关池配置")
					return
				}
				switch name {
				case "preflight":
					auth.WriteJSON(w, 200, s.preflight(ctx, c, p))
					return
				case "activate":
					if c.Enabled {
						fail(409, "高可用已启用")
						return
					}
					if !p[1].Enabled || p[1].Maintenance {
						fail(409, "请先在网关池启用备用网关并退出维护")
						return
					}
					report := s.preflight(ctx, c, p)
					if !report.Ready {
						auth.WriteJSON(w, 409, api.M{"ok": false, "error": "预检未通过，请处理失败项后重试", "preflight": report})
						return
					}
					e = s.activate(ctx, c, p)
				case "deactivate":
					if e = s.deactivate(p); e == nil {
						c.Enabled = false
						e = s.save(c)
					}
				case "drain", "resume":
					if !c.Enabled || target.GatewayID != p[0].ID && target.GatewayID != p[1].ID {
						fail(400, "请指定当前集群的网关")
						return
					}
					g, other := p[0], p[1]
					if target.GatewayID == other.ID {
						g, other = other, g
					}
					if name == "drain" {
						peer := s.node(ctx, other)
						if !(peer.State == "standby" && peer.ready(c)) && !(peer.owns(c) && peer.LocalHealthy && peer.WitnessOK && !peer.ReloadHold) {
							fail(409, "对端未就绪，暂不能切走 VIP")
							return
						}
					}
					if s.action(ctx, g, name) != nil {
						if name == "drain" {
							e = errors.New("切走 VIP 失败，请检查节点状态")
						} else {
							e = errors.New("恢复待命失败，请检查节点状态")
						}
					}
				case "switchback":
					snaps := s.snapshots(ctx, p)
					if !c.Enabled || !snaps[1].node.owns(c) || !synced(c, snaps[0], snaps[1]) {
						fail(409, "切回主网关需要备机持有全部 VIP，且主备服务正常、配置已同步")
						return
					}
					_, e = s.recoverPrimary(c, p, false)
				case "failover-test":
					result, code := s.drill(ctx, c, p, drill)
					s.refresh(context.Background())
					auth.WriteJSON(w, code, result)
					return
				}
				if e != nil {
					s.refresh(context.Background())
					fail(409, e.Error())
					return
				}
			}
			s.refresh(ctx)
			auth.WriteJSON(w, 200, api.M{"ok": true, "status": s.cache.Load()})
		})
	}
}
