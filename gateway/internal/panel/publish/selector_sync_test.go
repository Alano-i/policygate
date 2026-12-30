package publish

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"policygate/gateway/internal/panel/api"
	"policygate/gateway/internal/panel/config"
	"policygate/gateway/internal/panel/kernelcaps"
	"policygate/gateway/internal/panel/remoteaccess"
	"policygate/gateway/internal/panel/store"
)

type selectorSyncStubCtrl struct{}

func (selectorSyncStubCtrl) Validate(context.Context, []byte) error      { return nil }
func (selectorSyncStubCtrl) Apply(context.Context, string, []byte) error { return nil }

type selectorSyncStubRemote struct {
	plan *remoteaccess.Plan
	svc  *Service
}

func (h *selectorSyncStubRemote) Prepare(context.Context, bool, api.M) (*remoteaccess.Plan, error) {
	return h.plan, nil
}
func (h *selectorSyncStubRemote) Publish(_ context.Context, _ *remoteaccess.Plan, i api.M, rendered map[string]string) (api.M, error) {
	j := &batch{
		raw:      api.S(i, "policy_yaml"),
		fp:       api.S(i, "nodes_fingerprint"),
		compat:   api.Obj(i["singbox_compat"]),
		kernel:   api.Obj(i["target_kernel"]),
		meta:     api.M{"degradations": i["degradations"]},
		rendered: rendered,
	}
	j.result.Rules = api.Obj(i["rules_json"])
	m, err := h.svc.install(j, api.S(i, "commit_message"))
	if err != nil {
		return nil, err
	}
	m["gateway_sync"] = api.M{"ok": true, "sha": m["commit_sha"]}
	return m, nil
}
func (h *selectorSyncStubRemote) DraftChanged() bool                                          { return true }
func (h *selectorSyncStubRemote) Reconcile(context.Context)                                   {}
func (h *selectorSyncStubRemote) Reapply(context.Context, api.M, api.M) (api.M, *api.Failure) { return nil, nil }

func TestDetectChangedSelectorDefaultsPrecision(t *testing.T) {
	prev := api.M{
		"groups": []any{
			api.M{"id": "节点选择", "type": "selector", "children": []any{"自动切换", "🐸 手动选择", "🎯 全球直连"}},
			api.M{"id": "Telegram", "type": "selector", "children": []any{"节点选择", "香港", "新加坡"}},
			api.M{"id": "OpenAi", "type": "selector", "children": []any{"美国", "新加坡"}},
			api.M{"id": "自动切换", "type": "fallback", "children": []any{"香港", "新加坡"}},
			api.M{"id": "广告", "type": "selector", "children": []any{"🎯 全球直连", "REJECT"}},
		},
	}
	next := api.M{
		"groups": []any{
			// 仅调整了第 2、3 项顺序，★ 首选项仍为「自动切换」 -> 不得重置
			api.M{"id": "节点选择", "type": "selector", "children": []any{"自动切换", "🎯 全球直连", "🐸 手动选择"}},
			// ★ 首选项从「节点选择」改为「香港」 -> 必须同步
			api.M{"id": "Telegram", "type": "selector", "children": []any{"香港", "节点选择", "新加坡"}},
			// 未改动 -> 不得重置
			api.M{"id": "OpenAi", "type": "selector", "children": []any{"美国", "新加坡"}},
			// 从 fallback 切换为 selector，首选项应同步
			api.M{"id": "自动切换", "type": "selector", "children": []any{"新加坡", "香港"}},
			// ★ 首选项改为 REJECT，但在 sing-box 中 REJECT 被裁剪不在 selector outbounds 内 -> 自动跳过防 400
			api.M{"id": "广告", "type": "selector", "children": []any{"REJECT", "🎯 全球直连"}},
			// 已有线上版本基础上新增的 selector 场景组 -> 同步首选项（清洗可能残留的同名历史 cache.db 记录）
			api.M{"id": "新场景", "type": "selector", "children": []any{"香港"}},
		},
	}
	singboxJSON := `{
		"outbounds": [
			{"type": "selector", "tag": "节点选择", "outbounds": ["自动切换", "🎯 全球直连", "🐸 手动选择"]},
			{"type": "selector", "tag": "Telegram", "outbounds": ["香港", "节点选择", "新加坡"]},
			{"type": "selector", "tag": "OpenAi", "outbounds": ["美国", "新加坡"]},
			{"type": "selector", "tag": "自动切换", "outbounds": ["新加坡", "香港"]},
			{"type": "selector", "tag": "广告", "outbounds": ["🎯 全球直连"]},
			{"type": "selector", "tag": "新场景", "outbounds": ["香港"]}
		]
	}`

	got := detectChangedSelectorDefaults(prev, next, singboxJSON)
	if len(got) != 3 {
		t.Fatalf("expected exactly 3 changed/new selector defaults, got %+v", got)
	}
	if got[0].Group != "Telegram" || got[0].Before != "节点选择" || got[0].After != "香港" {
		t.Fatalf("unexpected change[0]: %+v", got[0])
	}
	if got[1].Group != "自动切换" || got[1].Before != "香港" || got[1].After != "新加坡" {
		t.Fatalf("unexpected change[1]: %+v", got[1])
	}
	if got[2].Group != "新场景" || got[2].Before != "" || got[2].After != "香港" {
		t.Fatalf("unexpected change[2]: %+v", got[2])
	}

	// 上一版已发布策略存在（非空 map）但此前尚无任何场景组（groups 为空）时，首次新增的 selector 场景组也应正常同步
	fromEmptyGroups := detectChangedSelectorDefaults(
		api.M{"final": "🎯 全球直连", "groups": []any{}},
		api.M{"groups": []any{api.M{"id": "首个场景", "type": "selector", "children": []any{"香港"}}}},
		`{"outbounds":[{"type":"selector","tag":"首个场景","outbounds":["香港"]}]}`,
	)
	if len(fromEmptyGroups) != 1 || fromEmptyGroups[0].Group != "首个场景" || fromEmptyGroups[0].After != "香港" {
		t.Fatalf("expected newly added first selector group to sync when prev groups was empty, got %+v", fromEmptyGroups)
	}
}

func TestPublishPipelineSyncsOnlyChangedSelectorDefaultsAndRetries(t *testing.T) {
	var mu sync.Mutex
	calls := map[string][]string{}
	var failFirstTelegram atomic.Bool
	failFirstTelegram.Store(true)

	clashSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || !strings.HasPrefix(r.URL.Path, "/proxies/") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-clash-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		rawGroup := strings.TrimPrefix(r.URL.EscapedPath(), "/proxies/")
		group, err := url.PathUnescape(rawGroup)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)

		if group == "Telegram" && failFirstTelegram.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		mu.Lock()
		calls[group] = append(calls[group], body["name"])
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer clashSrv.Close()

	dataDir, secretsDir := t.TempDir(), t.TempDir()
	st, err := store.New(dataDir, secretsDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "nodes.json"), []byte(`[{"tag":"hk-1","type":"socks","server":"198.51.100.10","server_port":1080},{"tag":"sg-1","type":"socks","server":"198.51.100.11","server_port":1080}]`), 0600); err != nil {
		t.Fatal(err)
	}

	cfg := config.Settings{
		DataDir:    st.DataDir,
		SecretsDir: st.SecretsDir,
		Runtime: config.Runtime{
			DeploymentMode:   "gateway",
			GatewayAPIURL:    clashSrv.URL,
			GatewayAPISecret: "test-clash-secret",
		},
	}
	state := &api.State{PolicyStore: st, Config: cfg, Settings: config.NewRuntimeSettingsStore(cfg, st)}
	kernel := &kernelcaps.Resolver{State: state}
	svc := &Service{
		State:              state,
		Kernel:             kernel,
		Validator:          selectorSyncStubCtrl{},
		Controller:         selectorSyncStubCtrl{},
		busy:               new(atomic.Bool),
		selectorRetryDelay: 5 * time.Millisecond,
	}

	policyV1 := `regions:
  list:
    - name: 香港
      filter: "^hk"
    - name: 新加坡
      filter: "^sg"
scenes:
  - name: 节点选择
    options: [香港, 新加坡, DIRECT]
  - name: Telegram
    options: [节点选择, 香港, 新加坡]
  - name: Google
    options: [香港, 新加坡]
routes:
  - geosite: telegram
    to: Telegram
final: 节点选择
`
	if err := st.WritePolicy([]byte(policyV1)); err != nil {
		t.Fatal(err)
	}
	// 首次冷启动发布（无历史 live/rules.json），不应发起任何 /proxies PUT 覆写
	res1 := svc.run(context.Background(), api.M{"check_remote": false, "reload_gateway": true}, true, true, discard)
	if res1["applied"] != true || res1["gateway_synced"] != true {
		t.Fatalf("initial publish failed: %+v", res1)
	}
	mu.Lock()
	if len(calls) != 0 {
		t.Fatalf("expected 0 selector PUT calls on initial bootstrap publish, got %+v", calls)
	}
	mu.Unlock()

	// 第二次发布：将 Telegram 的 ★ 首选项改为「新加坡」，节点选择仅调换第 2、3 项顺序，Google 不变
	policyV2 := strings.Replace(policyV1, "  - name: 节点选择\n    options: [香港, 新加坡, DIRECT]", "  - name: 节点选择\n    options: [香港, DIRECT, 新加坡]", 1)
	policyV2 = strings.Replace(policyV2, "  - name: Telegram\n    options: [节点选择, 香港, 新加坡]", "  - name: Telegram\n    options: [新加坡, 节点选择, 香港]", 1)
	if err := st.WritePolicy([]byte(policyV2)); err != nil {
		t.Fatal(err)
	}
	res2 := svc.run(context.Background(), api.M{"check_remote": false, "reload_gateway": true}, true, true, discard)
	if res2["applied"] != true || res2["gateway_synced"] != true {
		t.Fatalf("second publish failed: %+v", res2)
	}
	mu.Lock()
	gotTelegram := append([]string(nil), calls["Telegram"]...)
	totalGroups := len(calls)
	mu.Unlock()
	if totalGroups != 1 || len(gotTelegram) != 1 || gotTelegram[0] != "新加坡" {
		t.Fatalf("expected only Telegram synced to 新加坡 (after 1 retry), got calls=%+v", calls)
	}

	// 第三次发布：验证开启远程接入分支（j.plan != nil -> s.Remote.Publish）同样触发单向精准同步
	hook := &selectorSyncStubRemote{plan: nil, svc: svc}
	svc.Remote = hook
	policyV3 := strings.Replace(policyV2, "  - name: Google\n    options: [香港, 新加坡]", "  - name: Google\n    options: [新加坡, 香港]", 1)
	if err := st.WritePolicy([]byte(policyV3)); err != nil {
		t.Fatal(err)
	}
	j3 := svc.compile()
	injectPlanAtStep4 := func(event string, v api.M) {
		if event == "step" && v["step"] == 4 && v["status"] == "running" {
			j3.plan = &remoteaccess.Plan{}
		}
	}
	res3 := svc.runWith(context.Background(), api.M{"check_remote": false, "reload_gateway": true}, true, true, injectPlanAtStep4, func() *batch { return j3 })
	if res3["applied"] != true || res3["gateway_synced"] != true {
		t.Fatalf("remote-access publish failed: %+v", res3)
	}
	mu.Lock()
	gotGoogle := append([]string(nil), calls["Google"]...)
	gotTelegramAfter := len(calls["Telegram"])
	mu.Unlock()
	if len(gotGoogle) != 1 || gotGoogle[0] != "新加坡" || gotTelegramAfter != 1 {
		t.Fatalf("expected Remote.Publish to sync only Google -> 新加坡 without re-touching Telegram, got %+v", calls)
	}

	// 第四次发布：reload_gateway=false 时不应触发运行时 Clash API 同步
	svc.Remote = nil
	policyV3b := strings.Replace(policyV3, "  - name: Telegram\n    options: [新加坡, 节点选择, 香港]", "  - name: Telegram\n    options: [香港, 新加坡, 节点选择]", 1)
	if err := st.WritePolicy([]byte(policyV3b)); err != nil {
		t.Fatal(err)
	}
	res3b := svc.run(context.Background(), api.M{"check_remote": false, "reload_gateway": false}, true, true, discard)
	if res3b["applied"] != true {
		t.Fatalf("no-reload publish failed: %+v", res3b)
	}
	mu.Lock()
	if len(calls["Telegram"]) != 1 {
		t.Fatalf("reload_gateway=false must skip selector sync, got calls=%+v", calls)
	}
	mu.Unlock()

	// 第五次发布：Clash API 彻底不可达时，不得阻断或回滚策略发布
	clashSrv.Close()
	policyV4 := strings.Replace(policyV3b, "  - name: Google\n    options: [新加坡, 香港]", "  - name: Google\n    options: [香港, 新加坡]", 1)
	if err := st.WritePolicy([]byte(policyV4)); err != nil {
		t.Fatal(err)
	}
	res4 := svc.run(context.Background(), api.M{"check_remote": false, "reload_gateway": true}, true, true, discard)
	if res4["applied"] != true || res4["gateway_synced"] != true {
		t.Fatalf("publish must succeed non-blocking even when Clash API is unreachable: %+v", res4)
	}
}
