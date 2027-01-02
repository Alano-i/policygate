package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/fallbackspec"
)

const (
	fallbackModeAuto           = "auto"
	fallbackModeFailover       = "failover"
	fallbackModeDegraded       = "degraded"
	fallbackModeManualOverride = "manual_override"

	defaultFallbackMaxConcurrency = 4
	maxProxyChainHops             = 16
	fallbackSwitchTimeout         = 3 * time.Second
	fallbackSnapshotTimeout       = 3 * time.Second
)

// FallbackGroupStatus is the public read-only runtime status for one managed fallback group.
type FallbackGroupStatus struct {
	Tag                     string `json:"tag"`
	Kind                    string `json:"kind"`
	Mode                    string `json:"mode"`
	Primary                 string `json:"primary"`
	ExpectedNow             string `json:"expected_now"`
	ActualNow               string `json:"actual_now"`
	Interval                string `json:"interval"`
	AutoFailback            bool   `json:"auto_failback"`
	ConsecutiveFailures     int    `json:"consecutive_failures"`
	PrimaryRecoverSuccesses int    `json:"primary_recover_successes"`
	LastProbeAt             string `json:"last_probe_at,omitempty"`
	LastProbeLatencyMS      int    `json:"last_probe_latency_ms"`
	LastSwitchAt            string `json:"last_switch_at,omitempty"`
	LastReason              string `json:"last_reason,omitempty"`
}

// FallbackStatusSnapshot is returned by GET /v1/fallback/status.
type FallbackStatusSnapshot struct {
	Enabled      bool                  `json:"enabled"`
	Reason       string                `json:"reason,omitempty"`
	ConfigSHA256 string                `json:"config_sha256,omitempty"`
	Groups       []FallbackGroupStatus `json:"groups"`
}

type clashProxyEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Now  string `json:"now"`
}

type clashProxiesResp struct {
	Proxies map[string]clashProxyEntry `json:"proxies"`
}

type clashDelayResp struct {
	Delay int `json:"delay"`
}

type probeKey struct {
	node      string
	url       string
	timeoutMS int
}

type probeResult struct {
	healthy bool
	delayMS int
	seq     uint64
	err     error
	at      time.Time
}

type probeInflight struct {
	done chan struct{}
	res  probeResult
}

// probeHub deduplicates concurrent delay probes, caches short-lived results,
// and bounds concurrent requests to the local Clash API.
type probeHub struct {
	mu       sync.Mutex
	baseCtx  context.Context
	wg       *sync.WaitGroup
	nextSeq  uint64
	inflight map[probeKey]*probeInflight
	cache    map[probeKey]probeResult
	sem      chan struct{}
	clock    func() time.Time
	doProbe  func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error)
}

func newProbeHub(maxConcurrency int, clock func() time.Time, doProbe func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error)) *probeHub {
	return newProbeHubWithContext(context.Background(), nil, maxConcurrency, clock, doProbe)
}

func newProbeHubWithContext(baseCtx context.Context, wg *sync.WaitGroup, maxConcurrency int, clock func() time.Time, doProbe func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error)) *probeHub {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if maxConcurrency <= 0 {
		maxConcurrency = defaultFallbackMaxConcurrency
	}
	if clock == nil {
		clock = time.Now
	}
	return &probeHub{
		baseCtx:  baseCtx,
		wg:       wg,
		inflight: make(map[probeKey]*probeInflight),
		cache:    make(map[probeKey]probeResult),
		sem:      make(chan struct{}, maxConcurrency),
		clock:    clock,
		doProbe:  doProbe,
	}
}

func (h *probeHub) Probe(ctx context.Context, node, probeURL string, timeoutMS int, cacheTTL time.Duration) (bool, int, uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, 0, 0, err
	}
	if h.baseCtx.Err() != nil {
		return false, 0, 0, context.Canceled
	}

	key := probeKey{node: node, url: probeURL, timeoutMS: timeoutMS}
	now := h.clock()

	h.mu.Lock()
	if cacheTTL > 0 {
		if cached, ok := h.cache[key]; ok && now.Sub(cached.at) < cacheTTL {
			h.mu.Unlock()
			return cached.healthy, cached.delayMS, cached.seq, cached.err
		}
	}
	call, ok := h.inflight[key]
	if !ok {
		if h.baseCtx.Err() != nil {
			h.mu.Unlock()
			return false, 0, 0, context.Canceled
		}
		call = &probeInflight{done: make(chan struct{})}
		h.inflight[key] = call
		if h.wg != nil {
			h.wg.Add(1)
		}
		go h.runProbe(key, call)
	}
	h.mu.Unlock()

	select {
	case <-call.done:
		return call.res.healthy, call.res.delayMS, call.res.seq, call.res.err
	case <-ctx.Done():
		return false, 0, 0, ctx.Err()
	}
}

func (h *probeHub) runProbe(key probeKey, call *probeInflight) {
	if h.wg != nil {
		defer h.wg.Done()
	}
	var res probeResult
	defer func() {
		h.mu.Lock()
		if h.baseCtx.Err() == nil && (res.err == nil || !errors.Is(res.err, context.Canceled)) {
			if res.seq == 0 {
				h.nextSeq++
				res.seq = h.nextSeq
			}
			h.cache[key] = res
		}
		call.res = res
		delete(h.inflight, key)
		h.mu.Unlock()
		close(call.done)
	}()

	timeoutMS := key.timeoutMS
	if timeoutMS <= 0 {
		timeoutMS = fallbackspec.DefaultTimeoutMs
	}
	probeBudget := time.Duration(timeoutMS)*time.Millisecond + 3*time.Second
	probeCtx, cancel := context.WithTimeout(h.baseCtx, probeBudget)
	defer cancel()

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	case <-probeCtx.Done():
		res = probeResult{healthy: false, err: probeCtx.Err(), at: h.clock()}
		return
	}

	delay, err := h.doProbe(probeCtx, key.node, key.url, key.timeoutMS)
	if h.baseCtx.Err() != nil {
		res = probeResult{healthy: false, err: context.Canceled, at: h.clock()}
		return
	}
	h.mu.Lock()
	h.nextSeq++
	seq := h.nextSeq
	h.mu.Unlock()
	res = probeResult{
		healthy: err == nil && delay > 0,
		delayMS: delay,
		seq:     seq,
		err:     err,
		at:      h.clock(),
	}
}

type fallbackGroupState struct {
	evalSem                 chan struct{}
	spec                    fallbackspec.GroupSpec
	interval                time.Duration
	cooldown                time.Duration
	mode                    string
	primary                 string
	expectedNow             string
	actualNow               string
	reconciled              bool
	consecutiveFailures     int
	primaryRecoverSuccesses int
	recoverSuccesses        map[string]int
	lastSampleSeq           map[string]uint64
	lastProbeAt             time.Time
	lastProbeLatencyMS      int
	lastSwitchAt            time.Time
	lastReason              string
	nextProbeAt             time.Time
	degradedLogged          bool
	stateSeq                uint64
}

type fallbackGeneration struct {
	id                uint64
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	wakeCh            chan struct{}
	spec              *fallbackspec.Spec
	configSHA256      string
	clashBaseURL      string
	clashSecret       string
	resetForNewConfig bool
	orderedTags       []string
	layers            [][]string
	groups            map[string]*fallbackGroupState
	hub               *probeHub
}

func (st *fallbackGroupState) resetTracking() {
	st.consecutiveFailures = 0
	st.primaryRecoverSuccesses = 0
	clear(st.recoverSuccesses)
	clear(st.lastSampleSeq)
}

func (st *fallbackGroupState) consumeSample(member string, seq uint64) bool {
	if seq == 0 {
		return true
	}
	if st.lastSampleSeq == nil {
		st.lastSampleSeq = make(map[string]uint64, 4)
	}
	if st.lastSampleSeq[member] == seq {
		return false
	}
	st.lastSampleSeq[member] = seq
	return true
}

// FallbackController drives priority-ordered steady-IP failover for sing-box selector groups
// via the local Clash API.
type FallbackController struct {
	logs                    *LogBuffer
	httpClient              *http.Client
	clock                   func() time.Time
	initialReconcileTimeout time.Duration
	initialReconcilePoll    time.Duration

	lifecycleMu  sync.Mutex
	mu           sync.Mutex
	active       *fallbackGeneration
	enabled      bool
	reason       string
	nextGenID    uint64
	configSHA256 string
	groups       map[string]*fallbackGroupState
}

func NewFallbackController(logs *LogBuffer) *FallbackController {
	return &FallbackController{
		logs: logs,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		clock:  time.Now,
		groups: make(map[string]*fallbackGroupState),
	}
}

func bindGenerationContext(parent context.Context, genCtx context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(genCtx, cancel)
	return ctx, func() {
		stop()
		cancel()
	}
}

func acquireGroupEval(ctx context.Context, st *fallbackGroupState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case st.evalSem <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-st.evalSem
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseGroupEval(st *fallbackGroupState) {
	<-st.evalSem
}

func buildTopologicalLayers(orderedTags []string, groups map[string]*fallbackGroupState) [][]string {
	if len(orderedTags) == 0 {
		return nil
	}
	levels := make(map[string]int, len(orderedTags))
	maxLevel := 0
	for _, tag := range orderedTags {
		st := groups[tag]
		if st == nil {
			continue
		}
		lvl := 0
		for _, member := range st.spec.Members {
			if member == tag {
				continue
			}
			if childLvl, ok := levels[member]; ok && childLvl+1 > lvl {
				lvl = childLvl + 1
			}
		}
		levels[tag] = lvl
		if lvl > maxLevel {
			maxLevel = lvl
		}
	}
	layers := make([][]string, maxLevel+1)
	for _, tag := range orderedTags {
		if lvl, ok := levels[tag]; ok {
			layers[lvl] = append(layers[lvl], tag)
		}
	}
	return layers
}

// Apply stops any running generation (cancelling and waiting for all in-flight periodic and Resume work)
// and starts a new isolated controller generation bound to spec and clashInfo.
// When resetForNewConfig is true (e.g. a new config_sha256 applied via /v1/apply), initial reconcile
// resets stale cache_file selections back to the primary member if primary is healthy.
func (c *FallbackController) Apply(parentCtx context.Context, spec *fallbackspec.Spec, configSHA256 string, clashInfo clashAPIInfo, resetForNewConfig bool) {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.stopLocked()

	if spec == nil || len(spec.Groups) == 0 {
		c.mu.Lock()
		c.active = nil
		c.enabled = false
		c.reason = "no_fallback_groups"
		c.configSHA256 = configSHA256
		c.groups = make(map[string]*fallbackGroupState)
		c.mu.Unlock()
		return
	}

	baseURL := normalizeClashBaseURL(clashInfo.Listen)
	if baseURL == "" {
		c.mu.Lock()
		c.active = nil
		c.enabled = false
		c.reason = "clash_api_disabled"
		c.configSHA256 = configSHA256
		c.groups = make(map[string]*fallbackGroupState)
		c.mu.Unlock()
		if c.logs != nil {
			c.logs.Append("failover", "warn", "fallback controller disabled: clash_api is not configured")
		}
		return
	}

	cloned := spec.Clone()
	cloned.Normalize()
	orderIdx, err := cloned.TopologicalOrder()
	if err != nil {
		c.mu.Lock()
		c.active = nil
		c.enabled = false
		c.reason = "invalid_fallback_cycle"
		c.configSHA256 = configSHA256
		c.groups = make(map[string]*fallbackGroupState)
		c.mu.Unlock()
		if c.logs != nil {
			c.logs.Append("failover", "warn", fmt.Sprintf("fallback controller disabled: %v", err))
		}
		return
	}
	now := c.clock()
	groups := make(map[string]*fallbackGroupState, len(orderIdx))
	tags := make([]string, 0, len(orderIdx))
	for _, idx := range orderIdx {
		g := cloned.Groups[idx]
		if len(g.Members) == 0 {
			continue
		}
		iv := time.Duration(g.IntervalSec) * time.Second
		if iv <= 0 {
			iv = time.Duration(fallbackspec.DefaultIntervalSec) * time.Second
		}
		cd := time.Duration(g.SwitchCooldownSec) * time.Second
		if cd <= 0 {
			cd = time.Duration(fallbackspec.DefaultSwitchCooldownSec) * time.Second
		}
		groups[g.Tag] = &fallbackGroupState{
			evalSem:          make(chan struct{}, 1),
			spec:             g,
			interval:         iv,
			cooldown:         cd,
			mode:             fallbackModeAuto,
			primary:          g.Members[0],
			expectedNow:      g.Members[0],
			recoverSuccesses: make(map[string]int, len(g.Members)),
			lastSampleSeq:    make(map[string]uint64, len(g.Members)),
			lastReason:       "initialized",
			nextProbeAt:      now.Add(iv),
		}
		tags = append(tags, g.Tag)
	}
	if len(tags) == 0 {
		c.mu.Lock()
		c.active = nil
		c.enabled = false
		c.reason = "no_fallback_groups"
		c.configSHA256 = configSHA256
		c.groups = make(map[string]*fallbackGroupState)
		c.mu.Unlock()
		return
	}

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	genCtx, cancel := context.WithCancel(parentCtx)

	c.mu.Lock()
	c.nextGenID++
	gen := &fallbackGeneration{
		id:                c.nextGenID,
		ctx:               genCtx,
		cancel:            cancel,
		wakeCh:            make(chan struct{}, 1),
		spec:              cloned,
		configSHA256:      configSHA256,
		clashBaseURL:      baseURL,
		clashSecret:       clashInfo.Secret,
		resetForNewConfig: resetForNewConfig,
		orderedTags:       tags,
		layers:            buildTopologicalLayers(tags, groups),
		groups:            groups,
	}
	gen.hub = newProbeHubWithContext(genCtx, &gen.wg, defaultFallbackMaxConcurrency, c.clock, func(ctx context.Context, node, probeURL string, timeoutMS int) (int, error) {
		return c.clashDelay(ctx, baseURL, clashInfo.Secret, node, probeURL, timeoutMS)
	})
	gen.wg.Add(1)
	c.active = gen
	c.enabled = true
	c.reason = ""
	c.configSHA256 = configSHA256
	c.groups = groups
	c.mu.Unlock()

	go c.runLoop(gen, resetForNewConfig)
}

// Stop cancels the active generation (including all in-flight periodic and Resume operations)
// and waits until every goroutine belonging to that generation has exited.
func (c *FallbackController) Stop() {
	c.lifecycleMu.Lock()
	defer c.lifecycleMu.Unlock()

	c.stopLocked()
}

func (c *FallbackController) stopLocked() {
	c.mu.Lock()
	old := c.active
	c.active = nil
	c.enabled = false
	c.reason = "stopped"
	c.configSHA256 = ""
	c.groups = make(map[string]*fallbackGroupState)
	c.mu.Unlock()

	if old != nil {
		old.cancel()
		old.wg.Wait()
	}
}

// StatusSnapshot returns a copy of the current controller status.
func (c *FallbackController) StatusSnapshot() FallbackStatusSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()

	gen := c.active
	snap := FallbackStatusSnapshot{
		Enabled:      c.enabled && gen != nil,
		Reason:       c.reason,
		ConfigSHA256: c.configSHA256,
		Groups:       make([]FallbackGroupStatus, 0),
	}
	if gen == nil {
		return snap
	}
	snap.Groups = make([]FallbackGroupStatus, 0, len(gen.orderedTags))
	for _, tag := range gen.orderedTags {
		st := gen.groups[tag]
		if st == nil {
			continue
		}
		item := FallbackGroupStatus{
			Tag:                     st.spec.Tag,
			Kind:                    st.spec.Kind,
			Mode:                    st.mode,
			Primary:                 st.primary,
			ExpectedNow:             st.expectedNow,
			ActualNow:               st.actualNow,
			Interval:                fmt.Sprintf("%ds", st.spec.IntervalSec),
			AutoFailback:            st.spec.AutoFailback,
			ConsecutiveFailures:     st.consecutiveFailures,
			PrimaryRecoverSuccesses: st.primaryRecoverSuccesses,
			LastProbeLatencyMS:      st.lastProbeLatencyMS,
			LastReason:              st.lastReason,
		}
		if !st.lastProbeAt.IsZero() {
			item.LastProbeAt = st.lastProbeAt.UTC().Format(time.RFC3339)
		}
		if !st.lastSwitchAt.IsZero() {
			item.LastSwitchAt = st.lastSwitchAt.UTC().Format(time.RFC3339)
		}
		snap.Groups = append(snap.Groups, item)
	}
	return snap
}

// Resume returns the selected group (or all overridden groups) to automatic
// management. Only the live selector snapshot is needed here. The generation's
// background loop handles health probes and any subsequent failback.
func (c *FallbackController) Resume(ctx context.Context, groupTag string) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	groupTag = strings.TrimSpace(groupTag)

	c.mu.Lock()
	gen := c.active
	if !c.enabled || gen == nil || gen.ctx.Err() != nil {
		reason := c.reason
		c.mu.Unlock()
		return 0, fmt.Errorf("fallback controller is not enabled (%s)", reason)
	}
	var targets []*fallbackGroupState
	if groupTag != "" {
		st, ok := gen.groups[groupTag]
		if !ok {
			c.mu.Unlock()
			return 0, fmt.Errorf("fallback group %q not found", groupTag)
		}
		targets = []*fallbackGroupState{st}
	} else {
		for _, tag := range gen.orderedTags {
			if st := gen.groups[tag]; st != nil && st.mode == fallbackModeManualOverride {
				targets = append(targets, st)
			}
		}
	}
	if len(targets) == 0 {
		c.mu.Unlock()
		return 0, nil
	}
	gen.wg.Add(1)
	c.mu.Unlock()
	defer gen.wg.Done()

	evalCtx, cancelEval := bindGenerationContext(ctx, gen.ctx)
	defer cancelEval()

	resumed, err := c.resumeGroups(evalCtx, gen, targets, groupTag != "")
	if resumed > 0 && gen.ctx.Err() == nil {
		if c.logs != nil {
			if groupTag != "" {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q resumed to automatic failover", groupTag))
			} else {
				c.logs.Append("failover", "info", fmt.Sprintf("resumed %d fallback group(s) to automatic failover", resumed))
			}
		}
		c.signalWakeForGen(gen)
	}
	return resumed, err
}

func (c *FallbackController) resumeGroups(ctx context.Context, gen *fallbackGeneration, targets []*fallbackGroupState, explicit bool) (int, error) {
	// Take group locks in generation order so no concurrent selection can
	// invalidate the shared snapshot between reading it and committing it.
	for _, st := range targets {
		if err := acquireGroupEval(ctx, st); err != nil {
			return 0, err
		}
		defer releaseGroupEval(st)
	}
	proxies, err := c.fetchProxiesForGen(ctx, gen)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != gen || gen.ctx.Err() != nil {
		return 0, context.Canceled
	}
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	for _, st := range targets {
		live := strings.TrimSpace(proxies[st.spec.Tag].Now)
		if live == "" || indexOfString(st.spec.Members, live) < 0 {
			return 0, fmt.Errorf("invalid live selection for fallback group %q", st.spec.Tag)
		}
	}

	now := c.clock()
	resumed := 0
	for _, st := range targets {
		if !explicit && st.mode != fallbackModeManualOverride {
			continue
		}
		st.actualNow = strings.TrimSpace(proxies[st.spec.Tag].Now)
		st.expectedNow = st.actualNow
		st.reconciled = true
		st.mode = fallbackModeAuto
		if st.actualNow != st.primary {
			st.mode = fallbackModeFailover
		}
		st.resetTracking()
		st.lastSwitchAt = time.Time{}
		st.lastReason = "manual_resumed"
		st.nextProbeAt = now
		st.stateSeq++
		resumed++
	}
	return resumed, nil
}

func (c *FallbackController) signalWake() {
	c.mu.Lock()
	gen := c.active
	c.mu.Unlock()
	c.signalWakeForGen(gen)
}

func (c *FallbackController) signalWakeForGen(gen *fallbackGeneration) {
	if gen == nil {
		return
	}
	select {
	case gen.wakeCh <- struct{}{}:
	default:
	}
}

func (c *FallbackController) runLoop(gen *fallbackGeneration, resetForNewConfig bool) {
	defer gen.wg.Done()

	c.reconcileInitial(gen, resetForNewConfig)

	for {
		nextWait := c.timeUntilNextProbe(gen)
		timer := time.NewTimer(nextWait)
		select {
		case <-gen.ctx.Done():
			timer.Stop()
			return
		case <-gen.wakeCh:
			timer.Stop()
			c.runOnceForGen(gen.ctx, gen, false)
		case <-timer.C:
			c.runOnceForGen(gen.ctx, gen, false)
		}
	}
}

func (c *FallbackController) timeUntilNextProbe(gen *fallbackGeneration) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.clock()
	minWait := 60 * time.Second
	for _, tag := range gen.orderedTags {
		st := gen.groups[tag]
		if st == nil {
			continue
		}
		wait := st.nextProbeAt.Sub(now)
		if wait <= 0 {
			return 5 * time.Millisecond
		}
		if wait < minWait {
			minWait = wait
		}
	}
	if minWait < 5*time.Millisecond {
		return 5 * time.Millisecond
	}
	return minWait
}

func (c *FallbackController) reconcileInitial(gen *fallbackGeneration, resetForNewConfig bool) {
	ctx := gen.ctx
	// Wait briefly for Clash API to answer /proxies on startup.
	var proxies map[string]clashProxyEntry
	var err error
	waitTimeout := c.initialReconcileTimeout
	if waitTimeout <= 0 {
		waitTimeout = 3 * time.Second
	}
	pollInterval := c.initialReconcilePoll
	if pollInterval <= 0 {
		pollInterval = 150 * time.Millisecond
	}
	deadline := c.clock().Add(waitTimeout)
	for {
		if ctx.Err() != nil {
			return
		}
		proxies, err = c.fetchProxiesForGen(ctx, gen)
		if err == nil {
			break
		}
		if !c.clock().Before(deadline) {
			if c.logs != nil {
				c.logs.Append("failover", "warn", fmt.Sprintf("initial fallback reconcile deferred: clash API unreachable (%v)", err))
			}
			return
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}

	for _, tag := range gen.orderedTags {
		if ctx.Err() != nil {
			return
		}
		st := gen.groups[tag]
		if st == nil {
			continue
		}
		if err := acquireGroupEval(ctx, st); err != nil {
			return
		}
		c.mu.Lock()
		alreadyReconciled := st.reconciled
		c.mu.Unlock()
		if !alreadyReconciled {
			c.reconcileInitialGroupHeld(ctx, gen, proxies, st, resetForNewConfig)
		}
		releaseGroupEval(st)
	}
}

// reconcileInitialGroupHeld aligns group state with Clash API on first reachability.
// It returns true when it already probed/switched or entered a terminal startup state
// (degraded or switch failure) so a deferred caller does not re-evaluate on the same tick.
func (c *FallbackController) reconcileInitialGroupHeld(
	ctx context.Context,
	gen *fallbackGeneration,
	proxies map[string]clashProxyEntry,
	st *fallbackGroupState,
	resetForNewConfig bool,
) bool {
	if ctx.Err() != nil || gen.ctx.Err() != nil {
		return false
	}
	c.mu.Lock()
	spec := st.spec
	primary := st.primary
	c.mu.Unlock()

	tag := spec.Tag
	entry, exists := proxies[tag]
	actualNow := ""
	if exists {
		actualNow = strings.TrimSpace(entry.Now)
	}

	if resetForNewConfig {
		// New config applied: reset stale cache_file selection back to primary if primary is healthy.
		if actualNow != "" && actualNow != primary {
			healthy, delay, _, _ := c.probeMember(ctx, gen, proxies, primary, spec)
			if ctx.Err() != nil || gen.ctx.Err() != nil {
				return false
			}
			if healthy {
				if selErr := c.selectMember(ctx, gen, tag, primary); selErr == nil {
					c.mu.Lock()
					st.expectedNow = primary
					st.actualNow = primary
					st.mode = fallbackModeAuto
					st.degradedLogged = false
					st.reconciled = true
					st.lastReason = "reconciled_new_config"
					st.stateSeq++
					c.mu.Unlock()
					if c.logs != nil {
						c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q reset to primary %q after config apply (latency=%dms)", tag, primary, delay))
					}
					return true
				} else {
					if ctx.Err() != nil || gen.ctx.Err() != nil {
						return false
					}
					// Keep expectedNow aligned with live actualNow so the next cycle retries
					// failback instead of misclassifying the failed switch as manual_override.
					c.mu.Lock()
					st.expectedNow = actualNow
					st.actualNow = actualNow
					st.mode = fallbackModeFailover
					st.reconciled = true
					st.lastReason = "startup_reset_failed"
					st.stateSeq++
					c.mu.Unlock()
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q failed to reset to primary %q at startup (%v); staying on %q", tag, primary, selErr, actualNow))
					}
					return true
				}
			}
			// Primary unhealthy at startup: pick first healthy member if any.
			selected := ""
			for idx, member := range spec.Members {
				if idx == 0 {
					continue
				}
				if ok, _, _, _ := c.probeMember(ctx, gen, proxies, member, spec); ok {
					selected = member
					break
				}
				if ctx.Err() != nil || gen.ctx.Err() != nil {
					return false
				}
			}
			if selected != "" {
				if selected == actualNow {
					c.mu.Lock()
					st.mode = fallbackModeFailover
					st.expectedNow = actualNow
					st.actualNow = actualNow
					st.reconciled = true
					st.lastReason = "startup_primary_unhealthy"
					st.stateSeq++
					c.mu.Unlock()
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q primary %q unhealthy at startup; keeping healthy backup %q", tag, primary, actualNow))
					}
					return true
				}
				if selErr := c.selectMember(ctx, gen, tag, selected); selErr == nil {
					c.mu.Lock()
					st.mode = fallbackModeFailover
					st.expectedNow = selected
					st.actualNow = selected
					st.lastSwitchAt = c.clock()
					st.reconciled = true
					st.lastReason = "startup_primary_unhealthy"
					st.stateSeq++
					c.mu.Unlock()
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q primary %q unhealthy at startup; switched to %q", tag, primary, selected))
					}
					return true
				} else {
					if ctx.Err() != nil || gen.ctx.Err() != nil {
						return false
					}
					c.mu.Lock()
					st.mode = fallbackModeFailover
					st.expectedNow = actualNow
					st.actualNow = actualNow
					st.reconciled = true
					st.lastReason = "startup_switch_failed"
					st.stateSeq++
					c.mu.Unlock()
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q failed to switch to healthy backup %q at startup (%v); staying on %q", tag, selected, selErr, actualNow))
					}
					return true
				}
			}
			// All members unhealthy at startup: mark degraded while keeping expectedNow aligned
			// to actualNow so subsequent cycles recover cleanly instead of locking manual_override.
			c.mu.Lock()
			st.mode = fallbackModeDegraded
			st.expectedNow = actualNow
			st.actualNow = actualNow
			st.degradedLogged = true
			st.reconciled = true
			st.lastReason = "all_members_unhealthy"
			st.stateSeq++
			c.mu.Unlock()
			if c.logs != nil {
				c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q entered degraded state at startup: all %d members unhealthy (keeping %q)", tag, len(spec.Members), actualNow))
			}
			return true
		}
		if ctx.Err() != nil || gen.ctx.Err() != nil {
			return false
		}
		c.mu.Lock()
		st.expectedNow = primary
		if actualNow != "" {
			st.actualNow = actualNow
		} else {
			st.actualNow = primary
		}
		st.mode = fallbackModeAuto
		st.reconciled = true
		st.lastReason = "reconciled_new_config"
		st.stateSeq++
		c.mu.Unlock()
		return false
	}

	// Same config restart/reload: align to current cache_file selection without forced reset.
	c.mu.Lock()
	if actualNow != "" {
		st.actualNow = actualNow
		st.expectedNow = actualNow
		if actualNow == primary {
			st.mode = fallbackModeAuto
			st.lastReason = "reconciled_primary"
		} else {
			st.mode = fallbackModeFailover
			st.lastReason = "reconciled_cached_backup"
		}
	} else {
		st.actualNow = primary
		st.expectedNow = primary
		st.mode = fallbackModeAuto
		st.lastReason = "reconciled_primary"
	}
	st.reconciled = true
	st.stateSeq++
	c.mu.Unlock()
	return false
}

// runOnce evaluates all groups whose nextProbeAt <= now (or all groups if forceAll is true).
func (c *FallbackController) runOnce(ctx context.Context, forceAll bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	gen := c.active
	if !c.enabled || gen == nil || gen.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	gen.wg.Add(1)
	c.mu.Unlock()
	defer gen.wg.Done()

	evalCtx, cancelEval := bindGenerationContext(ctx, gen.ctx)
	defer cancelEval()

	c.runOnceForGen(evalCtx, gen, forceAll)
}

func (c *FallbackController) runOnceForGen(ctx context.Context, gen *fallbackGeneration, forceAll bool) {
	if ctx.Err() != nil || gen == nil || gen.ctx.Err() != nil {
		return
	}

	now := c.clock()
	c.mu.Lock()
	dueSet := make(map[string]bool, len(gen.orderedTags))
	preSnapSeq := make(map[string]uint64, len(gen.orderedTags))
	dueCount := 0
	for _, tag := range gen.orderedTags {
		st := gen.groups[tag]
		if st == nil {
			continue
		}
		if forceAll || !st.nextProbeAt.After(now) {
			dueSet[tag] = true
			preSnapSeq[tag] = st.stateSeq
			dueCount++
		}
	}
	c.mu.Unlock()

	if dueCount == 0 {
		return
	}

	proxies, err := c.fetchProxiesForGen(ctx, gen)
	if err != nil {
		if ctx.Err() != nil || gen.ctx.Err() != nil {
			return
		}
		// Clash API temporarily unreachable (e.g. during reload); reschedule only unchanged due tags without mutating state.
		reschedNow := c.clock()
		c.mu.Lock()
		for tag := range dueSet {
			if st := gen.groups[tag]; st != nil && st.stateSeq == preSnapSeq[tag] && (forceAll || !st.nextProbeAt.After(reschedNow)) {
				st.nextProbeAt = reschedNow.Add(st.interval)
			}
		}
		c.mu.Unlock()
		return
	}

	evalOne := func(st *fallbackGroupState, priorLayerRan bool) {
		if err := acquireGroupEval(ctx, st); err != nil {
			return
		}
		defer releaseGroupEval(st)
		if ctx.Err() != nil || gen.ctx.Err() != nil {
			return
		}

		c.mu.Lock()
		tag := st.spec.Tag
		curSeq := st.stateSeq
		nextDue := st.nextProbeAt
		c.mu.Unlock()

		// If Resume (or another concurrent evaluation) already updated and rescheduled this group
		// into the future, skip this stale periodic work item.
		if !forceAll && c.clock().Before(nextDue) {
			return
		}

		groupProxies := proxies
		if curSeq != preSnapSeq[tag] || priorLayerRan {
			freshProxies, fetchErr := c.fetchProxiesForGen(ctx, gen)
			if fetchErr != nil {
				if ctx.Err() == nil && gen.ctx.Err() == nil {
					c.mu.Lock()
					st.nextProbeAt = c.clock().Add(st.interval)
					c.mu.Unlock()
				}
				return
			}
			groupProxies = freshProxies
		}

		_, _ = c.evaluateGroupHeld(ctx, gen, groupProxies, st)
	}

	// Evaluate layer by layer so parent groups observe fresh child aggregate health,
	// while independent groups in the same layer run concurrently without head-of-line blocking.
	priorLayerRan := false
	for _, layer := range gen.layers {
		if ctx.Err() != nil || gen.ctx.Err() != nil {
			return
		}
		var layerTargets []*fallbackGroupState
		for _, tag := range layer {
			if dueSet[tag] {
				if st := gen.groups[tag]; st != nil {
					layerTargets = append(layerTargets, st)
				}
			}
		}
		if len(layerTargets) == 0 {
			continue
		}
		if len(layerTargets) == 1 {
			evalOne(layerTargets[0], priorLayerRan)
			priorLayerRan = true
			continue
		}
		var wg sync.WaitGroup
		for _, st := range layerTargets {
			wg.Add(1)
			go func(target *fallbackGroupState, needFresh bool) {
				defer wg.Done()
				evalOne(target, needFresh)
			}(st, priorLayerRan)
		}
		wg.Wait()
		priorLayerRan = true
	}
}

func (c *FallbackController) evaluateGroupHeld(ctx context.Context, gen *fallbackGeneration, proxies map[string]clashProxyEntry, st *fallbackGroupState) (bool, error) {
	if gen == nil || gen.ctx.Err() != nil {
		return false, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if st == nil {
		return false, nil
	}
	c.mu.Lock()
	spec := st.spec
	expectedNow := st.expectedNow
	mode := st.mode
	primary := st.primary
	c.mu.Unlock()

	tag := spec.Tag
	now := c.clock()
	defer func() {
		if gen.ctx.Err() != nil || ctx.Err() != nil {
			return
		}
		c.mu.Lock()
		st.nextProbeAt = c.clock().Add(st.interval)
		st.stateSeq++
		c.mu.Unlock()
	}()

	entry, exists := proxies[tag]
	if !exists {
		return false, nil
	}
	actualNow := entry.Now

	// If initial startup reconciliation was deferred (e.g. Clash API was still starting up
	// beyond the initial reconcile timeout), complete it before manual override detection
	// so a cached backup selection is not misclassified as manual_override.
	c.mu.Lock()
	reconciled := st.reconciled
	c.mu.Unlock()
	if !reconciled {
		handled := c.reconcileInitialGroupHeld(ctx, gen, proxies, st, gen.resetForNewConfig)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if handled {
			return false, nil
		}
		c.mu.Lock()
		expectedNow = st.expectedNow
		mode = st.mode
		if st.actualNow != "" {
			actualNow = st.actualNow
		}
		c.mu.Unlock()
	}

	// Step 1: Detect external/manual selector override via Clash API.
	if actualNow != "" && expectedNow != "" && actualNow != expectedNow {
		if spec.ManualOverrideMode == fallbackspec.ManualOverrideStrict {
			if err := c.selectMember(ctx, gen, tag, expectedNow); err == nil {
				actualNow = expectedNow
				if c.logs != nil {
					c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q strict mode restored %q", tag, expectedNow))
				}
			} else if gen.ctx.Err() != nil {
				return false, context.Canceled
			} else if ctx.Err() != nil {
				return false, ctx.Err()
			}
		} else {
			c.mu.Lock()
			st.mode = fallbackModeManualOverride
			st.expectedNow = actualNow
			st.actualNow = actualNow
			st.resetTracking()
			st.lastReason = "manual_override"
			c.mu.Unlock()
			mode = fallbackModeManualOverride
			expectedNow = actualNow
			if c.logs != nil {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q manual override detected -> %q (rescue mode active)", tag, actualNow))
			}
		}
	} else if actualNow != "" {
		c.mu.Lock()
		st.actualNow = actualNow
		c.mu.Unlock()
	}

	target := expectedNow
	if target == "" {
		target = primary
	}

	// Single-member or empty boundary: probe for observability, never thrash.
	if len(spec.Members) <= 1 {
		healthy, delay, seq, _ := c.probeMember(ctx, gen, proxies, target, spec)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.mode = fallbackModeAuto
			st.consecutiveFailures = 0
			st.degradedLogged = false
			st.lastReason = "primary_healthy"
		} else if st.consumeSample(target, seq) {
			st.consecutiveFailures++
			if st.consecutiveFailures >= spec.MaxFailedTimes {
				st.mode = fallbackModeDegraded
				st.lastReason = "all_members_unhealthy"
				if !st.degradedLogged {
					st.degradedLogged = true
					if c.logs != nil {
						c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q degraded: only member %q is unhealthy", tag, target))
					}
				}
			}
		}
		c.mu.Unlock()
		return false, nil
	}

	switch mode {
	case fallbackModeAuto:
		healthy, delay, seq, _ := c.probeMember(ctx, gen, proxies, primary, spec)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(primary, seq)
			st.consecutiveFailures = 0
			st.degradedLogged = false
			st.lastReason = "primary_healthy"
			c.mu.Unlock()
			return false, nil
		}
		if !st.consumeSample(primary, seq) {
			c.mu.Unlock()
			return false, nil
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails < spec.MaxFailedTimes {
			c.mu.Lock()
			st.lastReason = fmt.Sprintf("primary_probe_failed_%d_of_%d", fails, spec.MaxFailedTimes)
			c.mu.Unlock()
			return false, nil
		}

		// Failover immediately (never blocked by switch_cooldown).
		return c.failoverToNextHealthy(ctx, gen, proxies, st, primary, "primary_failed")

	case fallbackModeFailover:
		// 1. Check debounced priority failback across all higher-priority candidates (0..curIdx-1)
		// when auto_failback is enabled.
		curIdx := indexOfString(spec.Members, target)
		if curIdx < 0 {
			curIdx = len(spec.Members)
		}
		if spec.AutoFailback && curIdx > 0 {
			for idx := 0; idx < curIdx; idx++ {
				cand := spec.Members[idx]
				cHealthy, cDelay, cSeq, _ := c.probeMember(ctx, gen, proxies, cand, spec)
				if gen.ctx.Err() != nil {
					return false, context.Canceled
				}
				if err := ctx.Err(); err != nil {
					return false, err
				}
				c.mu.Lock()
				if st.recoverSuccesses == nil {
					st.recoverSuccesses = make(map[string]int, len(spec.Members))
				}
				if cHealthy {
					if st.consumeSample(cand, cSeq) {
						st.recoverSuccesses[cand]++
					}
				} else {
					st.consumeSample(cand, cSeq)
					st.recoverSuccesses[cand] = 0
				}
				st.primaryRecoverSuccesses = st.recoverSuccesses[primary]
				recCount := st.recoverSuccesses[cand]
				cooldownOK := st.lastSwitchAt.IsZero() || now.Sub(st.lastSwitchAt) >= st.cooldown
				c.mu.Unlock()

				if cHealthy && recCount >= spec.RecoverSuccessTimes && cooldownOK {
					selErr := c.selectMember(ctx, gen, tag, cand)
					if selErr != nil {
						if gen.ctx.Err() != nil {
							return false, context.Canceled
						}
						if err := ctx.Err(); err != nil {
							return false, err
						}
						return false, selErr
					}
					newMode := fallbackModeFailover
					reason := "higher_priority_backup_recovered"
					if idx == 0 {
						newMode = fallbackModeAuto
						reason = "primary_recovered"
					}
					c.mu.Lock()
					st.mode = newMode
					st.expectedNow = cand
					st.actualNow = cand
					st.resetTracking()
					st.lastProbeAt = now
					st.lastProbeLatencyMS = cDelay
					st.lastSwitchAt = now
					st.degradedLogged = false
					st.lastReason = reason
					c.mu.Unlock()
					if c.logs != nil {
						if idx == 0 {
							c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered to primary %q (latency=%dms)", tag, cand, cDelay))
						} else {
							c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered to higher-priority backup %q (latency=%dms)", tag, cand, cDelay))
						}
					}
					return true, nil
				}
			}
		}

		// 2. Check current active backup health.
		healthy, delay, seq, _ := c.probeMember(ctx, gen, proxies, target, spec)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.consecutiveFailures = 0
			c.mu.Unlock()
			return false, nil
		}
		if !st.consumeSample(target, seq) {
			c.mu.Unlock()
			return false, nil
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails >= spec.MaxFailedTimes {
			return c.failoverToNextHealthy(ctx, gen, proxies, st, target, "backup_failed")
		}
		return false, nil

	case fallbackModeManualOverride:
		// Rescue mode: do not auto-failback, but continue monitoring overridden target.
		healthy, delay, seq, _ := c.probeMember(ctx, gen, proxies, target, spec)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = delay
		if healthy {
			st.consumeSample(target, seq)
			st.consecutiveFailures = 0
			c.mu.Unlock()
			return false, nil
		}
		if !st.consumeSample(target, seq) {
			c.mu.Unlock()
			return false, nil
		}
		st.consecutiveFailures++
		fails := st.consecutiveFailures
		c.mu.Unlock()

		if fails >= spec.MaxFailedTimes {
			return c.failoverToNextHealthy(ctx, gen, proxies, st, target, "manual_override_rescue")
		}
		return false, nil

	case fallbackModeDegraded:
		// All members were unhealthy; scan in priority order and recover to first healthy member.
		for idx, member := range spec.Members {
			healthy, delay, _, _ := c.probeMember(ctx, gen, proxies, member, spec)
			if gen.ctx.Err() != nil {
				return false, context.Canceled
			}
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if !healthy {
				continue
			}
			if selErr := c.selectMember(ctx, gen, tag, member); selErr != nil {
				if gen.ctx.Err() != nil {
					return false, context.Canceled
				}
				if err := ctx.Err(); err != nil {
					return false, err
				}
				return false, selErr
			}
			newMode := fallbackModeFailover
			reason := "recovered_to_backup"
			if idx == 0 {
				newMode = fallbackModeAuto
				reason = "recovered_from_degraded"
			}
			c.mu.Lock()
			st.mode = newMode
			st.expectedNow = member
			st.actualNow = member
			st.resetTracking()
			st.lastProbeAt = now
			st.lastProbeLatencyMS = delay
			st.lastSwitchAt = now
			st.degradedLogged = false
			st.lastReason = reason
			c.mu.Unlock()
			if c.logs != nil {
				c.logs.Append("failover", "info", fmt.Sprintf("fallback group %q recovered from degraded -> %q (latency=%dms)", tag, member, delay))
			}
			return true, nil
		}
		c.mu.Lock()
		st.lastProbeAt = now
		st.lastProbeLatencyMS = 0
		st.lastReason = "all_members_unhealthy"
		c.mu.Unlock()
		return false, nil
	}
	return false, nil
}

func (c *FallbackController) failoverToNextHealthy(
	ctx context.Context,
	gen *fallbackGeneration,
	proxies map[string]clashProxyEntry,
	st *fallbackGroupState,
	failedMember, reason string,
) (bool, error) {
	spec := st.spec
	now := c.clock()
	for idx, cand := range spec.Members {
		if cand == failedMember {
			continue
		}
		healthy, delay, _, _ := c.probeMember(ctx, gen, proxies, cand, spec)
		if gen.ctx.Err() != nil {
			return false, context.Canceled
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !healthy {
			continue
		}
		if err := c.selectMember(ctx, gen, spec.Tag, cand); err != nil {
			if c.logs != nil && ctx.Err() == nil && gen.ctx.Err() == nil {
				c.logs.Append("failover", "error", fmt.Sprintf("fallback group %q failed to switch to %q: %v", spec.Tag, cand, err))
			}
			if gen.ctx.Err() != nil {
				return false, context.Canceled
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return false, ctxErr
			}
			return false, err
		}
		newMode := fallbackModeFailover
		if idx == 0 {
			newMode = fallbackModeAuto
		}
		c.mu.Lock()
		st.mode = newMode
		st.expectedNow = cand
		st.actualNow = cand
		st.resetTracking()
		st.lastProbeLatencyMS = delay
		st.lastSwitchAt = now
		st.degradedLogged = false
		st.lastReason = reason
		c.mu.Unlock()
		if c.logs != nil {
			c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q switched %q -> %q (reason=%s, latency=%dms)", spec.Tag, failedMember, cand, reason, delay))
		}
		return true, nil
	}

	if gen.ctx.Err() != nil {
		return false, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	c.mu.Lock()
	st.mode = fallbackModeDegraded
	st.lastReason = "all_members_unhealthy"
	shouldLog := !st.degradedLogged
	st.degradedLogged = true
	c.mu.Unlock()
	if shouldLog && c.logs != nil {
		c.logs.Append("failover", "warn", fmt.Sprintf("fallback group %q entered degraded state: all %d members unhealthy", spec.Tag, len(spec.Members)))
	}
	return false, nil
}

func isBuiltInAlwaysHealthy(tag string) bool {
	switch strings.TrimSpace(tag) {
	case "direct", "DIRECT", "🎯 全球直连", "block", "REJECT":
		return true
	default:
		return false
	}
}

func (c *FallbackController) selectMember(ctx context.Context, gen *fallbackGeneration, groupTag, member string) error {
	if gen == nil || gen.ctx.Err() != nil {
		return context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.clashSelect(ctx, gen.clashBaseURL, gen.clashSecret, groupTag, member)
}

func (c *FallbackController) probeMember(ctx context.Context, gen *fallbackGeneration, proxies map[string]clashProxyEntry, member string, spec fallbackspec.GroupSpec) (bool, int, uint64, error) {
	if isBuiltInAlwaysHealthy(member) {
		return true, 0, 0, nil
	}
	if gen == nil || gen.ctx.Err() != nil {
		return false, 0, 0, context.Canceled
	}

	// Child managed fallback group inherits aggregate health (evaluated in an earlier layer).
	c.mu.Lock()
	child, isManaged := gen.groups[member]
	var childHealthy bool
	var childDelay int
	if isManaged && child != nil {
		childHealthy = child.mode != fallbackModeDegraded
		childDelay = child.lastProbeLatencyMS
	}
	hub := gen.hub
	c.mu.Unlock()
	if isManaged {
		return childHealthy, childDelay, 0, nil
	}

	// Resolve nested selector/urltest chains to their active leaf node with cycle guard.
	leaf := resolveLeafProxy(proxies, member)
	if isBuiltInAlwaysHealthy(leaf) {
		return true, 0, 0, nil
	}
	if hub == nil {
		return false, 0, 0, errors.New("probe hub not initialized")
	}

	iv := time.Duration(spec.IntervalSec) * time.Second
	if iv <= 0 {
		iv = time.Duration(fallbackspec.DefaultIntervalSec) * time.Second
	}
	ttl := iv / 2
	if ttl > 10*time.Second {
		ttl = 10 * time.Second
	}
	if ttl < 50*time.Millisecond {
		ttl = 50 * time.Millisecond
	}
	return hub.Probe(ctx, leaf, spec.URL, spec.TimeoutMs, ttl)
}

func resolveLeafProxy(proxies map[string]clashProxyEntry, start string) string {
	cur := start
	visited := make(map[string]bool, 4)
	for hop := 0; hop < maxProxyChainHops; hop++ {
		if visited[cur] {
			return cur
		}
		visited[cur] = true
		entry, ok := proxies[cur]
		if !ok || strings.TrimSpace(entry.Now) == "" {
			return cur
		}
		cur = entry.Now
	}
	return cur
}

func (c *FallbackController) fetchProxiesForGen(ctx context.Context, gen *fallbackGeneration) (map[string]clashProxyEntry, error) {
	if gen == nil || gen.clashBaseURL == "" {
		return nil, errors.New("clash API disabled")
	}
	if gen.ctx.Err() != nil {
		return nil, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, fallbackSnapshotTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, gen.clashBaseURL+"/proxies", nil)
	if err != nil {
		return nil, err
	}
	if gen.clashSecret != "" {
		req.Header.Set("Authorization", "Bearer "+gen.clashSecret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("clash API GET /proxies returned HTTP %d", resp.StatusCode)
	}
	var payload clashProxiesResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&payload); err != nil {
		return nil, err
	}
	return payload.Proxies, nil
}

func (c *FallbackController) clashDelay(ctx context.Context, baseURL, secret, node, probeURL string, timeoutMS int) (int, error) {
	if timeoutMS <= 0 {
		timeoutMS = fallbackspec.DefaultTimeoutMs
	}
	reqTimeout := time.Duration(timeoutMS)*time.Millisecond + 2500*time.Millisecond
	reqCtx, cancel := context.WithTimeout(ctx, reqTimeout)
	defer cancel()

	q := url.Values{}
	q.Set("url", probeURL)
	q.Set("timeout", fmt.Sprintf("%d", timeoutMS))
	endpoint := baseURL + "/proxies/" + url.PathEscape(node) + "/delay?" + q.Encode()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return 0, fmt.Errorf("delay probe HTTP %d", resp.StatusCode)
	}
	var body clashDelayResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return 0, err
	}
	if body.Delay <= 0 {
		return 0, errors.New("delay probe returned non-positive latency")
	}
	return body.Delay, nil
}

func (c *FallbackController) clashSelect(ctx context.Context, baseURL, secret, groupTag, member string) error {
	reqCtx, cancel := context.WithTimeout(ctx, fallbackSwitchTimeout)
	defer cancel()

	payload, err := json.Marshal(map[string]string{"name": member})
	if err != nil {
		return err
	}
	endpoint := baseURL + "/proxies/" + url.PathEscape(groupTag)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clash API PUT /proxies/%s returned HTTP %d", groupTag, resp.StatusCode)
	}
	return nil
}

func normalizeClashBaseURL(listen string) string {
	listen = strings.TrimSpace(listen)
	if listen == "" {
		return ""
	}
	if strings.HasPrefix(listen, "http://") || strings.HasPrefix(listen, "https://") {
		return strings.TrimRight(listen, "/")
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "*" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func indexOfString(items []string, target string) int {
	for i, s := range items {
		if s == target {
			return i
		}
	}
	return -1
}

// loadFallbackSpec reads a persisted fallback spec JSON file if it exists and matches expectedConfigSHA.
func loadFallbackSpec(path, expectedConfigSHA string) *fallbackspec.Spec {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil
	}
	var spec fallbackspec.Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil
	}
	spec.Normalize()
	if err := spec.Validate(); err != nil {
		return nil
	}
	if expectedConfigSHA != "" && !strings.EqualFold(strings.TrimSpace(spec.ConfigSHA256), strings.TrimSpace(expectedConfigSHA)) {
		return nil
	}
	return &spec
}

// writeFallbackSpec atomically persists a fallback spec JSON (0600) or removes the file when spec is nil.
func writeFallbackSpec(path string, spec *fallbackspec.Spec) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	if spec == nil || len(spec.Groups) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	encoded, err := json.MarshalIndent(spec, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(path, encoded, 0o600)
}
