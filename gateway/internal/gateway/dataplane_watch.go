package gateway

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"time"
)

const (
	dataplaneTableCheckInterval    = time.Minute
	dataplaneWatchInitialDelay     = 2 * time.Second
	dataplaneWatchProbeTimeout     = 3 * time.Second
	dataplaneWatchReconcileTimeout = 8 * time.Second
	dataplaneWatchMaxBackoff       = 30 * time.Second
	dataplaneWatchShutdownWait     = 10 * time.Second
)

func (s *Supervisor) checkDataplaneReady(ctx context.Context) bool {
	if s.dataplaneReadyFn != nil {
		return s.dataplaneReadyFn(ctx, s.cfg)
	}
	return dataplaneReady(ctx, s.cfg)
}

func (s *Supervisor) canWatchDataplane() bool {
	if s.lifecycle.Err() != nil {
		return false
	}
	s.mu.Lock()
	ok := s.running && !s.stopped && !s.shuttingDown && !s.managedPause
	s.mu.Unlock()
	return ok
}

// StartDataplaneWatcher launches a lightweight background loop that detects
// missing or linkdown dataplane routes/rules (e.g. carrier bounce flushing
// table 90) and invokes the idempotent "reconcile" hook without restarting
// sing-box. Safe to call more than once.
func (s *Supervisor) StartDataplaneWatcher() {
	mode := strings.ToLower(strings.TrimSpace(s.cfg.NetworkMode))
	if mode != "pbr_return" {
		return
	}
	if s.cfg.DataplaneWatchInterval <= 0 {
		return
	}
	if s.dataplane == nil || !s.dataplane.Available() {
		return
	}
	if s.dataplaneReadyFn == nil && runtime.GOOS != "linux" {
		return
	}

	s.mu.Lock()
	if s.dataplaneWatchStarted || s.stopped || s.shuttingDown {
		s.mu.Unlock()
		return
	}
	s.dataplaneWatchStarted = true
	s.watchWg.Add(1)
	s.mu.Unlock()

	go s.dataplaneWatchLoop()
}

// WaitDataplaneWatcherStopped blocks until the dataplane watcher goroutine
// exits after BeginShutdown, bounded by ctx and a safety ceiling so shutdown
// can never deadlock.
func (s *Supervisor) WaitDataplaneWatcherStopped(ctx context.Context) {
	s.mu.Lock()
	started := s.dataplaneWatchStarted
	s.mu.Unlock()
	if !started {
		return
	}

	done := make(chan struct{})
	go func() {
		s.watchWg.Wait()
		close(done)
	}()

	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	timer := time.NewTimer(dataplaneWatchShutdownWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctxDone:
	case <-timer.C:
	}
}

func (s *Supervisor) dataplaneWatchLoop() {
	defer s.watchWg.Done()

	interval := s.cfg.DataplaneWatchInterval
	wait := min(dataplaneWatchInitialDelay, interval)
	consecutiveFailures := 0
	nextTableCheck := time.Now().Add(dataplaneTableCheckInterval)

	for {
		timer := time.NewTimer(wait)
		select {
		case <-s.lifecycle.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		checkTables := !time.Now().Before(nextTableCheck)
		if checkTables {
			nextTableCheck = time.Now().Add(dataplaneTableCheckInterval)
		}
		err := s.reconcileDataplaneOnce(checkTables)
		if err != nil {
			if s.lifecycle.Err() != nil {
				return
			}
			consecutiveFailures++
			wait = nextDataplaneWatchBackoff(interval, consecutiveFailures)
			if s.logs != nil {
				s.logs.Append("agent", "warn", fmt.Sprintf(
					"dataplane reconcile failed (attempt=%d, retry_in=%s): %v",
					consecutiveFailures,
					wait,
					err,
				))
			}
			continue
		}
		consecutiveFailures = 0
		wait = interval
	}
}

func nextDataplaneWatchBackoff(base time.Duration, failures int) time.Duration {
	if base <= 0 {
		base = defaultDataplaneWatchInterval
	}
	ceiling := max(base, dataplaneWatchMaxBackoff)
	if failures <= 1 {
		return min(base, ceiling)
	}
	shift := min(failures-1, 4)
	backoff := base << shift
	if backoff <= 0 || backoff > ceiling {
		return ceiling
	}
	return backoff
}

func (s *Supervisor) reconcileDataplaneOnce(checkTables bool) error {
	ready := func() bool {
		ctx, cancel := context.WithTimeout(s.lifecycle, dataplaneWatchProbeTimeout)
		defer cancel()
		if !s.checkDataplaneReady(ctx) {
			return false
		}
		if !checkTables {
			return true
		}
		drift, err := pbrDataplaneDrift(ctx, s.cfg)
		if err != nil && s.logs != nil {
			s.logs.Append("agent", "warn", fmt.Sprintf("dataplane table check skipped: %v", err))
		}
		return !drift
	}
	if !s.canWatchDataplane() || ready() {
		return nil
	}

	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	if !s.canWatchDataplane() || ready() {
		return nil
	}

	reconcileCtx, reconcileCancel := context.WithTimeout(s.lifecycle, dataplaneWatchReconcileTimeout)
	err := s.dataplane.Run(reconcileCtx, "reconcile")
	reconcileCancel()
	if err != nil {
		return err
	}

	if !ready() {
		if s.lifecycle.Err() != nil {
			return nil
		}
		return fmt.Errorf("dataplane still not ready after reconcile (mode=%s engine=%s)", s.cfg.NetworkMode, s.cfg.ProxyEngine)
	}
	if s.logs != nil {
		s.logs.Append("agent", "info", fmt.Sprintf(
			"dataplane drift detected (mode=%s engine=%s); reconciled routes and rules",
			s.cfg.NetworkMode,
			s.cfg.ProxyEngine,
		))
	}
	return nil
}
