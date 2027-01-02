package sysupdate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func setupStackKernelSlots(t *testing.T, svc *Service, root string) {
	t.Helper()
	svc.KernelEnabled = boolPtr(true)
	svc.Arch = runtime.GOARCH
	kernelDir := filepath.Join(root, "kernel")
	svc.KernelDir = kernelDir
	svc.BootstrapConfigPath = filepath.Join(root, "bootstrap.json")
	svc.GatewayConfigPath = filepath.Join(root, "config.json")
	if err := os.WriteFile(svc.BootstrapConfigPath, []byte(`{"log":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc.GatewayConfigPath, []byte(`{"log":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	allTags := strings.Join(requiredSingBoxBuildTags, ",")
	bin12 := buildFakeStaticSingBox(t, "1.14.12", allTags)
	bin09 := buildFakeStaticSingBox(t, "1.14.9", allTags)
	slot12 := filepath.Join(kernelDir, "v1.14.12")
	slot09 := filepath.Join(kernelDir, "v1.14.9")
	if err := os.MkdirAll(slot12, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(slot09, 0o755); err != nil {
		t.Fatal(err)
	}
	b12, err := os.ReadFile(bin12)
	if err != nil {
		t.Fatal(err)
	}
	b09, err := os.ReadFile(bin09)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slot12, "sing-box"), b12, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slot09, "sing-box"), b09, 0o755); err != nil {
		t.Fatal(err)
	}
	sum12 := sha256.Sum256(b12)
	sum09 := sha256.Sum256(b09)
	m12, _ := json.Marshal(KernelSlotMeta{Version: "1.14.12", SHA256: hex.EncodeToString(sum12[:]), InstalledAt: "2026-12-30T00:00:00Z", LastUsedAt: "2026-12-30T00:00:00Z"})
	m09, _ := json.Marshal(KernelSlotMeta{Version: "1.14.9", SHA256: hex.EncodeToString(sum09[:]), InstalledAt: "2026-12-29T00:00:00Z", LastUsedAt: "2026-12-29T00:00:00Z"})
	if err := os.WriteFile(filepath.Join(slot12, "meta.json"), m12, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slot09, "meta.json"), m09, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(slot12, filepath.Join(kernelDir, "current")); err != nil {
		t.Fatal(err)
	}
}

func TestStartOperationsReconcileFinishedInFlightWithoutView(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("linux amd64/arm64 static sing-box test binary required")
	}

	svc, root := newTestService(t, true)
	setupStackKernelSlots(t, svc, root)
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261225T150000111222333Z", "stack", "policygate 2.0.0 (linux/amd64) role=panel", false)

	var kernelChanged atomic.Int32
	svc.OnKernelChanged = func() {
		kernelChanged.Add(1)
	}

	// 1. Trigger a stack-mode kernel rollback. s.inFlight now holds task1.ID.
	task1, err := svc.StartKernelRollback("1.14.9")
	if err != nil {
		t.Fatalf("first StartKernelRollback failed: %v", err)
	}

	// While task1 is still running on disk, a subsequent Start* MUST fail with conflict (409).
	if _, err := svc.StartKernelRollback("1.14.9"); err == nil {
		t.Fatal("expected conflict while kernel rollback is genuinely running")
	}
	mux := http.NewServeMux()
	svc.Register(mux)
	wConflict := httptest.NewRecorder()
	mux.ServeHTTP(wConflict, httptest.NewRequest("POST", "/api/system/update/rollback", strings.NewReader(`{"snapshot":"20261225T150000111222333Z"}`)))
	if wConflict.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict while running, got %d: %s", wConflict.Code, wConflict.Body.String())
	}

	// 2. Simulate daemon finishing task1 on disk (succeeded) WITHOUT calling View().
	finishedAt := svc.now().UTC().Format(time.RFC3339)
	if err := svc.writeStatusFile(TaskStatus{
		ID:        task1.ID,
		Action:    "kernel_rollback",
		State:     "succeeded",
		Target:    "v1.14.9",
		Progress:  100,
		Message:   "done",
		Source:    "manual",
		UpdatedAt: finishedAt,
	}); err != nil {
		t.Fatal(err)
	}

	// Consecutive StartKernelRollback must reconcile finished disk state, release s.inFlight, and succeed.
	task2, err := svc.StartKernelRollback("1.14.9")
	if err != nil {
		t.Fatalf("second StartKernelRollback after disk completion should not conflict: %v", err)
	}
	if task2.ID == task1.ID {
		t.Fatalf("expected new task ID, got same %s", task2.ID)
	}
	if kernelChanged.Load() != 1 {
		t.Fatalf("expected OnKernelChanged to run once during reconciliation, got %d", kernelChanged.Load())
	}
	if cfg := svc.loadConfig(); cfg.HandledStatusKey != task1.ID+"|succeeded|"+finishedAt {
		t.Fatalf("expected HandledStatusKey persisted, got %q", cfg.HandledStatusKey)
	}

	// 3. Simulate disk failure for task2, then immediately call StartRollback WITHOUT calling View().
	if err := svc.writeStatusFile(TaskStatus{
		ID:        task2.ID,
		Action:    "kernel_rollback",
		State:     "failed",
		Target:    "v1.14.9",
		Progress:  0,
		Message:   "failed",
		Source:    "manual",
		UpdatedAt: svc.now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	task3, err := svc.StartRollback("20261225T150000111222333Z")
	if err != nil {
		t.Fatalf("StartRollback after failed kernel task should succeed: %v", err)
	}

	// 4. Simulate stale running status (>10m old) on disk for task3 -> readDiskStatus converts it to failed.
	staleAt := svc.now().UTC().Add(-12 * time.Minute).Format(time.RFC3339)
	if err := svc.writeStatusFile(TaskStatus{
		ID:        task3.ID,
		Action:    "rollback",
		State:     "running",
		Target:    "20261225T150000111222333Z",
		Progress:  55,
		Message:   "stale",
		Source:    "manual",
		UpdatedAt: staleAt,
	}); err != nil {
		t.Fatal(err)
	}
	task4, err := svc.StartRollback("20261225T150000111222333Z")
	if err != nil {
		t.Fatalf("StartRollback after stale (>10m) disk status should succeed: %v", err)
	}

	// 5. Genuinely active inFlight whose ID differs from disk's terminal status must NOT be cleared.
	svc.mu.Lock()
	svc.inFlight = &TaskStatus{
		ID:        "mem-only-active",
		Action:    "upgrade",
		State:     "running",
		Target:    "v2.2.0",
		Progress:  15,
		UpdatedAt: svc.now().UTC().Format(time.RFC3339),
	}
	svc.mu.Unlock()
	if err := svc.writeStatusFile(TaskStatus{
		ID:        task4.ID,
		Action:    "rollback",
		State:     "succeeded",
		Target:    "20261225T150000111222333Z",
		Progress:  100,
		UpdatedAt: svc.now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartRollback("20261225T150000111222333Z"); err == nil {
		t.Fatal("active inFlight with different ID than completed disk status must still conflict")
	}
}

func TestClaimInFlightConcurrentAfterDiskFinish(t *testing.T) {
	svc, _ := newTestService(t, true)
	writeValidBackupSlot(t, svc.SystemBackupsDir, "20261225T150000111222333Z", "stack", "policygate 2.0.0 (linux/amd64) role=panel", false)

	var kernelChanged atomic.Int32
	svc.OnKernelChanged = func() {
		kernelChanged.Add(1)
	}

	prevID := "prev-kernel-task"
	svc.mu.Lock()
	svc.inFlight = &TaskStatus{
		ID:        prevID,
		Action:    "kernel_upgrade",
		State:     "running",
		Target:    "v1.14.12",
		Progress:  40,
		UpdatedAt: svc.now().UTC().Format(time.RFC3339),
	}
	svc.mu.Unlock()
	if err := svc.writeStatusFile(TaskStatus{
		ID:        prevID,
		Action:    "kernel_upgrade",
		State:     "succeeded",
		Target:    "v1.14.12",
		Progress:  100,
		UpdatedAt: svc.now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}

	const workers = 16
	start := make(chan struct{})
	var succeeded, conflicted atomic.Int32
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, err := svc.StartRollback("20261225T150000111222333Z")
			if err == nil {
				succeeded.Add(1)
			} else {
				conflicted.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || conflicted.Load() != workers-1 {
		t.Fatalf("expected exactly 1 success and %d conflicts, got success=%d conflict=%d", workers-1, succeeded.Load(), conflicted.Load())
	}
	if kernelChanged.Load() != 1 {
		t.Fatalf("expected OnKernelChanged exactly once under concurrency, got %d", kernelChanged.Load())
	}
}
