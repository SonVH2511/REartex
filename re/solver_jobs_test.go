package re

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSolverJob_InterruptAndResumeMatchesContinuous(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	mgr := NewSolverJobManager(filepath.Join(t.TempDir(), "jobs"))

	// Deterministic stateful search script that saves atomic checkpoints every chunk
	// and produces both an accumulated checksum and a discovered witness at idx=137.
	buildScript := func(delaySec float64) string {
		return `
import hashlib, json, os, pathlib, time

cp_path = pathlib.Path(os.environ["ARTEX_CHECKPOINT_FILE"])
if cp_path.exists():
    st = json.loads(cp_path.read_text(encoding="utf-8"))
else:
    st = {"cursor": 0, "acc": "0" * 64, "found": None}

start_cursor = st["cursor"]
print(f"START_CURSOR={start_cursor}", flush=True)

def save_cp():
    tmp = cp_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(st), encoding="utf-8")
    tmp.replace(cp_path)

target_hash = hashlib.sha256(b"artex-witness-137").hexdigest()
delay = ` + formatFloat(delaySec) + `

for idx in range(st["cursor"], 200):
    h = hashlib.sha256(f"artex-witness-{idx}".encode()).hexdigest()
    st["acc"] = hashlib.sha256((st["acc"] + ":" + h).encode()).hexdigest()
    if h == target_hash:
        st["found"] = idx
    st["cursor"] = idx + 1
    if (idx + 1) % 10 == 0 or idx == 199:
        save_cp()
        print(f"PROGRESS={st['cursor']}", flush=True)
    if delay > 0:
        time.sleep(delay)

out_path = pathlib.Path(os.environ["ARTEX_EXTRACT_DIR"]) / "result.json"
out_path.write_text(json.dumps(st), encoding="utf-8")
print(f"FINAL_RESULT found={st['found']} acc={st['acc']}", flush=True)
`
	}

	// 1. Continuous uninterrupted baseline run
	var baselineExt []ExtractedArtifactFile
	baseJob, err := mgr.Start(StartSolverJobRequest{
		TaskID:        14,
		Label:         "continuous-baseline",
		Script:        buildScript(0),
		Timeout:       30 * time.Second,
		CheckpointKey: "baseline_run",
	}, func(_ *SolverJob, ext []ExtractedArtifactFile) ([]int64, int64) {
		baselineExt = ext
		return nil, 0
	})
	if err != nil {
		t.Fatalf("start baseline job: %v", err)
	}
	baseDone, err := mgr.Wait(context.Background(), 14, baseJob.ID)
	if err != nil || baseDone.Status != SolverJobStatusCompleted {
		t.Fatalf("baseline failed: err=%v job=%+v", err, baseDone)
	}
	if !strings.Contains(baseDone.StdoutTail, "START_CURSOR=0") || !strings.Contains(baseDone.StdoutTail, "FINAL_RESULT found=137 ") {
		t.Fatalf("unexpected baseline stdout: %q", baseDone.StdoutTail)
	}
	if len(baselineExt) != 1 || baselineExt[0].Filename != "result.json" {
		t.Fatalf("expected extracted result.json from baseline, got %+v", baselineExt)
	}
	baselineLine := extractLineWithPrefix(baseDone.StdoutTail, "FINAL_RESULT ")

	// 2. Paced run interrupted mid-flight after saving >=20 progress steps
	pacedJob, err := mgr.Start(StartSolverJobRequest{
		TaskID:        14,
		Label:         "interrupt-resume-run",
		Script:        buildScript(0.015),
		Timeout:       30 * time.Second,
		CheckpointKey: "resumable_run",
	}, nil)
	if err != nil {
		t.Fatalf("start paced job: %v", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	var savedCursor int
	for time.Now().Before(deadline) {
		snap, ok := mgr.Get(14, pacedJob.ID)
		if !ok {
			t.Fatalf("job %s disappeared", pacedJob.ID)
		}
		if m, ok := snap.CheckpointPreview.(map[string]any); ok {
			if cf, ok := m["cursor"].(float64); ok && int(cf) >= 20 && int(cf) < 150 {
				savedCursor = int(cf)
				break
			}
		}
		if snap.Status != SolverJobStatusRunning {
			t.Fatalf("paced job finished too early before cancel: status=%s stdout=%q", snap.Status, snap.StdoutTail)
		}
		time.Sleep(40 * time.Millisecond)
	}
	if savedCursor < 20 {
		t.Fatalf("paced job did not flush checkpoint in time (savedCursor=%d)", savedCursor)
	}

	cancelled, err := mgr.Cancel(14, pacedJob.ID)
	if err != nil {
		t.Fatalf("cancel paced job: %v", err)
	}
	if cancelled.Status != SolverJobStatusCancelled {
		t.Fatalf("expected cancelled status, got %q (stdout=%q)", cancelled.Status, cancelled.StdoutTail)
	}
	if len(cancelled.CheckpointFiles) == 0 {
		t.Fatalf("checkpoint files missing after cancel: %+v", cancelled)
	}

	// 3. Resume from cancelled job WITHOUT resending script (inherits saved script & checkpoint_dir)
	var resumedExt []ExtractedArtifactFile
	resumedJob, err := mgr.Start(StartSolverJobRequest{
		TaskID:          14,
		ResumeFromJobID: pacedJob.ID,
		Timeout:         30 * time.Second,
	}, func(_ *SolverJob, ext []ExtractedArtifactFile) ([]int64, int64) {
		resumedExt = ext
		return nil, 0
	})
	if err != nil {
		t.Fatalf("resume job: %v", err)
	}
	if resumedJob.ParentJobID != pacedJob.ID || resumedJob.CheckpointDir != pacedJob.CheckpointDir {
		t.Fatalf("resumed job lost lineage: parent=%q cp=%q want %q / %q", resumedJob.ParentJobID, resumedJob.CheckpointDir, pacedJob.ID, pacedJob.CheckpointDir)
	}

	resumedDone, err := mgr.Wait(context.Background(), 14, resumedJob.ID)
	if err != nil || resumedDone.Status != SolverJobStatusCompleted {
		t.Fatalf("resumed job failed: err=%v job=%+v", err, resumedDone)
	}
	startLine := extractLineWithPrefix(resumedDone.StdoutTail, "START_CURSOR=")
	if startLine == "" || startLine == "START_CURSOR=0" {
		t.Fatalf("resumed job restarted from 0 instead of checkpoint! stdout=%q", resumedDone.StdoutTail)
	}
	resumedLine := extractLineWithPrefix(resumedDone.StdoutTail, "FINAL_RESULT ")
	if resumedLine != baselineLine {
		t.Fatalf("resumed result differs from continuous baseline:\n  resumed:  %q\n  baseline: %q", resumedLine, baselineLine)
	}
	if len(resumedExt) != 1 || string(resumedExt[0].Data) != string(baselineExt[0].Data) {
		t.Fatalf("extracted artifact mismatch between continuous and resumed runs")
	}
}

func TestSolverJob_TimeoutRestartAndGuards(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	root := filepath.Join(t.TempDir(), "jobs")
	mgr := NewSolverJobManager(root)

	// 1. Security guard still rejects forbidden process spawning before starting job
	if _, err := mgr.Start(StartSolverJobRequest{
		TaskID: 14,
		Script: `import subprocess; subprocess.run(["echo", "bad"])`,
	}, nil); err == nil || !strings.Contains(err.Error(), "forbids spawning") {
		t.Fatalf("expected forbidden script rejection, got %v", err)
	}

	// 2. Timeout transitions cleanly to timed_out and preserves checkpoint.json
	j, err := mgr.Start(StartSolverJobRequest{
		TaskID:        14,
		Timeout:       1 * time.Second,
		CheckpointKey: "timeout_test",
		Script: `
import json, os, pathlib, time
cp = pathlib.Path(os.environ["ARTEX_CHECKPOINT_FILE"])
cp.write_text(json.dumps({"step": 42}), encoding="utf-8")
print("SAVED_STEP=42", flush=True)
time.sleep(10)
`,
	}, nil)
	if err != nil {
		t.Fatalf("start timeout job: %v", err)
	}
	done, err := mgr.Wait(context.Background(), 14, j.ID)
	if err != nil {
		t.Fatalf("wait timeout job: %v", err)
	}
	if done.Status != SolverJobStatusTimedOut {
		t.Fatalf("expected timed_out, got %+v", done)
	}
	if m, ok := done.CheckpointPreview.(map[string]any); !ok || m["step"] != float64(42) {
		t.Fatalf("expected preserved checkpoint step=42, got %+v", done.CheckpointPreview)
	}

	// 3. Simulated backend restart marks stale running manifest as interrupted
	staleDir := filepath.Join(root, "task_14", "jobs", "job_stale_99")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	staleManifest, _ := json.Marshal(SolverJob{
		ID:            "job_stale_99",
		TaskID:        14,
		Status:        SolverJobStatusRunning,
		CheckpointKey: "stale_cp",
		CheckpointDir: filepath.Join(root, "task_14", "checkpoints", "stale_cp"),
		CreatedAt:     time.Now().UTC(),
		StartedAt:     time.Now().UTC(),
	})
	if err := os.WriteFile(filepath.Join(staleDir, "job.json"), staleManifest, 0o600); err != nil {
		t.Fatal(err)
	}
	mgrReloaded := NewSolverJobManager(root)
	staleSnap, ok := mgrReloaded.Get(14, "job_stale_99")
	if !ok || staleSnap.Status != SolverJobStatusInterrupted {
		t.Fatalf("expected stale running job to reload as interrupted, got ok=%v snap=%+v", ok, staleSnap)
	}
}

func TestEffectiveMaxArtifactBytes_OverrideAndClamp(t *testing.T) {
	t.Setenv("ARTEX_RE_MAX_ARTIFACT_MB", "")
	if got := EffectiveMaxArtifactBytes(); got != MaxArtifactBytes {
		t.Fatalf("default=%d want %d", got, MaxArtifactBytes)
	}
	t.Setenv("ARTEX_RE_MAX_ARTIFACT_MB", "1024")
	if got := EffectiveMaxArtifactBytes(); got != 1024<<20 {
		t.Fatalf("override 1024=%d want %d", got, int64(1024<<20))
	}
	b := DefaultArchiveExtractBudget()
	if b.MaxTotalBytes != 1024<<20 || b.MaxSingleFileBytes != 1024<<20 {
		t.Fatalf("archive budget should scale with override: %+v", b)
	}
	t.Setenv("ARTEX_RE_MAX_ARTIFACT_MB", "99999")
	if got := EffectiveMaxArtifactBytes(); got != HardMaxArtifactBytes {
		t.Fatalf("clamped=%d want %d", got, HardMaxArtifactBytes)
	}
}

func formatFloat(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func extractLineWithPrefix(s, prefix string) string {
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if strings.HasPrefix(ln, prefix) {
			return ln
		}
	}
	return ""
}

func TestSolverJob_ExclusiveCheckpointWriterLock(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	mgr := NewSolverJobManager(filepath.Join(t.TempDir(), "jobs"))
	sleepScript := `
import json, os, pathlib, time
cp = pathlib.Path(os.environ["ARTEX_CHECKPOINT_FILE"])
cp.write_text(json.dumps({"ok": True}), encoding="utf-8")
time.sleep(10)
`
	// 1. Start job 1 on checkpoint_key="shared_cp"
	j1, err := mgr.Start(StartSolverJobRequest{
		TaskID:        14,
		CheckpointKey: "shared_cp",
		Script:        sleepScript,
		Timeout:       20 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("start j1: %v", err)
	}
	defer func() { _, _ = mgr.Cancel(14, j1.ID) }()

	// 2. Second concurrent job on the same checkpoint_key MUST be rejected.
	if _, err := mgr.Start(StartSolverJobRequest{
		TaskID:        14,
		CheckpointKey: "shared_cp",
		Script:        `print("concurrent")`,
		Timeout:       10 * time.Second,
	}, nil); err == nil || !strings.Contains(err.Error(), "currently locked") {
		t.Fatalf("expected concurrent writer lock error, got %v", err)
	}

	// 3. Cancel j1, resume j3, then verify double-resume j4 while j3 runs is ALSO rejected.
	if _, err := mgr.Cancel(14, j1.ID); err != nil {
		t.Fatalf("cancel j1: %v", err)
	}
	j3, err := mgr.Start(StartSolverJobRequest{
		TaskID:          14,
		ResumeFromJobID: j1.ID,
		Timeout:         20 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("resume j3 after cancel: %v", err)
	}
	defer func() { _, _ = mgr.Cancel(14, j3.ID) }()

	if _, err := mgr.Start(StartSolverJobRequest{
		TaskID:          14,
		ResumeFromJobID: j1.ID,
		Timeout:         10 * time.Second,
	}, nil); err == nil || !strings.Contains(err.Error(), "currently locked") {
		t.Fatalf("expected double-resume lock error while j3 is running, got %v", err)
	}

	// 4. Cancel j3 -> j5 resumes cleanly and finishes.
	if _, err := mgr.Cancel(14, j3.ID); err != nil {
		t.Fatalf("cancel j3: %v", err)
	}
	j5, err := mgr.Start(StartSolverJobRequest{
		TaskID:          14,
		ResumeFromJobID: j1.ID,
		Script:          `print("RESUMED_OK")`,
		Timeout:         10 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("resume j5 after cancel: %v", err)
	}
	done5, err := mgr.Wait(context.Background(), 14, j5.ID)
	if err != nil || done5.Status != SolverJobStatusCompleted || !strings.Contains(done5.StdoutTail, "RESUMED_OK") {
		t.Fatalf("j5 failed: err=%v job=%+v", err, done5)
	}
}

func TestSolverJob_UnifiedSyncAsyncCheckpointLock(t *testing.T) {
	if _, err := FindPythonInterpreter(); err != nil {
		t.Skip("python interpreter unavailable:", err)
	}
	mgr := NewSolverJobManager(filepath.Join(t.TempDir(), "jobs"))
	sleepScript := `
import json, os, pathlib, time
cp = pathlib.Path(os.environ["ARTEX_CHECKPOINT_FILE"])
cp.write_text(json.dumps({"writer": "async"}), encoding="utf-8")
time.sleep(10)
`
	// 1. async -> sync on same (task, key) MUST be rejected with ErrCheckpointLocked.
	jAsync, err := mgr.Start(StartSolverJobRequest{
		TaskID:        21,
		CheckpointKey: "shared_mixed",
		Script:        sleepScript,
		Timeout:       20 * time.Second,
	}, nil)
	if err != nil {
		t.Fatalf("start async job: %v", err)
	}
	if _, _, _, err := mgr.AcquireCheckpointDir(21, "shared_mixed", "sync-http"); !errors.Is(err, ErrCheckpointLocked) {
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("expected ErrCheckpointLocked for sync caller while async job holds key, got %v", err)
	}

	// 2. Distinct key on same task can be acquired concurrently while jAsync runs.
	otherKey, otherDir, releaseOther, err := mgr.AcquireCheckpointDir(21, "distinct_key", "sync-tool")
	if err != nil || otherKey != "distinct_key" || otherDir == "" {
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("expected distinct key to acquire concurrently: key=%q dir=%q err=%v", otherKey, otherDir, err)
	}

	// 3. sync -> sync on same key MUST be rejected with ErrCheckpointLocked.
	if _, _, _, err := mgr.AcquireCheckpointDir(21, "distinct_key", "sync-http"); !errors.Is(err, ErrCheckpointLocked) {
		releaseOther()
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("expected ErrCheckpointLocked for second concurrent sync writer, got %v", err)
	}

	// 4. sync -> async on same key MUST be rejected with ErrCheckpointLocked.
	if _, err := mgr.Start(StartSolverJobRequest{
		TaskID:        21,
		CheckpointKey: "distinct_key",
		Script:        `print("should not run")`,
		Timeout:       10 * time.Second,
	}, nil); !errors.Is(err, ErrCheckpointLocked) {
		releaseOther()
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("expected ErrCheckpointLocked for async start while sync writer holds key, got %v", err)
	}

	// 5. After sync release(), async can acquire and complete on "distinct_key".
	releaseOther()
	jAfterSync, err := mgr.Start(StartSolverJobRequest{
		TaskID:        21,
		CheckpointKey: "distinct_key",
		Script:        `print("AFTER_SYNC_OK")`,
		Timeout:       10 * time.Second,
	}, nil)
	if err != nil {
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("async start after sync release failed: %v", err)
	}
	doneAfterSync, err := mgr.Wait(context.Background(), 21, jAfterSync.ID)
	if err != nil || doneAfterSync.Status != SolverJobStatusCompleted || !strings.Contains(doneAfterSync.StdoutTail, "AFTER_SYNC_OK") {
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("jAfterSync failed: err=%v job=%+v", err, doneAfterSync)
	}
	// After async completion, sync can immediately re-acquire "distinct_key".
	_, _, releaseAgain, err := mgr.AcquireCheckpointDir(21, "distinct_key", "sync-http")
	if err != nil {
		_, _ = mgr.Cancel(21, jAsync.ID)
		t.Fatalf("sync re-acquire after async completion failed: %v", err)
	}
	releaseAgain()

	// 6. After cancelling jAsync, sync can immediately re-acquire "shared_mixed".
	if _, err := mgr.Cancel(21, jAsync.ID); err != nil {
		t.Fatalf("cancel jAsync: %v", err)
	}
	_, _, releaseAfterCancel, err := mgr.AcquireCheckpointDir(21, "shared_mixed", "sync-http")
	if err != nil {
		t.Fatalf("sync acquire after async cancel failed: %v", err)
	}
	releaseAfterCancel()
}
