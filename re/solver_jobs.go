package re

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	SolverJobStatusRunning     = "running"
	SolverJobStatusCompleted   = "completed"
	SolverJobStatusFailed      = "failed"
	SolverJobStatusTimedOut    = "timed_out"
	SolverJobStatusCancelled   = "cancelled"
	SolverJobStatusInterrupted = "interrupted"

	DefaultSolverJobTimeout        = 10 * time.Minute
	DefaultSolverJobMaxTimeout     = 60 * time.Minute
	HardSolverJobMaxTimeout        = 6 * time.Hour
	MaxConcurrentSolverJobsPerTask = 4
)

// SolverCheckpointFile describes a single file saved inside a job's persistent checkpoint directory.
type SolverCheckpointFile struct {
	Name    string    `json:"name"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// SolverJob captures persisted + live status of a long-running analytical Python job
// with durable checkpoint storage (ARTEX_CHECKPOINT_DIR / ARTEX_CHECKPOINT_FILE).
type SolverJob struct {
	ID                   string                 `json:"job_id"`
	TaskID               int64                  `json:"task_id"`
	IntentID             int64                  `json:"intent_id,omitempty"`
	PrimaryArtifactID    int64                  `json:"primary_artifact_id,omitempty"`
	Worker               string                 `json:"worker,omitempty"`
	Label                string                 `json:"label,omitempty"`
	Runtime              string                 `json:"runtime,omitempty"`
	Status               string                 `json:"status"`
	CheckpointKey        string                 `json:"checkpoint_key"`
	CheckpointDir        string                 `json:"checkpoint_dir"`
	ParentJobID          string                 `json:"parent_job_id,omitempty"`
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	CreatedAt            time.Time              `json:"created_at"`
	StartedAt            time.Time              `json:"started_at"`
	UpdatedAt            time.Time              `json:"updated_at"`
	FinishedAt           *time.Time             `json:"finished_at,omitempty"`
	ElapsedSeconds       float64                `json:"elapsed_seconds"`
	ExitCode             *int                   `json:"exit_code,omitempty"`
	StdoutTail           string                 `json:"stdout_tail,omitempty"`
	StderrTail           string                 `json:"stderr_tail,omitempty"`
	Truncated            bool                   `json:"truncated,omitempty"`
	Error                string                 `json:"error,omitempty"`
	CheckpointFiles      []SolverCheckpointFile `json:"checkpoint_files,omitempty"`
	CheckpointPreview    any                    `json:"checkpoint_preview,omitempty"`
	ExtractedFiles       []string               `json:"extracted_files,omitempty"`
	ExtractedArtifactIDs []int64                `json:"extracted_artifact_ids,omitempty"`
	StartActivityID      int64                  `json:"start_activity_id,omitempty"`
	ResultActivityID     int64                  `json:"result_activity_id,omitempty"`
	ScriptSHA256         string                 `json:"script_sha256,omitempty"`
	Isolation            SolverIsolationStatus  `json:"isolation"`
}

// StartSolverJobRequest configures an asynchronous long-running Python solver job.
type StartSolverJobRequest struct {
	TaskID            int64
	IntentID          int64
	PrimaryArtifactID int64
	Worker            string
	Label             string
	Runtime           string
	Script            string
	PrimaryBlob       string
	ArtifactBlobs     map[string]string
	Timeout           time.Duration
	NetworkPolicy     string
	IsolationMode     SolverIsolationMode
	CheckpointKey     string
	ResumeFromJobID   string
	StartActivityID   int64
}

// SolverJobCompleteCallback runs once when an async solver job reaches a terminal state.
// Callers (e.g. HTTP server or ToolSet) can ingest extracted files and emit backend_executed activity.
type SolverJobCompleteCallback func(job *SolverJob, extracted []ExtractedArtifactFile) (extractedArtifactIDs []int64, resultActivityID int64)

type tailRingWriter struct {
	mu  sync.Mutex
	max int
	buf []byte
	log *os.File
}

func newTailRingWriter(maxBytes int, logPath string) *tailRingWriter {
	var f *os.File
	if logPath != "" {
		f, _ = os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	}
	return &tailRingWriter{max: maxBytes, log: f}
}

func (w *tailRingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.log != nil {
		_, _ = w.log.Write(p)
	}
	w.buf = append(w.buf, p...)
	if len(w.buf) > w.max {
		w.buf = append([]byte(nil), w.buf[len(w.buf)-w.max:]...)
	}
	return len(p), nil
}

func (w *tailRingWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(bytes.TrimRight(w.buf, "\r\n"))
}

func (w *tailRingWriter) Close() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.log != nil {
		_ = w.log.Close()
		w.log = nil
	}
}

type runningSolverJob struct {
	job    *SolverJob
	cancel context.CancelFunc
	done   chan struct{}
	stdout *tailRingWriter
	stderr *tailRingWriter
}

// ErrCheckpointLocked is returned when another synchronous or asynchronous solver
// run currently holds exclusive writer ownership of the same (task_id, checkpoint_dir).
var ErrCheckpointLocked = errors.New("checkpoint locked by active solver writer")

// SolverJobManager coordinates asynchronous, checkpointable Python solver jobs
// persisted under <RootDir>/task_<taskID>/ and arbitrates exclusive checkpoint
// writer ownership across both synchronous and asynchronous solver runs.
type SolverJobManager struct {
	rootDir           string
	mu                sync.RWMutex
	jobs              map[string]*runningSolverJob // key: "<taskID>:<jobID>"
	activeCheckpoints map[string]string            // key: "<taskID>:<normDir>" -> holder ID
}

var (
	solverJobSeq        atomic.Uint64
	solverJobMgrRegMu   sync.Mutex
	solverJobMgrByRoot  = map[string]*SolverJobManager{}
	checkpointKeySlugRe = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
)

// SolverJobMaxTimeout returns the configured maximum timeout for async solver jobs
// (default 60 minutes, optionally overridden via ARTEX_RE_SOLVER_JOB_MAX_SECONDS up to 6 hours).
func SolverJobMaxTimeout() time.Duration {
	if raw := strings.TrimSpace(os.Getenv("ARTEX_RE_SOLVER_JOB_MAX_SECONDS")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			d := time.Duration(sec) * time.Second
			if d < 180*time.Second {
				return 180 * time.Second
			}
			if d > HardSolverJobMaxTimeout {
				return HardSolverJobMaxTimeout
			}
			return d
		}
	}
	return DefaultSolverJobMaxTimeout
}

// SanitizeCheckpointKey converts an arbitrary caller key into a safe single path segment.
func SanitizeCheckpointKey(raw string) string {
	clean := strings.Trim(checkpointKeySlugRe.ReplaceAllString(strings.TrimSpace(raw), "_"), "_-")
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

// NewSolverJobManager initializes a standalone SolverJobManager rooted at rootDir
// and loads any persisted job manifests (marking stale "running" jobs as "interrupted").
func NewSolverJobManager(rootDir string) *SolverJobManager {
	if abs, err := filepath.Abs(rootDir); err == nil {
		rootDir = abs
	}
	m := &SolverJobManager{
		rootDir:           rootDir,
		jobs:              make(map[string]*runningSolverJob),
		activeCheckpoints: make(map[string]string),
	}
	m.loadFromDisk()
	return m
}

// SolverJobManagerForDataDir returns the shared process-wide SolverJobManager
// stored at <dataDir>/re_solver_jobs so HTTP handlers and internal agent tools
// share the exact same live job table and checkpoints.
func SolverJobManagerForDataDir(dataDir string) *SolverJobManager {
	base := strings.TrimSpace(dataDir)
	if base == "" {
		base = filepath.Join(os.TempDir(), "artex-data")
	}
	root := filepath.Join(base, "re_solver_jobs")
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	solverJobMgrRegMu.Lock()
	defer solverJobMgrRegMu.Unlock()
	if existing, ok := solverJobMgrByRoot[root]; ok {
		return existing
	}
	mgr := NewSolverJobManager(root)
	solverJobMgrByRoot[root] = mgr
	return mgr
}

// SolverJobManagerForBlobStore returns the shared SolverJobManager anchored alongside
// blobs (sibling directory of <dataDir>/artifacts -> <dataDir>/re_solver_jobs).
func SolverJobManagerForBlobStore(blobs *BlobStore) *SolverJobManager {
	if blobs == nil || strings.TrimSpace(blobs.Dir) == "" {
		return SolverJobManagerForDataDir("")
	}
	cleanDir := filepath.Clean(blobs.Dir)
	if strings.EqualFold(filepath.Base(cleanDir), "artifacts") {
		return SolverJobManagerForDataDir(filepath.Dir(cleanDir))
	}
	return SolverJobManagerForDataDir(cleanDir)
}

func solverJobMapKey(taskID int64, jobID string) string {
	return fmt.Sprintf("%d:%s", taskID, strings.TrimSpace(jobID))
}

func (m *SolverJobManager) taskDir(taskID int64) string {
	return filepath.Join(m.rootDir, fmt.Sprintf("task_%d", taskID))
}

func (m *SolverJobManager) jobDir(taskID int64, jobID string) string {
	return filepath.Join(m.taskDir(taskID), "jobs", jobID)
}

func checkpointLockKey(taskID int64, dir string) string {
	clean := filepath.Clean(dir)
	if runtime.GOOS == "windows" {
		clean = strings.ToLower(clean)
	}
	return fmt.Sprintf("%d:%s", taskID, clean)
}

// AcquireCheckpointDir resolves (and creates) a durable task-scoped checkpoint directory
// and acquires exclusive writer ownership for the duration of a synchronous solver run.
// Both synchronous callers (AcquireCheckpointDir) and asynchronous jobs (Start) share the
// exact same per-(task, checkpoint_dir) writer lock so concurrent writers cannot corrupt
// checkpoint state. Callers MUST invoke release() (typically via defer) when done.
func (m *SolverJobManager) AcquireCheckpointDir(taskID int64, checkpointKey, holder string) (string, string, func(), error) {
	if taskID <= 0 {
		return "", "", nil, errors.New("task_id must be positive")
	}
	key := SanitizeCheckpointKey(checkpointKey)
	if key == "" {
		return "", "", nil, errors.New("checkpoint_key is empty after sanitization")
	}
	dir := filepath.Join(m.taskDir(taskID), "checkpoints", key)
	lockKey := checkpointLockKey(taskID, dir)
	h := strings.TrimSpace(holder)
	seq := solverJobSeq.Add(1)
	if h == "" {
		h = fmt.Sprintf("sync_%d", seq)
	} else {
		h = fmt.Sprintf("%s_%d", h, seq)
	}

	m.mu.Lock()
	if m.activeCheckpoints == nil {
		m.activeCheckpoints = make(map[string]string)
	}
	if owner, busy := m.activeCheckpoints[lockKey]; busy {
		m.mu.Unlock()
		return "", "", nil, fmt.Errorf("%w: checkpoint_key %q is currently locked by active writer %s; wait/cancel it first or use a distinct checkpoint_key", ErrCheckpointLocked, key, owner)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		m.mu.Unlock()
		return "", "", nil, fmt.Errorf("create checkpoint dir: %w", err)
	}
	m.activeCheckpoints[lockKey] = h
	m.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			m.mu.Lock()
			if m.activeCheckpoints[lockKey] == h {
				delete(m.activeCheckpoints, lockKey)
			}
			m.mu.Unlock()
		})
	}
	return key, dir, release, nil
}

// ResolveCheckpointDir returns (and creates) a durable task-scoped checkpoint directory
// for checkpointKey without acquiring a writer lock (prefer AcquireCheckpointDir for
// writers).
func (m *SolverJobManager) ResolveCheckpointDir(taskID int64, checkpointKey string) (string, string, error) {
	if taskID <= 0 {
		return "", "", errors.New("task_id must be positive")
	}
	key := SanitizeCheckpointKey(checkpointKey)
	if key == "" {
		return "", "", errors.New("checkpoint_key is empty after sanitization")
	}
	dir := filepath.Join(m.taskDir(taskID), "checkpoints", key)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create checkpoint dir: %w", err)
	}
	return key, dir, nil
}

func (m *SolverJobManager) loadFromDisk() {
	entries, err := os.ReadDir(m.rootDir)
	if err != nil {
		return
	}
	for _, te := range entries {
		if !te.IsDir() || !strings.HasPrefix(te.Name(), "task_") {
			continue
		}
		jobsRoot := filepath.Join(m.rootDir, te.Name(), "jobs")
		jEnts, err := os.ReadDir(jobsRoot)
		if err != nil {
			continue
		}
		for _, je := range jEnts {
			if !je.IsDir() {
				continue
			}
			manifestPath := filepath.Join(jobsRoot, je.Name(), "job.json")
			raw, rErr := os.ReadFile(manifestPath)
			if rErr != nil {
				continue
			}
			var j SolverJob
			if json.Unmarshal(raw, &j) != nil || j.ID == "" || j.TaskID <= 0 {
				continue
			}
			if j.Status == SolverJobStatusRunning {
				now := time.Now().UTC()
				j.Status = SolverJobStatusInterrupted
				j.FinishedAt = &now
				j.UpdatedAt = now
				j.Error = "backend restarted while job was running; resume from saved checkpoint_dir"
				_ = m.persistManifestLocked(&j)
			}
			doneCh := make(chan struct{})
			close(doneCh)
			m.jobs[solverJobMapKey(j.TaskID, j.ID)] = &runningSolverJob{
				job:  &j,
				done: doneCh,
			}
		}
	}
}

func (m *SolverJobManager) persistManifestLocked(j *SolverJob) error {
	if j == nil || j.TaskID <= 0 || j.ID == "" {
		return nil
	}
	jDir := m.jobDir(j.TaskID, j.ID)
	if err := os.MkdirAll(jDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(jDir, "job.json.tmp")
	dst := filepath.Join(jDir, "job.json")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func readCheckpointInspection(cpDir string) ([]SolverCheckpointFile, any) {
	if strings.TrimSpace(cpDir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(cpDir)
	if err != nil {
		return nil, nil
	}
	var files []SolverCheckpointFile
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, iErr := ent.Info()
		if iErr != nil {
			continue
		}
		files = append(files, SolverCheckpointFile{
			Name:    ent.Name(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })

	var preview any
	cpFile := filepath.Join(cpDir, "checkpoint.json")
	if st, sErr := os.Stat(cpFile); sErr == nil && !st.IsDir() && st.Size() > 0 && st.Size() <= 64*1024 {
		if raw, rErr := os.ReadFile(cpFile); rErr == nil {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) > 0 {
				var parsed any
				if json.Unmarshal(trimmed, &parsed) == nil {
					preview = parsed
				} else {
					s := string(trimmed)
					if len(s) > 2048 {
						s = s[:2048] + "..."
					}
					preview = s
				}
			}
		}
	}
	return files, preview
}

func (m *SolverJobManager) snapshotLocked(r *runningSolverJob) SolverJob {
	cp := *r.job
	if cp.Status == SolverJobStatusRunning {
		cp.ElapsedSeconds = time.Since(cp.StartedAt).Seconds()
		if r.stdout != nil {
			cp.StdoutTail = r.stdout.String()
		}
		if r.stderr != nil {
			cp.StderrTail = r.stderr.String()
		}
	} else if cp.FinishedAt != nil {
		cp.ElapsedSeconds = cp.FinishedAt.Sub(cp.StartedAt).Seconds()
	}
	cp.CheckpointFiles, cp.CheckpointPreview = readCheckpointInspection(cp.CheckpointDir)
	return cp
}

// Start validates and launches an asynchronous solver job in the background, returning immediately.
func (m *SolverJobManager) Start(req StartSolverJobRequest, onComplete SolverJobCompleteCallback) (*SolverJob, error) {
	if req.TaskID <= 0 {
		return nil, errors.New("task_id must be positive")
	}

	var parentJob *SolverJob
	var parentScript string
	if pid := strings.TrimSpace(req.ResumeFromJobID); pid != "" {
		m.mu.RLock()
		pr, ok := m.jobs[solverJobMapKey(req.TaskID, pid)]
		if ok && pr != nil {
			pj := *pr.job
			parentJob = &pj
		}
		m.mu.RUnlock()
		if parentJob == nil {
			return nil, fmt.Errorf("resume_from_job_id %q not found in task %d", pid, req.TaskID)
		}
		if parentJob.Status == SolverJobStatusRunning {
			return nil, fmt.Errorf("cannot resume job %q while it is still running (cancel it first)", pid)
		}
		if raw, err := os.ReadFile(filepath.Join(m.jobDir(req.TaskID, pid), "script.py")); err == nil {
			parentScript = string(raw)
		}
	}

	code := strings.TrimSpace(req.Script)
	if code == "" && parentScript != "" {
		code = strings.TrimSpace(parentScript)
	}
	if code == "" {
		return nil, errors.New("script is empty")
	}
	if len(code) > 256*1024 {
		return nil, errors.New("script exceeds 256 KiB limit")
	}
	runtimeRaw := strings.TrimSpace(req.Runtime)
	if runtimeRaw == "" && parentJob != nil && parentJob.Runtime != "" {
		runtimeRaw = parentJob.Runtime
	}
	runtimeName, err := NormalizeSolverRuntime(runtimeRaw)
	if err != nil {
		return nil, err
	}
	netPolicy := normalizeSolverNetworkPolicy(req.NetworkPolicy)
	if err := checkForbiddenPythonScript(code, netPolicy); err != nil {
		return nil, err
	}
	mode, err := EffectiveSolverIsolationMode(req.IsolationMode)
	if err != nil {
		return nil, err
	}
	isoStatus := diagnosePythonSolverIsolationWithMode(mode, netPolicy)
	if mode == SolverIsolationStrict && (isoStatus.Backend != "bwrap" || runtimeName != "python") {
		return nil, fmt.Errorf("re_python_solve job refused (fail-closed): %s", isoStatus.Warning)
	}
	if runtimeName == "python" {
		if _, err := FindPythonInterpreter(); err != nil {
			return nil, err
		}
	} else {
		pCtx, pCancel := context.WithTimeout(context.Background(), 12*time.Second)
		_, ok := resolveAlternateRuntime(pCtx, runtimeName)
		pCancel()
		if !ok {
			return nil, fmt.Errorf("solver runtime %q is not available on this host", runtimeName)
		}
	}

	maxTimeout := SolverJobMaxTimeout()
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultSolverJobTimeout
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}

	// Enforce per-task concurrency guard.
	m.mu.Lock()
	activeForTask := 0
	for _, r := range m.jobs {
		if r != nil && r.job != nil && r.job.TaskID == req.TaskID && r.job.Status == SolverJobStatusRunning {
			activeForTask++
		}
	}
	if activeForTask >= MaxConcurrentSolverJobsPerTask {
		m.mu.Unlock()
		return nil, fmt.Errorf("task %d already has %d running solver jobs (limit %d); cancel or wait for one to finish", req.TaskID, activeForTask, MaxConcurrentSolverJobsPerTask)
	}

	seq := solverJobSeq.Add(1)
	jobID := fmt.Sprintf("job_%d_%d", time.Now().UTC().Unix(), seq)
	jDir := m.jobDir(req.TaskID, jobID)
	if err := os.MkdirAll(jDir, 0o700); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("create job dir: %w", err)
	}

	cpKey := SanitizeCheckpointKey(req.CheckpointKey)
	var cpDir string
	if parentJob != nil && parentJob.CheckpointDir != "" {
		cpDir = parentJob.CheckpointDir
		if cpKey == "" {
			cpKey = parentJob.CheckpointKey
		}
	}
	if cpKey == "" {
		cpKey = jobID
	}
	if cpDir == "" {
		cpDir = filepath.Join(m.taskDir(req.TaskID), "checkpoints", cpKey)
	}
	cleanCPDir := filepath.Clean(cpDir)
	cpLockKey := checkpointLockKey(req.TaskID, cleanCPDir)
	if m.activeCheckpoints == nil {
		m.activeCheckpoints = make(map[string]string)
	}
	if owner, busy := m.activeCheckpoints[cpLockKey]; busy {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: checkpoint_key %q is currently locked by active writer %s; cancel or wait for %s first or fork under a distinct checkpoint_key", ErrCheckpointLocked, cpKey, owner, owner)
	}
	for _, r := range m.jobs {
		if r == nil || r.job == nil || r.job.TaskID != req.TaskID || r.job.Status != SolverJobStatusRunning {
			continue
		}
		if r.job.CheckpointKey == cpKey || filepath.Clean(r.job.CheckpointDir) == cleanCPDir {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w: checkpoint_key %q is currently locked by running job %s; cancel %s first or fork under a distinct checkpoint_key", ErrCheckpointLocked, cpKey, r.job.ID, r.job.ID)
		}
	}
	if err := os.MkdirAll(cpDir, 0o700); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("create checkpoint dir: %w", err)
	}

	scriptPath := filepath.Join(jDir, "script.py")
	if err := os.WriteFile(scriptPath, []byte(code), 0o600); err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("save job script: %w", err)
	}
	m.activeCheckpoints[cpLockKey] = jobID
	sum := sha256.Sum256([]byte(code))
	now := time.Now().UTC()
	label := strings.TrimSpace(req.Label)
	if label == "" && parentJob != nil && parentJob.Label != "" {
		label = parentJob.Label
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	parentID := ""
	if parentJob != nil {
		parentID = parentJob.ID
	}

	job := &SolverJob{
		ID:                jobID,
		TaskID:            req.TaskID,
		IntentID:          req.IntentID,
		PrimaryArtifactID: req.PrimaryArtifactID,
		Worker:            worker,
		Label:             label,
		Runtime:           runtimeName,
		Status:            SolverJobStatusRunning,
		CheckpointKey:     cpKey,
		CheckpointDir:     cpDir,
		ParentJobID:       parentID,
		TimeoutSeconds:    int(timeout.Seconds()),
		CreatedAt:         now,
		StartedAt:         now,
		UpdatedAt:         now,
		StartActivityID:   req.StartActivityID,
		ScriptSHA256:      hex.EncodeToString(sum[:]),
		Isolation:         isoStatus,
	}
	_ = m.persistManifestLocked(job)

	runCtx, cancel := context.WithCancel(context.Background())
	stdoutW := newTailRingWriter(128*1024, filepath.Join(jDir, "stdout.log"))
	stderrW := newTailRingWriter(128*1024, filepath.Join(jDir, "stderr.log"))
	rj := &runningSolverJob{
		job:    job,
		cancel: cancel,
		done:   make(chan struct{}),
		stdout: stdoutW,
		stderr: stderrW,
	}
	m.jobs[solverJobMapKey(req.TaskID, jobID)] = rj
	snap := m.snapshotLocked(rj)
	m.mu.Unlock()

	// Copy artifact blobs map so background goroutine owns its map safely.
	blobCopy := make(map[string]string, len(req.ArtifactBlobs))
	for k, v := range req.ArtifactBlobs {
		blobCopy[k] = v
	}

	go func() {
		defer close(rj.done)
		defer func() {
			m.mu.Lock()
			if m.activeCheckpoints[cpLockKey] == jobID {
				delete(m.activeCheckpoints, cpLockKey)
			}
			m.mu.Unlock()
		}()
		defer cancel()
		defer stdoutW.Close()
		defer stderrW.Close()

		res, runErr := RunPythonSolver(runCtx, PythonSolveRequest{
			Script:        code,
			Runtime:       runtimeName,
			PrimaryBlob:   req.PrimaryBlob,
			ArtifactBlobs: blobCopy,
			Timeout:       timeout,
			MaxTimeout:    maxTimeout,
			NetworkPolicy: netPolicy,
			IsolationMode: mode,
			CheckpointDir: cpDir,
			JobID:         jobID,
			StdoutSink:    stdoutW,
			StderrSink:    stderrW,
		})

		fin := time.Now().UTC()
		var extracted []ExtractedArtifactFile
		var extNames []string
		if res != nil {
			extracted = res.Extracted
			for _, ex := range extracted {
				extNames = append(extNames, ex.Filename)
			}
		}

		m.mu.Lock()
		job.FinishedAt = &fin
		job.UpdatedAt = fin
		job.ElapsedSeconds = fin.Sub(job.StartedAt).Seconds()
		job.ExtractedFiles = extNames
		if res != nil {
			ec := res.ExitCode
			job.ExitCode = &ec
			job.StdoutTail = res.Stdout
			job.StderrTail = res.Stderr
			job.Truncated = res.Truncated
			job.Isolation = res.Isolation
		} else {
			job.StdoutTail = stdoutW.String()
			job.StderrTail = stderrW.String()
		}

		switch {
		case runErr != nil && errors.Is(runErr, context.Canceled):
			job.Status = SolverJobStatusCancelled
			job.Error = "cancelled by caller; checkpoint files preserved in ARTEX_CHECKPOINT_DIR"
		case runErr != nil && errors.Is(runErr, context.DeadlineExceeded):
			job.Status = SolverJobStatusTimedOut
			job.Error = fmt.Sprintf("timed out after %ds; resume from job %s or checkpoint_key %q", job.TimeoutSeconds, job.ID, job.CheckpointKey)
		case runErr != nil:
			job.Status = SolverJobStatusFailed
			job.Error = runErr.Error()
		case res != nil && res.ExitCode != 0:
			job.Status = SolverJobStatusFailed
			job.Error = fmt.Sprintf("python script exited with code %d", res.ExitCode)
		default:
			job.Status = SolverJobStatusCompleted
		}
		job.CheckpointFiles, job.CheckpointPreview = readCheckpointInspection(job.CheckpointDir)
		_ = m.persistManifestLocked(job)
		if m.activeCheckpoints[cpLockKey] == jobID {
			delete(m.activeCheckpoints, cpLockKey)
		}
		cbCopy := *job
		m.mu.Unlock()

		if onComplete != nil {
			extIDs, resActID := onComplete(&cbCopy, extracted)
			if len(extIDs) > 0 || resActID > 0 {
				m.mu.Lock()
				job.ExtractedArtifactIDs = extIDs
				job.ResultActivityID = resActID
				job.UpdatedAt = time.Now().UTC()
				_ = m.persistManifestLocked(job)
				m.mu.Unlock()
			}
		}
	}()

	return &snap, nil
}

// SetStartActivityID records the server-emitted activity ID created when launching jobID.
func (m *SolverJobManager) SetStartActivityID(taskID int64, jobID string, actID int64) {
	if actID <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.jobs[solverJobMapKey(taskID, jobID)]; ok && r != nil && r.job != nil {
		r.job.StartActivityID = actID
		_ = m.persistManifestLocked(r.job)
	}
}

// Get returns a fresh live snapshot of a task's solver job (including live stdout tail and checkpoint preview).
func (m *SolverJobManager) Get(taskID int64, jobID string) (*SolverJob, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.jobs[solverJobMapKey(taskID, jobID)]
	if !ok || r == nil || r.job == nil {
		return nil, false
	}
	snap := m.snapshotLocked(r)
	return &snap, true
}

// List returns newest-first snapshots of solver jobs belonging to taskID.
func (m *SolverJobManager) List(taskID int64, limit int) []SolverJob {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	m.mu.RLock()
	out := make([]SolverJob, 0)
	for _, r := range m.jobs {
		if r == nil || r.job == nil || r.job.TaskID != taskID {
			continue
		}
		out = append(out, m.snapshotLocked(r))
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// RunningCount returns the number of solver jobs currently executing across all tasks.
func (m *SolverJobManager) RunningCount() int {
	if m == nil {
		return 0
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, r := range m.jobs {
		if r != nil && r.job != nil && r.job.Status == SolverJobStatusRunning {
			count++
		}
	}
	return count
}

// HasRunning reports whether taskID currently has at least one running async solver job.
func (m *SolverJobManager) HasRunning(taskID int64) bool {
	if m == nil || taskID <= 0 {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.jobs {
		if r != nil && r.job != nil && r.job.TaskID == taskID && r.job.Status == SolverJobStatusRunning {
			return true
		}
	}
	return false
}

// Cancel terminates a running solver job while keeping all saved checkpoint files intact.
func (m *SolverJobManager) Cancel(taskID int64, jobID string) (*SolverJob, error) {
	m.mu.RLock()
	r, ok := m.jobs[solverJobMapKey(taskID, jobID)]
	if !ok || r == nil || r.job == nil {
		m.mu.RUnlock()
		return nil, fmt.Errorf("solver job %q not found in task %d", jobID, taskID)
	}
	cancelFn := r.cancel
	doneCh := r.done
	status := r.job.Status
	m.mu.RUnlock()

	if status == SolverJobStatusRunning && cancelFn != nil {
		cancelFn()
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}
	snap, _ := m.Get(taskID, jobID)
	return snap, nil
}

// Wait blocks until jobID finishes or ctx expires (helper for deterministic tests).
func (m *SolverJobManager) Wait(ctx context.Context, taskID int64, jobID string) (*SolverJob, error) {
	m.mu.RLock()
	r, ok := m.jobs[solverJobMapKey(taskID, jobID)]
	if !ok || r == nil {
		m.mu.RUnlock()
		return nil, fmt.Errorf("solver job %q not found in task %d", jobID, taskID)
	}
	doneCh := r.done
	m.mu.RUnlock()

	select {
	case <-doneCh:
		snap, _ := m.Get(taskID, jobID)
		return snap, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
