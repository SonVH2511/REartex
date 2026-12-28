package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	analyzeJobDefaultWait = 120 * time.Second
	analyzeJobMaxWait     = 300 * time.Second
	analyzeJobHardTimeout = 15 * time.Minute
	analyzeJobMaxRetained = 200
)

type analyzeRunOutcome struct {
	Payload    map[string]any
	HTTPStatus int
	Err        error
}

type reAnalyzeJobSpec struct {
	StartAddress    string   `json:"start_address,omitempty"`
	StopAddress     string   `json:"stop_address,omitempty"`
	TargetAddresses string   `json:"target_addresses,omitempty"`
	TypeFilter      string   `json:"type_filter,omitempty"`
	Deobfuscate     string   `json:"deobfuscate,omitempty"`
	Assertions      []string `json:"assertions,omitempty"`
}

func (s reAnalyzeJobSpec) normalized() reAnalyzeJobSpec {
	out := reAnalyzeJobSpec{
		StartAddress:    strings.ToLower(strings.TrimSpace(s.StartAddress)),
		StopAddress:     strings.ToLower(strings.TrimSpace(s.StopAddress)),
		TargetAddresses: normalizeAnalyzeTargets(s.TargetAddresses),
		TypeFilter:      strings.TrimSpace(s.TypeFilter),
		Deobfuscate:     strings.ToLower(strings.TrimSpace(s.Deobfuscate)),
	}
	if len(s.Assertions) > 0 {
		clean := make([]string, 0, len(s.Assertions))
		for _, a := range s.Assertions {
			if t := strings.TrimSpace(a); t != "" {
				clean = append(clean, t)
			}
		}
		if len(clean) > 0 {
			out.Assertions = clean
		}
	}
	return out
}

func normalizeAnalyzeTargets(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	parts := strings.Split(raw, ",")
	clean := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.ToLower(strings.TrimSpace(p)); t != "" {
			clean = append(clean, t)
		}
	}
	return strings.Join(clean, ",")
}

func (s reAnalyzeJobSpec) signature() string {
	n := s.normalized()
	return strings.Join([]string{
		n.StartAddress,
		n.StopAddress,
		n.TargetAddresses,
		n.TypeFilter,
		n.Deobfuscate,
		strings.Join(n.Assertions, "\x1e"),
	}, "\x1f")
}

type reAnalyzeJob struct {
	ID              string
	TaskID          int64
	ArtifactID      int64
	Provider        string
	Key             string
	StartAddress    string
	StopAddress     string
	TargetAddresses string
	TypeFilter      string
	Deobfuscate     string
	Assertions      []string
	RequestSig      string

	// Immutable after registration. The sequence disambiguates clock ticks.
	seq       uint64
	startedAt time.Time

	mu         sync.RWMutex
	status     string // running | completed | failed | cancelled
	finishedAt *time.Time
	errMsg     string
	httpStatus int
	result     map[string]any

	committing bool
	cancel     context.CancelFunc
	done       chan struct{}
}

type reAnalyzeJobSnapshot struct {
	JobID           string         `json:"job_id"`
	TaskID          int64          `json:"task_id"`
	ArtifactID      int64          `json:"artifact_id"`
	Provider        string         `json:"provider"`
	Status          string         `json:"status"`
	Committing      bool           `json:"committing,omitempty"`
	StartAddress    string         `json:"start_address,omitempty"`
	StopAddress     string         `json:"stop_address,omitempty"`
	TargetAddresses string         `json:"target_addresses,omitempty"`
	TypeFilter      string         `json:"type_filter,omitempty"`
	Deobfuscate     string         `json:"deobfuscate,omitempty"`
	Assertions      []string       `json:"assertions,omitempty"`
	StartedAt       time.Time      `json:"started_at"`
	FinishedAt      *time.Time     `json:"finished_at,omitempty"`
	ElapsedSeconds  float64        `json:"elapsed_seconds"`
	Error           string         `json:"error,omitempty"`
	Result          map[string]any `json:"result,omitempty"`
	PollURL         string         `json:"poll_url"`
	CancelURL       string         `json:"cancel_url"`
}

func (j *reAnalyzeJob) snapshot() reAnalyzeJobSnapshot {
	j.mu.RLock()
	defer j.mu.RUnlock()
	end := time.Now()
	if j.finishedAt != nil {
		end = *j.finishedAt
	}
	var finCopy *time.Time
	if j.finishedAt != nil {
		t := *j.finishedAt
		finCopy = &t
	}
	elapsed := end.Sub(j.startedAt).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	var assertsCopy []string
	if len(j.Assertions) > 0 {
		assertsCopy = append([]string(nil), j.Assertions...)
	}
	return reAnalyzeJobSnapshot{
		JobID:           j.ID,
		TaskID:          j.TaskID,
		ArtifactID:      j.ArtifactID,
		Provider:        j.Provider,
		Status:          j.status,
		Committing:      j.committing && j.status == "running",
		StartAddress:    j.StartAddress,
		StopAddress:     j.StopAddress,
		TargetAddresses: j.TargetAddresses,
		TypeFilter:      j.TypeFilter,
		Deobfuscate:     j.Deobfuscate,
		Assertions:      assertsCopy,
		StartedAt:       j.startedAt,
		FinishedAt:      finCopy,
		ElapsedSeconds:  float64(int(elapsed*10)) / 10,
		Error:           j.errMsg,
		Result:          j.result,
		PollURL:         fmt.Sprintf("/api/tasks/%d/re/analyze/jobs/%s", j.TaskID, j.ID),
		CancelURL:       fmt.Sprintf("/api/tasks/%d/re/analyze/jobs/%s/cancel", j.TaskID, j.ID),
	}
}

type reAnalyzeJobManager struct {
	mu          sync.Mutex
	jobs        map[string]*reAnalyzeJob
	activeByKey map[string]string
	seq         uint64
}

func newREAnalyzeJobManager() *reAnalyzeJobManager {
	return &reAnalyzeJobManager{
		jobs:        make(map[string]*reAnalyzeJob),
		activeByKey: make(map[string]string),
	}
}

var serverAnalyzeJobManagers sync.Map // *Server -> *reAnalyzeJobManager

func (s *Server) reAnalyzeJobs() *reAnalyzeJobManager {
	if v, ok := serverAnalyzeJobManagers.Load(s); ok {
		return v.(*reAnalyzeJobManager)
	}
	mgr := newREAnalyzeJobManager()
	actual, _ := serverAnalyzeJobManagers.LoadOrStore(s, mgr)
	return actual.(*reAnalyzeJobManager)
}

func normalizeAnalyzeProviderKey(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ida", "idat", "idat64", "ida64", "idalib":
		return "ida"
	case "llvm-objdump", "llvm-binutils", "objdump":
		return "llvm-objdump"
	case "ghidra", "ghidra-headless":
		return "ghidra"
	case "die", "diec":
		return "die"
	case "dnspy", "ilspy", "ilspycmd":
		return "dnspy"
	case "rizin", "r2", "radare2":
		return "rizin"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func analyzeJobKey(taskID, artifactID int64, normProvider string) string {
	return fmt.Sprintf("%d:%d:%s", taskID, artifactID, normProvider)
}

// startOrJoin starts a detached background analysis job for (taskID, artifactID, provider)
// or returns the already-running job for that exact key (alreadyRunning=true) so concurrent
// retries never spawn duplicate idat64/ghidra processes racing on the same cache directory.
// When an active job exists with different request parameters (target_addresses, deobfuscate,
// assertions, etc.), paramMismatch=true is returned so callers receive HTTP 409 instead of
// silently mistaking the unrelated job for their requested scope.
func (m *reAnalyzeJobManager) startOrJoin(
	taskID, artifactID int64,
	rawProvider string,
	spec reAnalyzeJobSpec,
	hardTimeout time.Duration,
	runFn func(context.Context) analyzeRunOutcome,
) (*reAnalyzeJob, bool, bool) {
	norm := normalizeAnalyzeProviderKey(rawProvider)
	key := analyzeJobKey(taskID, artifactID, norm)
	normSpec := spec.normalized()
	reqSig := normSpec.signature()
	if hardTimeout <= 0 {
		hardTimeout = analyzeJobHardTimeout
	}

	m.mu.Lock()
	if existingID, ok := m.activeByKey[key]; ok {
		if existing, exists := m.jobs[existingID]; exists {
			// A cancelled worker can still be cleaning up the provider's cache.
			// Only the worker releases this reservation after runFn returns.
			m.mu.Unlock()
			return existing, true, existing.RequestSig != reqSig
		}
		delete(m.activeByKey, key)
	}

	seq := atomic.AddUint64(&m.seq, 1)
	jobID := fmt.Sprintf("ajob_%d_%d", time.Now().Unix(), seq)
	runCtx, cancel := context.WithTimeout(context.Background(), hardTimeout)
	job := &reAnalyzeJob{
		ID:              jobID,
		TaskID:          taskID,
		ArtifactID:      artifactID,
		Provider:        norm,
		Key:             key,
		StartAddress:    normSpec.StartAddress,
		StopAddress:     normSpec.StopAddress,
		TargetAddresses: normSpec.TargetAddresses,
		TypeFilter:      normSpec.TypeFilter,
		Deobfuscate:     normSpec.Deobfuscate,
		Assertions:      append([]string(nil), normSpec.Assertions...),
		RequestSig:      reqSig,
		seq:             seq,
		status:          "running",
		startedAt:       time.Now().UTC(),
		cancel:          cancel,
		done:            make(chan struct{}),
	}
	m.jobs[jobID] = job
	m.activeByKey[key] = jobID
	m.pruneLocked()
	m.mu.Unlock()

	go func() {
		defer close(job.done)
		defer cancel()
		outcome := runFn(context.WithValue(runCtx, analyzeJobContextKey{}, job))
		now := time.Now().UTC()

		job.mu.Lock()
		job.finishedAt = &now
		if job.status == "running" {
			switch {
			case errors.Is(outcome.Err, context.Canceled):
				job.markCancelledLocked(outcome.Err.Error())
			case outcome.Err != nil:
				job.status = "failed"
				job.errMsg = outcome.Err.Error()
				job.httpStatus = outcome.HTTPStatus
				if job.httpStatus <= 0 {
					job.httpStatus = http.StatusBadRequest
				}
			default:
				job.status = "completed"
				job.httpStatus = http.StatusCreated
				job.result = outcome.Payload
			}
		}
		job.mu.Unlock()

		m.mu.Lock()
		if m.activeByKey[key] == jobID {
			delete(m.activeByKey, key)
		}
		m.mu.Unlock()
	}()

	return job, false, false
}

type analyzeJobContextKey struct{}

// Once persistent writes begin, cancellation must not report a rollback.
func beginAnalyzeCommit(ctx context.Context) error {
	job, ok := ctx.Value(analyzeJobContextKey{}).(*reAnalyzeJob)
	if !ok {
		return errors.New("missing analysis job")
	}
	job.mu.Lock()
	defer job.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if job.status != "running" {
		return context.Canceled
	}
	job.committing = true
	return nil
}

func (m *reAnalyzeJobManager) get(taskID int64, jobID string) (*reAnalyzeJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[strings.TrimSpace(jobID)]
	if !ok || j.TaskID != taskID {
		return nil, false
	}
	return j, true
}

func (j *reAnalyzeJob) olderThan(other *reAnalyzeJob) bool {
	if j.startedAt.Equal(other.startedAt) {
		return j.seq < other.seq
	}
	return j.startedAt.Before(other.startedAt)
}

func (m *reAnalyzeJobManager) listForTask(taskID int64, limit int) []reAnalyzeJobSnapshot {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	m.mu.Lock()
	matched := make([]*reAnalyzeJob, 0, len(m.jobs))
	for _, j := range m.jobs {
		if j.TaskID == taskID {
			matched = append(matched, j)
		}
	}
	m.mu.Unlock()

	sort.Slice(matched, func(i, k int) bool { return matched[k].olderThan(matched[i]) })
	if len(matched) > limit {
		matched = matched[:limit]
	}
	snaps := make([]reAnalyzeJobSnapshot, 0, len(matched))
	for _, j := range matched {
		snaps = append(snaps, j.snapshot())
	}
	return snaps
}

// A synchronous waiter reads the terminal HTTP status after done closes,
// including when the operator cancelled before the worker returned.
func (j *reAnalyzeJob) markCancelledLocked(reason string) {
	j.status = "cancelled"
	j.errMsg = reason
	j.httpStatus = http.StatusConflict
}

func (m *reAnalyzeJobManager) cancelJob(taskID int64, jobID string) (reAnalyzeJobSnapshot, bool) {
	m.mu.Lock()
	j, ok := m.jobs[strings.TrimSpace(jobID)]
	if !ok || j.TaskID != taskID {
		m.mu.Unlock()
		return reAnalyzeJobSnapshot{}, false
	}
	m.mu.Unlock()

	j.mu.Lock()
	var cancelFn context.CancelFunc
	if j.status == "running" && !j.committing {
		j.markCancelledLocked("cancelled by operator")
		cancelFn = j.cancel
	}
	j.mu.Unlock()
	if cancelFn != nil {
		cancelFn()
	}
	return j.snapshot(), true
}

func (m *reAnalyzeJobManager) pruneLocked() {
	if len(m.jobs) <= analyzeJobMaxRetained {
		return
	}
	finished := make([]*reAnalyzeJob, 0, len(m.jobs))
	for id, j := range m.jobs {
		if m.activeByKey[j.Key] != id {
			finished = append(finished, j)
		}
	}
	sort.Slice(finished, func(i, k int) bool { return finished[i].olderThan(finished[k]) })
	for _, j := range finished {
		if len(m.jobs) <= analyzeJobMaxRetained {
			break
		}
		delete(m.jobs, j.ID)
	}
}

func (s *Server) reListAnalyzeJobs(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 30)
	jobs := s.reAnalyzeJobs().listForTask(taskID, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":  jobs,
		"count": len(jobs),
	})
}

func (s *Server) reGetAnalyzeJob(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	jid := strings.TrimSpace(r.PathValue("jid"))
	job, found := s.reAnalyzeJobs().get(taskID, jid)
	if !found {
		writeErr(w, http.StatusNotFound, "analyze job not found")
		return
	}
	writeJSON(w, http.StatusOK, job.snapshot())
}

func (s *Server) reCancelAnalyzeJob(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	jid := strings.TrimSpace(r.PathValue("jid"))
	snap, found := s.reAnalyzeJobs().cancelJob(taskID, jid)
	if !found {
		writeErr(w, http.StatusNotFound, "analyze job not found")
		return
	}
	if snap.Committing {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "Analysis results are already being saved. Cancellation is too late.",
			"code":  "analysis_committing", "job": snap,
		})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}
