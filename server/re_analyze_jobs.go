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
	analyzeJobDefaultWait    = 120 * time.Second
	analyzeJobMaxWait        = 300 * time.Second
	analyzeJobHardTimeout    = 15 * time.Minute
	analyzeJobMaxRetained    = 200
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

	mu         sync.RWMutex
	status     string // running | completed | failed | cancelled
	startedAt  time.Time
	finishedAt *time.Time
	errMsg     string
	httpStatus int
	result     map[string]any

	cancel context.CancelFunc
	done   chan struct{}
}

type reAnalyzeJobSnapshot struct {
	JobID           string         `json:"job_id"`
	TaskID          int64          `json:"task_id"`
	ArtifactID      int64          `json:"artifact_id"`
	Provider        string         `json:"provider"`
	Status          string         `json:"status"`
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
			existing.mu.RLock()
			running := existing.status == "running"
			existing.mu.RUnlock()
			if running {
				mismatch := existing.RequestSig != reqSig
				m.mu.Unlock()
				return existing, true, mismatch
			}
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
		outcome := runFn(runCtx)
		now := time.Now().UTC()

		job.mu.Lock()
		if job.status == "running" {
			job.finishedAt = &now
			if outcome.Err != nil {
				if errors.Is(outcome.Err, context.Canceled) {
					job.status = "cancelled"
				} else {
					job.status = "failed"
				}
				job.errMsg = outcome.Err.Error()
				if outcome.HTTPStatus > 0 {
					job.httpStatus = outcome.HTTPStatus
				} else {
					job.httpStatus = http.StatusBadRequest
				}
			} else {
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

func (m *reAnalyzeJobManager) get(taskID int64, jobID string) (*reAnalyzeJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[strings.TrimSpace(jobID)]
	if !ok || j.TaskID != taskID {
		return nil, false
	}
	return j, true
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

	snaps := make([]reAnalyzeJobSnapshot, 0, len(matched))
	for _, j := range matched {
		snaps = append(snaps, j.snapshot())
	}
	sort.Slice(snaps, func(i, k int) bool {
		return snaps[i].StartedAt.After(snaps[k].StartedAt)
	})
	if len(snaps) > limit {
		snaps = snaps[:limit]
	}
	return snaps
}

func (m *reAnalyzeJobManager) cancelJob(taskID int64, jobID string) (reAnalyzeJobSnapshot, bool) {
	m.mu.Lock()
	j, ok := m.jobs[strings.TrimSpace(jobID)]
	if !ok || j.TaskID != taskID {
		m.mu.Unlock()
		return reAnalyzeJobSnapshot{}, false
	}
	if m.activeByKey[j.Key] == j.ID {
		delete(m.activeByKey, j.Key)
	}
	m.mu.Unlock()

	now := time.Now().UTC()
	j.mu.Lock()
	if j.status == "running" {
		j.status = "cancelled"
		j.errMsg = "cancelled by operator"
		j.finishedAt = &now
	}
	cancelFn := j.cancel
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
	type pair struct {
		id  string
		ts  time.Time
		run bool
	}
	all := make([]pair, 0, len(m.jobs))
	for id, j := range m.jobs {
		j.mu.RLock()
		all = append(all, pair{id: id, ts: j.startedAt, run: j.status == "running"})
		j.mu.RUnlock()
	}
	sort.Slice(all, func(i, k int) bool { return all[i].ts.Before(all[k].ts) })
	for _, p := range all {
		if len(m.jobs) <= analyzeJobMaxRetained {
			break
		}
		if p.run {
			continue
		}
		delete(m.jobs, p.id)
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
	writeJSON(w, http.StatusOK, snap)
}
