package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func (s *Server) reSolverJobs() *re.SolverJobManager {
	if s != nil && s.m != nil {
		if blobs := s.m.REBlobs(); blobs != nil {
			return re.SolverJobManagerForBlobStore(blobs)
		}
		return re.SolverJobManagerForDataDir(s.m.dir)
	}
	return re.SolverJobManagerForDataDir("")
}

func (s *Server) taskHasRunningSolverJob(taskID string) bool {
	if s == nil || s.m == nil {
		return false
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || tid <= 0 {
		return false
	}
	return s.reSolverJobs().HasRunning(tid)
}

func (s *Server) collectTaskBlobMap(pg *db.DB, blobs *re.BlobStore, taskID, requestedArtID int64) (map[string]string, []int64, string, int64, error) {
	arts, err := pg.ListTaskArtifacts(taskID)
	if err != nil {
		return nil, nil, "", 0, err
	}
	blobMap := make(map[string]string, len(arts))
	exposedArtIDs := make([]int64, 0, len(arts))
	var primaryPath string
	var primaryArtID int64
	for _, a := range arts {
		if bp, bErr := blobs.BlobPath(a.SHA256); bErr == nil {
			blobMap[strconv.FormatInt(a.ID, 10)] = bp
			exposedArtIDs = append(exposedArtIDs, a.ID)
			if (requestedArtID > 0 && a.ID == requestedArtID) || (requestedArtID <= 0 && primaryPath == "") {
				primaryPath = bp
				primaryArtID = a.ID
			}
		}
	}
	return blobMap, exposedArtIDs, primaryPath, primaryArtID, nil
}

func (s *Server) buildSolverJobCallback(pg *db.DB, blobs *re.BlobStore, t *Task, taskID, intentID, primaryArtID int64, exposedArtIDs []int64, worker string) re.SolverJobCompleteCallback {
	var nodeRef *int64
	if intentID > 0 {
		v := intentID
		nodeRef = &v
	}
	return func(job *re.SolverJob, extracted []re.ExtractedArtifactFile) ([]int64, int64) {
		if t == nil || t.Store == nil || job == nil {
			return nil, 0
		}
		extractedIDs := make([]int64, 0, len(extracted))
		stageLinks := make([]map[string]int64, 0, len(extracted))
		if pg != nil && blobs != nil {
			for _, ex := range extracted {
				if len(ex.Data) == 0 {
					continue
				}
				if _, _, pErr := blobs.Put(bytes.NewReader(ex.Data)); pErr != nil {
					continue
				}
				if insp, iErr := re.InspectBytes(ex.Data, ex.Filename); iErr == nil {
					if saved, sErr := pg.UpsertREArtifact(insp, taskID, "extracted", "re_python_solve_job", nil); sErr == nil && saved != nil {
						extractedIDs = append(extractedIDs, saved.ID)
						if primaryArtID > 0 && saved.ID != primaryArtID {
							_ = pg.SetTaskArtifactParent(taskID, saved.ID, primaryArtID)
							stageLinks = append(stageLinks, map[string]int64{
								"from_artifact_id": primaryArtID,
								"to_artifact_id":   saved.ID,
							})
						}
					}
				}
			}
		}

		resMeta := map[string]any{
			"observation":      "tool_output",
			"execution_origin": re.ExecOriginBackend,
			"job_id":           job.ID,
			"job_status":       job.Status,
			"checkpoint_key":   job.CheckpointKey,
			"elapsed_seconds":  job.ElapsedSeconds,
		}
		if job.ExitCode != nil {
			resMeta["exit_code"] = *job.ExitCode
		}
		if primaryArtID > 0 {
			resMeta["artifact_id"] = primaryArtID
		}
		if len(exposedArtIDs) > 0 {
			resMeta["artifact_ids"] = exposedArtIDs
		}
		if len(extractedIDs) > 0 {
			resMeta["extracted_artifact_ids"] = extractedIDs
		}
		if len(stageLinks) > 0 {
			resMeta["stage_links"] = stageLinks
		}
		metaRaw, _ := json.Marshal(resMeta)

		var detailBuf strings.Builder
		fmt.Fprintf(&detailBuf, "job_id=%s status=%s checkpoint_key=%s elapsed=%.1fs\n",
			job.ID, job.Status, job.CheckpointKey, job.ElapsedSeconds)
		if job.ExitCode != nil {
			fmt.Fprintf(&detailBuf, "exit_code=%d\n", *job.ExitCode)
		}
		if job.Error != "" {
			fmt.Fprintf(&detailBuf, "error=%s\n", job.Error)
		}
		if job.StdoutTail != "" {
			detailBuf.WriteString("--- stdout ---\n")
			detailBuf.WriteString(job.StdoutTail)
			if !strings.HasSuffix(job.StdoutTail, "\n") {
				detailBuf.WriteByte('\n')
			}
		}
		if job.StderrTail != "" {
			detailBuf.WriteString("--- stderr ---\n")
			detailBuf.WriteString(job.StderrTail)
		}

		summary := fmt.Sprintf("re_python_solve_job %s [%s, %.1fs, cp=%s]", job.ID, job.Status, job.ElapsedSeconds, job.CheckpointKey)
		if job.Label != "" {
			summary = fmt.Sprintf("re_python_solve_job %s (%s) [%s, %.1fs]", job.ID, job.Label, job.Status, job.ElapsedSeconds)
		}
		act := s.emitTaskActivity(t, db.Activity{
			NodeID:    nodeRef,
			Worker:    worker,
			Kind:      "tool_result",
			Tool:      "re_python_solve_job",
			ToolUseID: newServerToolUseID("pysolve_job"),
			IsError:   job.Status != re.SolverJobStatusCompleted,
			Summary:   truncateText(summary, 220),
			Detail:    detailBuf.String(),
			Metadata:  metaRaw,
		})
		if intentID > 0 {
			_ = t.Store.TouchIntentHeartbeat(intentID)
		}
		return extractedIDs, act.ID
	}
}

// POST /api/tasks/{id}/re/solve/jobs
func (s *Server) reStartPythonSolveJob(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	blobs := s.m.REBlobs()
	if blobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}

	var req struct {
		Script          string `json:"script"`
		Code            string `json:"code"`
		Runtime         string `json:"runtime"`
		ArtifactID      int64  `json:"artifact_id"`
		IntentID        int64  `json:"intent_id"`
		TimeoutSeconds  int    `json:"timeout_seconds"`
		CheckpointKey   string `json:"checkpoint_key"`
		ResumeFromJobID string `json:"resume_from_job_id"`
		Label           string `json:"label"`
		Worker          string `json:"worker"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Script) == "" && strings.TrimSpace(req.Code) != "" {
		req.Script = req.Code
	}
	if strings.TrimSpace(req.Script) == "" && strings.TrimSpace(req.ResumeFromJobID) == "" {
		writeErr(w, http.StatusBadRequest, "script (or resume_from_job_id) is required")
		return
	}
	s.launchPythonSolveJob(w, pg, blobs, t, taskID, req.Script, req.Runtime, req.ArtifactID, req.IntentID, req.TimeoutSeconds, req.CheckpointKey, req.ResumeFromJobID, req.Label, req.Worker)
}

// POST /api/tasks/{id}/re/solve/jobs/{jid}/resume
func (s *Server) reResumePythonSolveJob(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	blobs := s.m.REBlobs()
	if blobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}
	jid := strings.TrimSpace(r.PathValue("jid"))
	if jid == "" {
		writeErr(w, http.StatusBadRequest, "job id is required")
		return
	}
	prev, found := s.reSolverJobs().Get(taskID, jid)
	if !found {
		writeErr(w, http.StatusNotFound, "solver job not found")
		return
	}

	var req struct {
		Script         string `json:"script"`
		Code           string `json:"code"`
		Runtime        string `json:"runtime"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		Label          string `json:"label"`
		Worker         string `json:"worker"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	if strings.TrimSpace(req.Script) == "" && strings.TrimSpace(req.Code) != "" {
		req.Script = req.Code
	}
	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = prev.TimeoutSeconds
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = prev.Worker
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = prev.Label
	}
	rtName := strings.TrimSpace(req.Runtime)
	if rtName == "" {
		rtName = prev.Runtime
	}
	s.launchPythonSolveJob(w, pg, blobs, t, taskID, req.Script, rtName, prev.PrimaryArtifactID, prev.IntentID, timeoutSec, prev.CheckpointKey, jid, label, worker)
}

func (s *Server) launchPythonSolveJob(
	w http.ResponseWriter,
	pg *db.DB,
	blobs *re.BlobStore,
	t *Task,
	taskID int64,
	script string,
	runtimeName string,
	artifactID int64,
	intentID int64,
	timeoutSeconds int,
	checkpointKey string,
	resumeFromJobID string,
	label string,
	worker string,
) {
	blobMap, exposedArtIDs, primaryPath, primaryArtID, err := s.collectTaskBlobMap(pg, blobs, taskID, artifactID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	worker = strings.TrimSpace(worker)
	if worker == "" {
		worker = "external-brain"
	}
	var nodeRef *int64
	if intentID > 0 {
		if n, gErr := t.Store.GetNode(intentID); gErr == nil && n != nil {
			v := intentID
			nodeRef = &v
			_ = t.Store.TouchIntentHeartbeat(intentID)
		}
	}

	timeout := re.DefaultSolverJobTimeout
	if timeoutSeconds > 0 {
		timeout = time.Duration(timeoutSeconds) * time.Second
	}
	mgr := s.reSolverJobs()
	cb := s.buildSolverJobCallback(pg, blobs, t, taskID, intentID, primaryArtID, exposedArtIDs, worker)

	job, err := mgr.Start(re.StartSolverJobRequest{
		TaskID:            taskID,
		IntentID:          intentID,
		PrimaryArtifactID: primaryArtID,
		Worker:            worker,
		Label:             label,
		Runtime:           runtimeName,
		Script:            script,
		PrimaryBlob:       primaryPath,
		ArtifactBlobs:     blobMap,
		Timeout:           timeout,
		NetworkPolicy:     t.REProfile.Normalized().NetworkPolicy,
		CheckpointKey:     checkpointKey,
		ResumeFromJobID:   resumeFromJobID,
	}, cb)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	startMeta := map[string]any{
		"execution_origin": re.ExecOriginBackend,
		"job_id":           job.ID,
		"checkpoint_key":   job.CheckpointKey,
		"timeout_seconds":  job.TimeoutSeconds,
	}
	if job.ParentJobID != "" {
		startMeta["parent_job_id"] = job.ParentJobID
	}
	if primaryArtID > 0 {
		startMeta["artifact_id"] = primaryArtID
	}
	startMetaRaw, _ := json.Marshal(startMeta)
	startSumm := fmt.Sprintf("Started async solver job %s (timeout=%ds, cp=%s)", job.ID, job.TimeoutSeconds, job.CheckpointKey)
	if job.Label != "" {
		startSumm = fmt.Sprintf("Started async solver job %s (%s, timeout=%ds, cp=%s)", job.ID, job.Label, job.TimeoutSeconds, job.CheckpointKey)
	}
	startAct := s.emitTaskActivity(t, db.Activity{
		NodeID:    nodeRef,
		Worker:    worker,
		Kind:      "tool_use",
		Tool:      "re_python_solve_job",
		ToolUseID: newServerToolUseID("pysolve_job_start"),
		Summary:   truncateText(startSumm, 220),
		Detail:    fmt.Sprintf("job_id=%s checkpoint_dir=%s script_sha256=%s", job.ID, job.CheckpointDir, job.ScriptSHA256),
		Metadata:  startMetaRaw,
	})
	mgr.SetStartActivityID(taskID, job.ID, startAct.ID)
	job.StartActivityID = startAct.ID

	writeJSON(w, http.StatusAccepted, map[string]any{
		"job_id":            job.ID,
		"status":            job.Status,
		"start_activity_id": startAct.ID,
		"job":               job,
	})
}

// GET /api/tasks/{id}/re/solve/jobs
func (s *Server) reListPythonSolveJobs(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	limit := 25
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	jobs := s.reSolverJobs().List(taskID, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":                 taskID,
		"jobs":                    jobs,
		"max_timeout_seconds":     int(re.SolverJobMaxTimeout().Seconds()),
		"max_concurrent_per_task": re.MaxConcurrentSolverJobsPerTask,
		"default_timeout_seconds": int(re.DefaultSolverJobTimeout.Seconds()),
	})
}

// GET /api/tasks/{id}/re/solve/jobs/{jid}
func (s *Server) reGetPythonSolveJob(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	jid := strings.TrimSpace(r.PathValue("jid"))
	job, found := s.reSolverJobs().Get(taskID, jid)
	if !found {
		writeErr(w, http.StatusNotFound, "solver job not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job": job,
	})
}

// POST /api/tasks/{id}/re/solve/jobs/{jid}/cancel
func (s *Server) reCancelPythonSolveJob(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	jid := strings.TrimSpace(r.PathValue("jid"))
	job, err := s.reSolverJobs().Cancel(taskID, jid)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job": job,
	})
}
