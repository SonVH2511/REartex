package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func (s *Server) registerBrainRoutes(mux *http.ServeMux) {
	s.registerBrainDocsRoutes(mux)
	mux.HandleFunc("GET /api/tasks/{id}/brain/overview", s.brainOverview)
	mux.HandleFunc("GET /api/tasks/{id}/brain/handoff", s.brainHandoff)
	mux.HandleFunc("POST /api/tasks/{id}/brain/intents", s.brainCreateIntent)
	mux.HandleFunc("PATCH /api/tasks/{id}/brain/intents/{iid}", s.brainUpdateIntent)
	mux.HandleFunc("GET /api/tasks/{id}/brain/activity", s.brainListActivities)
	mux.HandleFunc("GET /api/tasks/{id}/brain/activity/{aid}", s.brainGetActivity)
	mux.HandleFunc("GET /api/tasks/{id}/activity", s.brainListActivities)
	mux.HandleFunc("GET /api/tasks/{id}/activity/{aid}", s.brainGetActivity)
	mux.HandleFunc("POST /api/tasks/{id}/brain/activity", s.brainEmitActivity)
	mux.HandleFunc("POST /api/tasks/{id}/brain/facts", s.brainRecordFact)
	mux.HandleFunc("POST /api/tasks/{id}/brain/findings", s.brainRecordFinding)
	mux.HandleFunc("POST /api/tasks/{id}/brain/goals/{gid}/prove", s.brainProveGoal)
	mux.HandleFunc("GET /api/tasks/{id}/re/solver-env", s.reGetSolverEnv)
	mux.HandleFunc("POST /api/tasks/{id}/re/solve", s.reRunPythonSolve)
	mux.HandleFunc("POST /api/tasks/{id}/re/python-solve", s.reRunPythonSolve)
	mux.HandleFunc("POST /api/tasks/{id}/re/solve/jobs", s.reStartPythonSolveJob)
	mux.HandleFunc("GET /api/tasks/{id}/re/solve/jobs", s.reListPythonSolveJobs)
	mux.HandleFunc("GET /api/tasks/{id}/re/solve/jobs/{jid}", s.reGetPythonSolveJob)
	mux.HandleFunc("POST /api/tasks/{id}/re/solve/jobs/{jid}/cancel", s.reCancelPythonSolveJob)
	mux.HandleFunc("POST /api/tasks/{id}/re/solve/jobs/{jid}/resume", s.reResumePythonSolveJob)
}

func (s *Server) emitTaskActivity(t *Task, act db.Activity) db.Activity {
	if t == nil || t.Store == nil {
		return act
	}
	lifecycle := t.lifecycleSnapshot()
	if !isTerminalStatus(lifecycle.Status) && (t.hasActiveExternalBrain() || strings.EqualFold(strings.TrimSpace(act.Worker), "external-brain")) {
		if lifecycle.Status == "created" && (s.engine == nil || !s.engine.Started(t.ID)) {
			_ = s.m.SetTaskStatus(t.ID, "running")
		}
		t.markExternalBrainActive(db.IntentClaimTTL)
	}
	if s.engine != nil {
		return s.engine.emitActivity(t, act)
	}
	if id, err := t.Store.AppendActivity(act); err == nil {
		act.ID = id
	}
	return act
}

func (s *Server) brainOverview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	originID, _ := t.Store.OriginFactID()
	nodes, _ := t.Store.Nodes(300)
	edges, _ := t.Store.Edges(500)
	acts, _, _ := t.Store.ActivityList(nil, 0, 50)
	arts, _ := pg.ListTaskArtifacts(taskID)
	anns, _ := pg.ListREAnnotations(taskID, 0)

	goals := make([]*db.Node, 0)
	intents := make([]*db.Node, 0)
	facts := make([]*db.Node, 0)
	findings := make([]*db.Node, 0)
	for _, n := range nodes {
		if n == nil {
			continue
		}
		switch n.Kind {
		case db.KindGoal:
			goals = append(goals, n)
		case db.KindIntent:
			intents = append(intents, n)
		case db.KindFact:
			facts = append(facts, n)
		case db.KindFinding:
			findings = append(findings, n)
		}
	}
	if edges == nil {
		edges = []db.Edge{}
	}
	if arts == nil {
		arts = []re.Artifact{}
	}
	if anns == nil {
		anns = []re.Annotation{}
	}
	if acts == nil {
		acts = []db.Activity{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":           taskID,
		"name":              t.Name,
		"domain":            t.Domain,
		"status":            s.resolvedTaskStatus(t),
		"goal":              t.Goal,
		"origin_fact_id":    originID,
		"goals":             goals,
		"intents":           intents,
		"facts":             facts,
		"findings":          findings,
		"edges":             edges,
		"artifacts":         arts,
		"annotations":       anns,
		"recent_activities": acts,
	})
}

func (s *Server) brainCreateIntent(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Summary   string  `json:"summary"`
		Rationale string  `json:"rationale"`
		Priority  int     `json:"priority"`
		ParentIDs []int64 `json:"parent_ids"`
		AssetIDs  []int64 `json:"asset_ids"`
		State     string  `json:"state"` // open | running (default: running)
		Worker    string  `json:"worker"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		writeErr(w, http.StatusBadRequest, "summary is required")
		return
	}
	priority := req.Priority
	if priority <= 0 {
		priority = 5
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	payload := map[string]any{"summary": summary, "external_brain": true}
	if rationale := strings.TrimSpace(req.Rationale); rationale != "" {
		payload["rationale"] = rationale
	}
	if len(req.AssetIDs) > 0 {
		payload["asset_ids"] = req.AssetIDs
	}

	state := strings.ToLower(strings.TrimSpace(req.State))
	if state == "" {
		state = "running"
	}
	if state == "completed" || state == "complete" {
		state = "done"
	}
	switch state {
	case "open", "running", "done", "blocked":
	default:
		writeErr(w, http.StatusBadRequest, "state must be one of: open, running, done, blocked")
		return
	}

	id, remind, err := t.Store.RecordIntent(payload, priority, req.AssetIDs, worker, req.ParentIDs)
	if errors.Is(err, db.ErrIntentParent) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	switch state {
	case "running":
		// Claim via ClaimIntentToken so last_heartbeat_at & unclaim_token are stamped immediately
		// and periodic ResetRunningIntents sweeps do not revert this intent back to "open".
		if _, cErr := t.Store.ClaimIntentToken(id, worker); cErr != nil {
			if sErr := t.Store.SetIntentState(id, "running"); sErr != nil {
				writeErr(w, http.StatusInternalServerError, sErr.Error())
				return
			}
			_ = t.Store.TouchIntentHeartbeat(id)
		}
	case "done", "blocked":
		if sErr := t.Store.SetIntentState(id, state); sErr != nil {
			writeErr(w, http.StatusInternalServerError, sErr.Error())
			return
		}
	}

	act := s.emitTaskActivity(t, db.Activity{
		NodeID:  &id,
		Worker:  worker,
		Kind:    "round",
		Summary: fmt.Sprintf("Intent #%d: %s", id, summary),
		Detail:  summary,
	})
	s.syncExternalBrainTaskStatus(t, state)
	node, _ := t.Store.GetNode(id)
	resp := map[string]any{
		"id":          id,
		"node":        node,
		"activity_id": act.ID,
	}
	if remind {
		resp["warning"] = "Intent created as an independent branch. For follow-ups, supply parent_ids with the fact or finding node IDs that prompted the question. Use [] for an independent branch."
	}
	writeJSON(w, http.StatusCreated, resp)
}

// syncExternalBrainTaskStatus keeps tasks.status in sync when an external brain or
// subagent resumes work on a previously completed/stopped task (flipping status back
// to "running" and clearing completed_at) or finishes its last active intent once
// every goal is already met (transitioning cleanly back to "done").
func (s *Server) syncExternalBrainTaskStatus(t *Task, intentState string) {
	if t == nil || t.Store == nil {
		return
	}
	curStatus := strings.ToLower(strings.TrimSpace(t.lifecycleSnapshot().Status))
	switch intentState {
	case "running", "open":
		if curStatus != "running" {
			_ = s.m.SetTaskStatus(t.ID, "running")
		}
		if intentState == "running" {
			t.markExternalBrainActive(db.IntentClaimTTL)
		}
	case "done", "blocked", "exhausted", "stopped":
		if curStatus != "running" {
			t.clearExternalBrainActive()
			return
		}
		// Never override a live internal engine loop; only settle external-brain tasks.
		if s.engine != nil && s.engine.Started(t.ID) {
			return
		}
		nodes, err := t.Store.Nodes(500)
		if err != nil {
			return
		}
		activeIntents := 0
		totalGoals := 0
		allGoalsMet := true
		for _, n := range nodes {
			if n == nil {
				continue
			}
			switch n.Kind {
			case db.KindIntent:
				st := strings.ToLower(strings.TrimSpace(n.State))
				if st == "open" || st == "running" {
					activeIntents++
				}
			case db.KindGoal:
				totalGoals++
				if !strings.EqualFold(strings.TrimSpace(n.State), "met") {
					allGoalsMet = false
				}
			}
		}
		if activeIntents == 0 {
			t.clearExternalBrainActive()
			if totalGoals > 0 && allGoalsMet {
				_ = s.m.SetTaskStatus(t.ID, "done")
			}
		} else {
			t.markExternalBrainActive(db.IntentClaimTTL)
		}
	}
}

func (s *Server) brainUpdateIntent(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	iid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("iid")), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid intent id")
		return
	}
	node, err := t.Store.GetNode(iid)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		writeErr(w, http.StatusNotFound, "intent not found")
		return
	}

	var req struct {
		State         string `json:"state"` // open | running | done | blocked | exhausted
		Summary       string `json:"summary"`
		BlockedReason string `json:"blocked_reason"`
		Worker        string `json:"worker"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if state == "completed" || state == "complete" {
		state = "done"
	}
	switch state {
	case "open", "running", "done", "blocked", "exhausted":
	default:
		writeErr(w, http.StatusBadRequest, "state must be one of: open, running, done, blocked, exhausted")
		return
	}
	if state == "running" {
		if err := t.Store.SetIntentState(iid, state); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = t.Store.TouchIntentHeartbeat(iid)
	} else if err := t.Store.SetIntentState(iid, state); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if state == "blocked" && strings.TrimSpace(req.BlockedReason) != "" {
		_ = t.Store.SetIntentBlockedReason(iid, strings.TrimSpace(req.BlockedReason))
	}

	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	sum := strings.TrimSpace(req.Summary)
	if sum == "" {
		sum = fmt.Sprintf("Intent #%d marked %s", iid, state)
	}
	act := s.emitTaskActivity(t, db.Activity{
		NodeID:  &iid,
		Worker:  worker,
		Kind:    "result",
		IsError: state == "blocked" || state == "exhausted",
		Summary: sum,
		Detail:  sum,
	})
	s.syncExternalBrainTaskStatus(t, state)
	updated, _ := t.Store.GetNode(iid)
	writeJSON(w, http.StatusOK, map[string]any{
		"node":        updated,
		"activity_id": act.ID,
	})
}

func (s *Server) brainListActivities(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 50)
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	var nodeFilter *int64
	if rawIntent := strings.TrimSpace(q.Get("intent_id")); rawIntent != "" {
		if iv, err := strconv.ParseInt(rawIntent, 10, 64); err == nil && iv > 0 {
			nodeFilter = &iv
		}
	} else if rawIntent := strings.TrimSpace(q.Get("intent")); rawIntent != "" {
		if iv, err := strconv.ParseInt(rawIntent, 10, 64); err == nil && iv > 0 {
			nodeFilter = &iv
		}
	}
	afterSeq := int64(atoiDefault(q.Get("after"), 0))
	acts, _, err := t.Store.ActivityList(nodeFilter, afterSeq, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if acts == nil {
		acts = []db.Activity{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"activities": acts,
		"count":      len(acts),
	})
}

func (s *Server) brainGetActivity(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("aid")), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid activity id")
		return
	}
	acts, err := t.Store.ActivityByIDs([]int64{aid})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(acts) == 0 {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("activity %d not found in this task", aid))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"activity": acts[0],
		"id":       acts[0].ID,
		"detail":   acts[0].Detail,
		"summary":  acts[0].Summary,
	})
}

func (s *Server) brainEmitActivity(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		IntentID    int64           `json:"intent_id"`
		ArtifactID  int64           `json:"artifact_id"`
		ArtifactIDs []int64         `json:"artifact_ids"`
		Worker      string          `json:"worker"`
		Kind        string          `json:"kind"` // thinking | text | tool_use | tool_result | round | result
		Tool        string          `json:"tool"`
		ToolUseID   string          `json:"tool_use_id"`
		Summary     string          `json:"summary"`
		Detail      string          `json:"detail"`
		Metadata    json.RawMessage `json:"metadata"`
		IsError     bool            `json:"is_error"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	summary := strings.TrimSpace(req.Summary)
	detail := req.Detail
	if summary == "" && strings.TrimSpace(detail) == "" {
		writeErr(w, http.StatusBadRequest, "summary or detail is required")
		return
	}
	if summary == "" {
		summary = truncateText(strings.TrimSpace(detail), 240)
	}
	if detail == "" {
		detail = summary
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	switch kind {
	case "thinking", "text", "tool_use", "tool_result", "round", "result":
	case "":
		kind = "text"
	default:
		writeErr(w, http.StatusBadRequest, "unsupported activity kind: "+req.Kind)
		return
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	var nodeID *int64
	if req.IntentID > 0 {
		n, err := t.Store.GetNode(req.IntentID)
		if err != nil || n == nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("intent_id %d not found in this task", req.IntentID))
			return
		}
		id := req.IntentID
		nodeID = &id
		_ = t.Store.TouchIntentHeartbeat(req.IntentID)
	}

	// Always stamp execution_origin="external_reported" server-side so external
	// callers cannot spoof backend_executed provenance via POST /brain/activity.
	mergedMeta := map[string]any{}
	if len(req.Metadata) > 0 {
		_ = json.Unmarshal(req.Metadata, &mergedMeta)
	}
	if req.ArtifactID > 0 {
		mergedMeta["artifact_id"] = req.ArtifactID
	}
	if len(req.ArtifactIDs) > 0 {
		mergedMeta["artifact_ids"] = req.ArtifactIDs
	}
	mergedMeta["execution_origin"] = re.ExecOriginExternal
	metaBytes, _ := json.Marshal(mergedMeta)

	act := s.emitTaskActivity(t, db.Activity{
		NodeID:    nodeID,
		Worker:    worker,
		Kind:      kind,
		Tool:      strings.TrimSpace(req.Tool),
		ToolUseID: strings.TrimSpace(req.ToolUseID),
		IsError:   req.IsError,
		Summary:   summary,
		Detail:    detail,
		Metadata:  metaBytes,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":               act.ID,
		"activity_id":      act.ID,
		"execution_origin": re.ExecOriginExternal,
		"activity":         act,
	})
}

func (s *Server) brainRecordFact(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	_, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		IntentID             int64           `json:"intent_id"`
		FactType             string          `json:"fact_type"` // observation | math_model | dead_end | hypothesis | milestone
		Summary              string          `json:"summary"`
		Detail               string          `json:"detail"`
		Evidence             string          `json:"evidence"`
		Source               string          `json:"source"`     // tool_output | operator_input | inference | target_response
		Confidence           string          `json:"confidence"` // observed | derived | inferred
		ActivityID           int64           `json:"activity_id"`
		ProvenanceActivityID int64           `json:"provenance_activity_id"` // alias of activity_id matching handoff output
		AssetIDs             []int64         `json:"asset_ids"`
		Worker               string          `json:"worker"`
		Structured           json.RawMessage `json:"structured"` // optional machine-readable JSON (math model, params, test vectors, equation)
		Scope                json.RawMessage `json:"scope"`      // optional exact tested bounds/variants for dead_end or bounded claims
		ModelRef             string          `json:"model_ref"`  // optional artifact/fact reference for reproducible verifier/checkpoint
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if req.ActivityID > 0 && req.ProvenanceActivityID > 0 && req.ActivityID != req.ProvenanceActivityID {
		writeErr(w, http.StatusBadRequest, "conflicting activity_id and provenance_activity_id")
		return
	}
	if req.ActivityID == 0 && req.ProvenanceActivityID > 0 {
		req.ActivityID = req.ProvenanceActivityID
	}
	factType := strings.ToLower(strings.TrimSpace(req.FactType))
	switch factType {
	case "", "observation", "math_model", "dead_end", "hypothesis", "milestone":
	default:
		writeErr(w, http.StatusBadRequest, "invalid fact_type (expected observation|math_model|dead_end|hypothesis|milestone)")
		return
	}
	var structuredVal any
	if trimmed := bytes.TrimSpace(req.Structured); len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &structuredVal); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid structured json: "+err.Error())
			return
		}
	}
	var scopeVal any
	if trimmed := bytes.TrimSpace(req.Scope); len(trimmed) > 0 && string(trimmed) != "null" {
		if err := json.Unmarshal(trimmed, &scopeVal); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid scope json: "+err.Error())
			return
		}
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		writeErr(w, http.StatusBadRequest, "summary is required")
		return
	}
	if req.IntentID > 0 {
		n, err := t.Store.GetNode(req.IntentID)
		if err != nil || n == nil || n.Kind != db.KindIntent {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("intent_id %d is not an intent of this task", req.IntentID))
			return
		}
	}

	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "tool_output"
	}
	switch source {
	case "tool_output", "operator_input", "inference", "target_response":
	default:
		writeErr(w, http.StatusBadRequest, "invalid source (expected tool_output|operator_input|inference|target_response)")
		return
	}
	confidence := strings.ToLower(strings.TrimSpace(req.Confidence))
	if confidence == "" {
		if source == "inference" {
			confidence = "inferred"
		} else {
			confidence = "observed"
		}
	}

	// Enforce server-side provenance: an observed tool_output fact MUST tie back to a real
	// tool_result activity of this task, and explicitly distinguishes backend-executed runs
	// (provenance="verified_activity", execution_origin="backend_executed") from caller-reported
	// external worker runs (provenance="external_reported_activity", execution_origin="external_reported").
	provenance := "unverified"
	execOrigin := ""
	activityIsError := false
	var provActivity int64
	provNote := ""

	classifyLinkedAct := func(a db.Activity) {
		provActivity = a.ID
		execOrigin = activityExecutionOrigin(a)
		activityIsError = a.IsError
		if execOrigin == re.ExecOriginBackend {
			provenance = "verified_activity"
		} else {
			provenance = "external_reported_activity"
			provNote = fmt.Sprintf("activity %d was submitted via external-brain API (self-reported, not executed by REartex backend); run via POST /api/tasks/{id}/re/solve for backend-verified execution", a.ID)
		}
		if a.IsError {
			errNote := fmt.Sprintf("linked activity %d reported an error/timeout (is_error=true): usable as evidence of the failure itself, not as checker acceptance", a.ID)
			if provNote != "" {
				provNote += "; " + errNote
			} else {
				provNote = errNote
			}
		}
	}

	switch source {
	case "operator_input":
		provenance = "operator"
		execOrigin = re.ExecOriginOperator
	case "inference":
		provenance = "inference"
		if confidence == "observed" {
			confidence = "inferred"
		}
	case "tool_output", "target_response":
		if req.ActivityID > 0 {
			if acts, err := t.Store.ActivityByIDs([]int64{req.ActivityID}); err == nil && len(acts) > 0 {
				a := acts[0]
				if a.Kind == "tool_result" || a.Tool != "" {
					classifyLinkedAct(a)
				} else {
					provNote = fmt.Sprintf("activity %d has kind=%q (not a tool_result); downgraded to inferred", a.ID, a.Kind)
				}
			} else {
				provNote = fmt.Sprintf("activity_id %d not found in this task; downgraded to inferred", req.ActivityID)
			}
		} else if req.IntentID > 0 && strings.TrimSpace(req.Evidence) != "" {
			var lines []string
			for _, ln := range strings.Split(req.Evidence, "\n") {
				if trimmed := strings.TrimSpace(ln); len(trimmed) >= 6 {
					lines = append(lines, trimmed)
				}
			}
			if len(lines) > 0 {
				if aid, _, matched, err := t.Store.ActivityContainingEvidence(req.IntentID, lines); err == nil && matched && aid > 0 {
					if acts, aErr := t.Store.ActivityByIDs([]int64{aid}); aErr == nil && len(acts) > 0 {
						classifyLinkedAct(acts[0])
					} else {
						provenance = "verified_activity"
						execOrigin = re.ExecOriginBackend
						provActivity = aid
					}
				}
			}
		}
		if provenance == "unverified" {
			source = "inference"
			if confidence == "observed" {
				confidence = "inferred"
			}
			if provNote == "" {
				provNote = "evidence not linked to a recorded tool_result activity (pass activity_id from /re/solve or /analyze, or quote recorded tool output)"
			}
		}
	}

	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	payload := map[string]any{
		"summary":    summary,
		"source":     source,
		"confidence": confidence,
		"provenance": provenance,
	}
	if factType != "" {
		payload["fact_type"] = factType
	}
	if execOrigin != "" {
		payload["execution_origin"] = execOrigin
	}
	if activityIsError {
		payload["activity_is_error"] = true
	}
	if strings.TrimSpace(req.Detail) != "" {
		payload["detail"] = strings.TrimSpace(req.Detail)
	}
	if strings.TrimSpace(req.Evidence) != "" {
		payload["evidence"] = strings.TrimSpace(req.Evidence)
	}
	if structuredVal != nil {
		payload["structured"] = structuredVal
	}
	if scopeVal != nil {
		payload["scope"] = scopeVal
	}
	if strings.TrimSpace(req.ModelRef) != "" {
		payload["model_ref"] = strings.TrimSpace(req.ModelRef)
	}
	if provActivity > 0 {
		payload["provenance_activity_id"] = provActivity
	}
	if provNote != "" {
		payload["provenance_note"] = provNote
	}

	id, err := t.Store.AddNode(db.KindFact, payload, 5, "confirmed", worker, req.AssetIDs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.IntentID > 0 {
		_ = t.Store.Link(req.IntentID, db.RelYields, id)
		_ = t.Store.TouchIntentHeartbeat(req.IntentID)
	}

	var nodeRef *int64
	if req.IntentID > 0 {
		v := req.IntentID
		nodeRef = &v
	}
	s.emitTaskActivity(t, db.Activity{
		NodeID:  nodeRef,
		Worker:  worker,
		Kind:    "text",
		Summary: fmt.Sprintf("Fact #%d [%s/%s]: %s", id, confidence, provenance, summary),
		Detail:  strings.TrimSpace(req.Evidence),
	})

	node, _ := t.Store.GetNode(id)
	var warning string
	if factType == "math_model" && structuredVal == nil {
		warning = "math_model recorded without machine-readable structured JSON (pass 'structured' or --structured-file so successors can reuse exact parameters/vectors without re-parsing prose)"
	} else if factType == "dead_end" && scopeVal == nil {
		warning = "dead_end recorded without machine-readable scope JSON (pass 'scope' or --scope-file with exact tested bounds/variants so successors do not repeat or over-generalize exclusions)"
	}
	factResp := map[string]any{
		"id":               id,
		"evidence_ref":     fmt.Sprintf("fact:%d", id),
		"node":             node,
		"fact_type":        factType,
		"provenance":       provenance,
		"execution_origin": execOrigin,
		"confidence":       confidence,
		"note":             provNote,
	}
	if warning != "" {
		factResp["warning"] = warning
	}
	writeJSON(w, http.StatusCreated, factResp)
}

func (s *Server) brainRecordFinding(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}

	type inlineBinding struct {
		ArtifactID int64          `json:"artifact_id"`
		Role       string         `json:"role"`
		SymbolName string         `json:"symbol_name"`
		VA         flexAddrString `json:"va"`
		RVA        flexAddrString `json:"rva"`
		FileOffset flexAddrString `json:"file_offset"`
		ByteLen    int            `json:"byte_len"`
		Excerpt    string         `json:"excerpt"`
		Provider   string         `json:"provider"`
		Note       string         `json:"note"`
	}
	var req struct {
		IntentID            int64           `json:"intent_id"`
		VulnClass           string          `json:"vulnclass"`
		Name                string          `json:"name"`
		Severity            string          `json:"severity"` // critical | high | medium | low | info
		Summary             string          `json:"summary"`
		Evidence            string          `json:"evidence"`
		EvidencePoC         string          `json:"evidence_poc"`
		Counterevidence     string          `json:"counterevidence"`
		ConfidenceRationale string          `json:"confidence_rationale"`
		AssetIDs            []int64         `json:"asset_ids"`
		Worker              string          `json:"worker"`
		ArtifactBindings    []inlineBinding `json:"artifact_bindings"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	vulnClass := strings.TrimSpace(req.VulnClass)
	summary := strings.TrimSpace(req.Summary)
	if summary == "" || vulnClass == "" {
		writeErr(w, http.StatusBadRequest, "vulnclass and summary are required")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = summary
	}
	if len(name) < 4 || len(summary) < 8 {
		writeErr(w, http.StatusBadRequest, "finding name (>=4 chars) and summary (>=8 chars) must be descriptive (test probes rejected)")
		return
	}
	evidence := strings.TrimSpace(req.Evidence)
	if evidence == "" {
		evidence = strings.TrimSpace(req.EvidencePoC)
	}
	sev := strings.ToLower(strings.TrimSpace(req.Severity))
	if sev == "" {
		sev = "high"
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}

	// Pre-validate and normalize inline artifact_bindings BEFORE creating any Finding row
	// so invalid coordinates never leave orphaned/broken findings behind.
	var preparedBindings []re.FindingArtifactBinding
	var bindingWarnings []string
	for idx, ab := range req.ArtifactBindings {
		if ab.ArtifactID <= 0 {
			bindingWarnings = append(bindingWarnings, fmt.Sprintf("binding[%d]: artifact_id must be > 0", idx))
			continue
		}
		if _, _, aErr := pg.GetTaskArtifact(taskID, ab.ArtifactID); aErr != nil {
			bindingWarnings = append(bindingWarnings, fmt.Sprintf("binding[%d]: artifact %d not attached to task %d", idx, ab.ArtifactID, taskID))
			continue
		}
		rawRole := strings.TrimSpace(ab.Role)
		role := strings.ToLower(rawRole)
		note := strings.TrimSpace(ab.Note)
		switch role {
		case "", "proof", "supporting", "unpatched_baseline", "patched_target":
			if role == "" {
				role = "proof"
			}
		default:
			// Preserve caller's semantic role description in note and normalize role to "proof"
			if note == "" {
				note = rawRole
			} else if !strings.Contains(strings.ToLower(note), role) {
				note = rawRole + ": " + note
			}
			role = "proof"
		}
		b := re.FindingArtifactBinding{
			ArtifactID: ab.ArtifactID,
			Role:       role,
			SymbolName: strings.TrimSpace(ab.SymbolName),
			ByteLen:    ab.ByteLen,
			Excerpt:    ab.Excerpt,
			Provider:   strings.TrimSpace(ab.Provider),
			Note:       note,
			Position:   idx,
		}
		if vaStr := strings.TrimSpace(string(ab.VA)); vaStr != "" {
			if _, v, pErr := re.ParseAddressString(vaStr); pErr == nil {
				b.VA = &v
			}
		}
		if rvaStr := strings.TrimSpace(string(ab.RVA)); rvaStr != "" {
			if _, v, pErr := re.ParseAddressString(rvaStr); pErr == nil {
				b.RVA = &v
			}
		}
		if offStr := strings.TrimSpace(string(ab.FileOffset)); offStr != "" {
			if _, v, pErr := re.ParseAddressString(offStr); pErr == nil {
				b.FileOffset = &v
			}
		}
		if b.VA == nil && b.RVA == nil && b.FileOffset == nil && b.SymbolName == "" {
			bindingWarnings = append(bindingWarnings, fmt.Sprintf("binding[%d]: requires at least one coordinate (va, rva, file_offset, or symbol_name)", idx))
			continue
		}
		preparedBindings = append(preparedBindings, b)
	}
	if len(req.ArtifactBindings) > 0 && len(preparedBindings) == 0 {
		writeErr(w, http.StatusBadRequest, "no valid artifact_bindings: "+strings.Join(bindingWarnings, "; "))
		return
	}

	// Deduplicate: if this task already has a finding with the exact same (vulnclass, name),
	// reuse it and attach any new bindings rather than creating duplicate orphan rows.
	var findingID, findingNodeID int64
	deduped := false
	_ = pg.QueryRow(`
SELECT id, COALESCE(node_id, 0) FROM findings
WHERE task_id = $1 AND lower(vulnclass) = lower($2) AND lower(name) = lower($3)
ORDER BY id DESC LIMIT 1`, taskID, vulnClass, name).Scan(&findingID, &findingNodeID)
	if findingID > 0 && findingNodeID > 0 {
		deduped = true
	} else {
		recorded, err := t.Store.RecordFinding(r.Context(), db.RecordFindingInput{
			TaskID:              taskID,
			ExplorationID:       t.Store.ID(),
			IntentID:            req.IntentID,
			VulnClass:           vulnClass,
			Name:                name,
			Severity:            sev,
			Summary:             summary,
			Evidence:            evidence,
			Worker:              worker,
			AssetIDs:            req.AssetIDs,
			Counterevidence:     strings.TrimSpace(req.Counterevidence),
			ConfidenceRationale: strings.TrimSpace(req.ConfidenceRationale),
		})
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		findingID = recorded.FindingID
		findingNodeID = recorded.NodeID
	}

	bindings := make([]re.FindingArtifactBinding, 0, len(preparedBindings))
	for _, b := range preparedBindings {
		b.FindingID = findingID
		if saved, bErr := pg.BindFindingArtifact(taskID, b); bErr == nil && saved != nil {
			bindings = append(bindings, *saved)
		} else if bErr != nil {
			bindingWarnings = append(bindingWarnings, bErr.Error())
		}
	}

	var nodeRef *int64
	if req.IntentID > 0 {
		v := req.IntentID
		nodeRef = &v
		_ = t.Store.TouchIntentHeartbeat(req.IntentID)
	}
	if !deduped {
		s.emitTaskActivity(t, db.Activity{
			NodeID:  nodeRef,
			Worker:  worker,
			Kind:    "text",
			Summary: fmt.Sprintf("Finding #%d (node #%d, %s): %s", findingID, findingNodeID, sev, name),
			Detail:  evidence,
		})
	}

	resp := map[string]any{
		"finding_id":        findingID,
		"finding_node_id":   findingNodeID,
		"evidence_ref":      fmt.Sprintf("finding:%d", findingID),
		"artifact_bindings": bindings,
		"deduplicated":      deduped,
	}
	if len(bindingWarnings) > 0 {
		resp["binding_warnings"] = bindingWarnings
	}
	statusCode := http.StatusCreated
	if deduped {
		statusCode = http.StatusOK
	}
	writeJSON(w, statusCode, resp)
}

func (s *Server) brainProveGoal(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok || t.Store == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	gid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("gid")), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid goal id")
		return
	}
	var req struct {
		EvidenceID int64  `json:"evidence_id"`
		Reason     string `json:"reason"`
		Worker     string `json:"worker"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if req.EvidenceID <= 0 {
		writeErr(w, http.StatusBadRequest, "evidence_id is required")
		return
	}

	goalNode, err := t.Store.GetNode(gid)
	if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
		writeErr(w, http.StatusNotFound, "goal node not found in this task")
		return
	}
	evNode, err := t.Store.GetNode(req.EvidenceID)
	if err != nil || evNode == nil || (evNode.Kind != db.KindFact && evNode.Kind != db.KindFinding) {
		writeErr(w, http.StatusBadRequest, "evidence_id must be a fact or finding node of this task")
		return
	}

	// Enforce the exact same provenance rules as internal ToolSet.proveGoal()
	if evNode.Kind == db.KindFact {
		var fp map[string]any
		_ = json.Unmarshal(evNode.Payload, &fp)
		if prov, _ := fp["provenance"].(string); prov == "unverified" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("prove_goal refused: fact %d is unverified; tie it to a recorded tool_result activity first", req.EvidenceID))
			return
		}
		conf, _ := fp["confidence"].(string)
		if !strings.EqualFold(strings.TrimSpace(conf), "observed") {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("prove_goal refused: fact %d has confidence %q (requires \"observed\")", req.EvidenceID, conf))
			return
		}
		src, _ := fp["source"].(string)
		if strings.EqualFold(src, "inference") || strings.EqualFold(src, "target_response") {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("prove_goal refused: fact %d has source %q (requires tool_output or operator_input)", req.EvidenceID, src))
			return
		}
		if re.NormalizeDomain(t.Domain) == re.DomainRE {
			var gp struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(goalNode.Payload, &gp)
			var actTool, actDetail string
			factRaw := evNode.Payload
			if aidf, ok := fp["provenance_activity_id"].(float64); ok && int64(aidf) > 0 {
				if acts, aErr := t.Store.ActivityByIDs([]int64{int64(aidf)}); aErr == nil && len(acts) > 0 {
					actTool = acts[0].Tool
					actDetail = acts[0].Detail
					// Reconcile legacy facts (written before execution_origin / activity_is_error stamping)
					// against the actual backing activity row using the unified provenance rule.
					patched := false
					if acts[0].IsError {
						fp["activity_is_error"] = true
						patched = true
					}
					if activityExecutionOrigin(acts[0]) == re.ExecOriginExternal {
						fp["execution_origin"] = re.ExecOriginExternal
						patched = true
					}
					if patched {
						if b, mErr := json.Marshal(fp); mErr == nil {
							factRaw = b
						}
					}
				}
			}
			if vErr := re.ValidateREFactForGoal(gp.Text, t.REProfile, factRaw, actTool, actDetail, req.Reason); vErr != nil {
				writeErr(w, http.StatusBadRequest, "prove_goal refused: "+vErr.Error())
				return
			}
		}
	} else if evNode.Kind == db.KindFinding {
		if re.NormalizeDomain(t.Domain) == re.DomainRE {
			check, cErr := t.Store.VerifyREFindingProofForNode(r.Context(), taskID, evNode.ID)
			if cErr != nil {
				writeErr(w, http.StatusInternalServerError, "proof check failed: "+cErr.Error())
				return
			}
			if !check.Proven {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("prove_goal refused: RE finding node %d has no verified artifact binding (%s)", evNode.ID, check.Reason))
				return
			}
		}
	}

	allMet, totalGoals, err := t.Store.ProveGoalAtomic(req.EvidenceID, gid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = fmt.Sprintf("Goal #%d proven by evidence node #%d", gid, req.EvidenceID)
	}
	s.emitTaskActivity(t, db.Activity{
		NodeID:  &gid,
		Worker:  worker,
		Kind:    "result",
		Summary: fmt.Sprintf("Goal #%d marked MET (evidence #%d): %s", gid, req.EvidenceID, reason),
		Detail:  reason,
	})

	taskDone := false
	if allMet && totalGoals > 0 {
		t.clearExternalBrainActive()
		if err := s.m.SetTaskStatus(t.ID, "done"); err == nil {
			taskDone = true
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"goal_id":       gid,
		"evidence_id":   req.EvidenceID,
		"all_goals_met": allMet,
		"total_goals":   totalGoals,
		"task_done":     taskDone,
	})
}

func (s *Server) reRunPythonSolve(w http.ResponseWriter, r *http.Request) {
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
		Script         string `json:"script"`
		Code           string `json:"code"`    // optional alias for script
		Runtime        string `json:"runtime"` // optional: "python" (default) | "sage" | "wsl_python"
		ArtifactID     int64  `json:"artifact_id"`
		IntentID       int64  `json:"intent_id"`
		TimeoutSeconds int    `json:"timeout_seconds"` // total job timeout (default 600s, max 3600s+)
		WaitSeconds    int    `json:"wait_seconds"`    // sync wait window before auto-promoting to background job (default 30s, max 180s)
		AutoPromote    *bool  `json:"auto_promote"`    // default true: seamlessly promote long-running scripts instead of killing them
		CheckpointKey  string `json:"checkpoint_key"`  // optional persistent ARTEX_CHECKPOINT_DIR key
		Worker         string `json:"worker"`
		Summary        string `json:"summary"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Script) == "" && strings.TrimSpace(req.Code) != "" {
		req.Script = req.Code
	}
	if strings.TrimSpace(req.Script) == "" {
		writeErr(w, http.StatusBadRequest, "script is required")
		return
	}

	arts, err := pg.ListTaskArtifacts(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	blobMap := make(map[string]string, len(arts))
	exposedArtIDs := make([]int64, 0, len(arts))
	var primaryPath string
	var primaryArtID int64
	for _, a := range arts {
		if bp, bErr := blobs.BlobPath(a.SHA256); bErr == nil {
			blobMap[strconv.FormatInt(a.ID, 10)] = bp
			exposedArtIDs = append(exposedArtIDs, a.ID)
			if (req.ArtifactID > 0 && a.ID == req.ArtifactID) || (req.ArtifactID <= 0 && primaryPath == "") {
				primaryPath = bp
				primaryArtID = a.ID
			}
		}
	}
	if req.ArtifactID > 0 && primaryPath == "" {
		writeErr(w, http.StatusNotFound, "artifact_id is not attached to this task")
		return
	}

	baseMetaMap := map[string]any{}
	if primaryArtID > 0 {
		baseMetaMap["artifact_id"] = primaryArtID
	}
	if len(exposedArtIDs) > 0 {
		baseMetaMap["artifact_ids"] = exposedArtIDs
	}
	baseMetaRaw, _ := json.Marshal(baseMetaMap)

	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	var nodeRef *int64
	if req.IntentID > 0 {
		v := req.IntentID
		nodeRef = &v
		_ = t.Store.TouchIntentHeartbeat(req.IntentID)
	}
	callSummary := strings.TrimSpace(req.Summary)
	if callSummary == "" {
		callSummary = "re_python_solve"
	}

	autoPromote := true
	if req.AutoPromote != nil {
		autoPromote = *req.AutoPromote
	}
	timeout := re.DefaultSolverJobTimeout
	if req.TimeoutSeconds > 0 {
		timeout = time.Duration(req.TimeoutSeconds) * time.Second
	}
	if !autoPromote && timeout > 180*time.Second {
		timeout = 180 * time.Second
	}

	waitDur := 30 * time.Second
	if req.WaitSeconds > 0 {
		waitDur = time.Duration(req.WaitSeconds) * time.Second
		if waitDur > 180*time.Second {
			waitDur = 180 * time.Second
		}
	} else if !autoPromote || (req.TimeoutSeconds > 0 && timeout <= 30*time.Second) {
		waitDur = timeout + 2*time.Second
	}

	startAct := s.emitTaskActivity(t, db.Activity{
		NodeID:   nodeRef,
		Worker:   worker,
		Kind:     "tool_use",
		Tool:     "re_python_solve",
		Summary:  callSummary,
		Detail:   req.Script,
		Metadata: baseMetaRaw,
	})

	var savedMu sync.Mutex
	var childArts []*re.Artifact
	onComplete := func(job *re.SolverJob, extracted []re.ExtractedArtifactFile) ([]int64, int64) {
		extractedIDs := make([]int64, 0, len(extracted))
		stageLinks := make([]map[string]int64, 0, len(extracted))
		localArts := make([]*re.Artifact, 0, len(extracted))
		for _, ex := range extracted {
			if len(ex.Data) == 0 {
				continue
			}
			if _, _, pErr := blobs.Put(bytes.NewReader(ex.Data)); pErr != nil {
				continue
			}
			if insp, iErr := re.InspectBytes(ex.Data, ex.Filename); iErr == nil {
				if saved, sErr := pg.UpsertREArtifactWithParent(insp, taskID, "extracted", "re_python_solve", nil, primaryArtID); sErr == nil && saved != nil {
					extractedIDs = append(extractedIDs, saved.ID)
					if primaryArtID > 0 && saved.ID != primaryArtID {
						stageLinks = append(stageLinks, map[string]int64{
							"from_artifact_id": primaryArtID,
							"to_artifact_id":   saved.ID,
						})
					}
					localArts = append(localArts, saved)
				}
			}
		}
		savedMu.Lock()
		childArts = localArts
		savedMu.Unlock()

		exitCode := -1
		if job.ExitCode != nil {
			exitCode = *job.ExitCode
		}
		resMetaMap := map[string]any{
			"observation":      "tool_output",
			"execution_origin": re.ExecOriginBackend,
			"job_id":           job.ID,
			"job_status":       job.Status,
			"checkpoint_key":   job.CheckpointKey,
			"elapsed_seconds":  job.ElapsedSeconds,
			"exit_code":        exitCode,
		}
		if primaryArtID > 0 {
			resMetaMap["artifact_id"] = primaryArtID
		}
		if len(exposedArtIDs) > 0 {
			resMetaMap["artifact_ids"] = exposedArtIDs
		}
		if len(extractedIDs) > 0 {
			resMetaMap["extracted_artifact_ids"] = extractedIDs
		}
		if len(stageLinks) > 0 {
			resMetaMap["stage_links"] = stageLinks
		}
		resMetaRaw, _ := json.Marshal(resMetaMap)

		var detailBuf strings.Builder
		fmt.Fprintf(&detailBuf, "job_id=%s status=%s exit_code=%d elapsed=%.1fs\n", job.ID, job.Status, exitCode, job.ElapsedSeconds)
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
		firstLine := strings.TrimSpace(job.StdoutTail)
		if nl := strings.IndexByte(firstLine, '\n'); nl >= 0 {
			firstLine = firstLine[:nl]
		}
		if firstLine == "" {
			if job.Error != "" {
				firstLine = "re_python_solve: " + job.Error
			} else {
				firstLine = fmt.Sprintf("re_python_solve exit_code=%d", exitCode)
			}
		}
		resAct := s.emitTaskActivity(t, db.Activity{
			NodeID:    nodeRef,
			Worker:    worker,
			Kind:      "tool_result",
			Tool:      "re_python_solve",
			ToolUseID: newServerToolUseID("pysolve"),
			IsError:   job.Status != re.SolverJobStatusCompleted,
			Summary:   truncateText(firstLine, 220),
			Detail:    detailBuf.String(),
			Metadata:  resMetaRaw,
		})
		if req.IntentID > 0 {
			_ = t.Store.TouchIntentHeartbeat(req.IntentID)
		}
		return extractedIDs, resAct.ID
	}

	mgr := s.reSolverJobs()
	job, err := mgr.Start(re.StartSolverJobRequest{
		TaskID:            taskID,
		IntentID:          req.IntentID,
		PrimaryArtifactID: primaryArtID,
		Worker:            worker,
		Label:             callSummary,
		Runtime:           req.Runtime,
		Script:            req.Script,
		PrimaryBlob:       primaryPath,
		ArtifactBlobs:     blobMap,
		Timeout:           timeout,
		NetworkPolicy:     t.REProfile.Normalized().NetworkPolicy,
		CheckpointKey:     req.CheckpointKey,
		StartActivityID:   startAct.ID,
	}, onComplete)
	if err != nil {
		if errors.Is(err, re.ErrCheckpointLocked) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		errAct := s.emitTaskActivity(t, db.Activity{
			NodeID:    nodeRef,
			Worker:    worker,
			Kind:      "tool_result",
			Tool:      "re_python_solve",
			ToolUseID: newServerToolUseID("pysolve"),
			IsError:   true,
			Summary:   "re_python_solve error: " + err.Error(),
			Detail:    err.Error(),
			Metadata:  stampExecutionOrigin(baseMetaRaw, re.ExecOriginBackend),
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"id":               errAct.ID,
			"error":            err.Error(),
			"activity_id":      errAct.ID,
			"execution_origin": re.ExecOriginBackend,
		})
		return
	}
	mgr.SetStartActivityID(taskID, job.ID, startAct.ID)

	waitCtx, waitCancel := context.WithTimeout(r.Context(), waitDur)
	defer waitCancel()
	doneJob, waitErr := mgr.Wait(waitCtx, taskID, job.ID)
	if waitErr != nil {
		if !autoPromote {
			cancelledJob, _ := mgr.Cancel(taskID, job.ID)
			actID := startAct.ID
			errMsg := fmt.Sprintf("python solver timed out after %s: %v", timeout, context.DeadlineExceeded)
			if cancelledJob != nil && cancelledJob.ResultActivityID > 0 {
				actID = cancelledJob.ResultActivityID
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"id":               actID,
				"activity_id":      actID,
				"job_id":           job.ID,
				"error":            errMsg,
				"execution_origin": re.ExecOriginBackend,
			})
			return
		}
		// Auto-promote: keep the process running cleanly in the background with its checkpoint intact!
		snap, _ := mgr.Get(taskID, job.ID)
		if snap == nil {
			snap = job
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"promoted":         true,
			"status":           snap.Status,
			"job_id":           snap.ID,
			"id":               startAct.ID,
			"activity_id":      startAct.ID,
			"execution_origin": re.ExecOriginBackend,
			"runtime":          snap.Runtime,
			"checkpoint_key":   snap.CheckpointKey,
			"checkpoint_dir":   snap.CheckpointDir,
			"elapsed_seconds":  snap.ElapsedSeconds,
			"stdout":           snap.StdoutTail,
			"stderr":           snap.StderrTail,
			"isolation":        snap.Isolation,
			"job":              snap,
			"next_action":      fmt.Sprintf("Script exceeded %ds wait window and was auto-promoted to background job %s (NOT killed; timeout=%ds). Poll GET /api/tasks/%d/re/solve/jobs/%s for live progress/result, or POST .../cancel to stop.", int(waitDur.Seconds()), snap.ID, snap.TimeoutSeconds, taskID, snap.ID),
		})
		return
	}

	if doneJob.Status == re.SolverJobStatusTimedOut || doneJob.Status == re.SolverJobStatusCancelled {
		actID := doneJob.ResultActivityID
		if actID <= 0 {
			actID = startAct.ID
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"id":               actID,
			"activity_id":      actID,
			"job_id":           doneJob.ID,
			"status":           doneJob.Status,
			"checkpoint_key":   doneJob.CheckpointKey,
			"checkpoint_dir":   doneJob.CheckpointDir,
			"error":            doneJob.Error,
			"stdout":           doneJob.StdoutTail,
			"stderr":           doneJob.StderrTail,
			"execution_origin": re.ExecOriginBackend,
		})
		return
	}

	savedMu.Lock()
	outArts := childArts
	savedMu.Unlock()
	if outArts == nil {
		outArts = []*re.Artifact{}
	}
	exitCode := 0
	if doneJob.ExitCode != nil {
		exitCode = *doneJob.ExitCode
	}
	actID := doneJob.ResultActivityID
	if actID <= 0 {
		actID = startAct.ID
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":                  actID,
		"activity_id":         actID,
		"job_id":              doneJob.ID,
		"status":              doneJob.Status,
		"promoted":            false,
		"elapsed_seconds":     doneJob.ElapsedSeconds,
		"execution_origin":    re.ExecOriginBackend,
		"runtime":             doneJob.Runtime,
		"checkpoint_key":      doneJob.CheckpointKey,
		"checkpoint_dir":      doneJob.CheckpointDir,
		"exit_code":           exitCode,
		"stdout":              doneJob.StdoutTail,
		"stderr":              doneJob.StderrTail,
		"truncated":           doneJob.Truncated,
		"extracted_artifacts": outArts,
		"isolation":           doneJob.Isolation,
	})
}

func truncateText(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}
