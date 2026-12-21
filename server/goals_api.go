package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Human CRUD endpoints for the overview "Goal Management" card. They write the same goal nodes
// as the agent-side set_goals tool, but the entry point here is a human editing in the UI;
// add/edit reuse the "revive task" logic (admitTask resume: terminal→running, lift the pause,
// queue when needed), delete does not revive (product decision). Each handler uses beginTaskOperation/decInflight to avoid racing task deletion (matching intent CRUD).

// listGoals returns all goals of this task (text/vulnclass/state split out) for the goal-management card to render.
func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"goals": goalDTOs(goals)})
}

func keepPausedRequested(r *http.Request, bodyFlag bool) bool {
	if bodyFlag {
		return true
	}
	for _, key := range []string{"keep_paused", "no_revive"} {
		v := strings.TrimSpace(r.URL.Query().Get(key))
		if v == "1" || strings.EqualFold(v, "true") {
			return true
		}
	}
	return false
}

// Keep the goal fields at the top level for existing clients. Admission is a
// separate outcome. A failed follow-up must never invite a second INSERT.
type goalWriteResult struct {
	GoalDTO
	Saved           bool   `json:"saved"`
	ReadbackFailed  bool   `json:"readback_failed,omitempty"`
	ResumeRequested bool   `json:"resume_requested"`
	ResumeStatus    string `json:"resume_status"`
	ResumeReason    string `json:"resume_reason,omitempty"`
}

func (s *Server) finishGoalWrite(t *Task, id int64, text, class string, keepPaused bool, notify func()) goalWriteResult {
	result := goalWriteResult{Saved: true, ResumeRequested: !keepPaused, ResumeStatus: "not_requested"}
	if !keepPaused {
		notify()
		queued, err := s.reviveTask(t)
		switch {
		case err != nil:
			result.ResumeStatus = "failed"
			result.ResumeReason = "admission_failed"
			if errors.Is(err, errTaskAdmissionChanged) {
				result.ResumeReason = "task_state_changed"
			}
		case queued:
			result.ResumeStatus = "queued"
			result.ResumeReason = "waiting_for_admission"
		default:
			// Admission does not guarantee that a worker has started processing.
			result.ResumeStatus = "admitted"
		}
	}
	if node, err := t.Store.GetNode(id); err == nil && node != nil {
		result.GoalDTO = goalDTO(node)
	} else {
		result.ReadbackFailed = true
		result.GoalDTO = GoalDTO{ID: i64s(id), Text: text, VulnClass: strings.TrimSpace(class)}
	}
	return result
}

// addGoal manually adds one goal: persist it (under the task root's spawns edge) → record
// a "goal added" trigger to wake the planner → revive the task unless keep_paused/no_revive
// is explicitly requested (e.g. external-only benchmark orchestration on a paused task).
func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot add goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text       string `json:"text"`
		VulnClass  string `json:"vulnclass"`
		KeepPaused bool   `json:"keep_paused"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Goal text cannot be empty")
		return
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(body.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id) // goal descends from the task root (origin fact)
	}
	result := s.finishGoalWrite(t, id, text, body.VulnClass, keepPausedRequested(r, body.KeepPaused), func() { t.NotifyGoal([]string{text}) })
	writeJSON(w, http.StatusOK, result)
}

// editGoal manually edits a goal's text (and vulnclass): update the store → record a "user
// changed the goal from old to new" trigger to wake the planner → revive the task so it adjusts direction.
func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot edit goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	var body struct {
		Text       string `json:"text"`
		VulnClass  string `json:"vulnclass"`
		KeepPaused bool   `json:"keep_paused"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "Goal text cannot be empty")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	oldText := goalDTO(node).Text
	if err := t.Store.UpdateGoalPayload(gid, text, strings.TrimSpace(body.VulnClass)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	result := s.finishGoalWrite(t, gid, text, body.VulnClass, keepPausedRequested(r, body.KeepPaused), func() { t.NotifyGoalEdited(oldText, text) })
	writeJSON(w, http.StatusOK, result)
}

// deleteGoal manually deletes one goal (hard delete, cascades edges/anchors): delete from
// the store → record a "user deleted goal X" trigger to wake the planner to re-judge the remaining goals. Per product decision, deleting does [not] revive the task.
func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "Task is being deleted; cannot delete goal")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "goal not found")
		return
	}
	text := goalDTO(node).Text
	if err := t.Store.DeleteGoal(gid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalDeleted(text) // record a "human deleted the goal: …" trigger and wake the planner (task not revived)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
