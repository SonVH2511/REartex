package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata (and optional RE profile / network_policy).
// It intentionally does not touch lifecycle state, scheduling, or immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	curTask, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string     `json:"name"`
		Pinned        *bool       `json:"pinned"`
		PlanQuietMode *bool       `json:"plan_quiet_mode"`
		TargetGate    *bool       `json:"target_gate"`
		NetworkPolicy *string     `json:"network_policy"`
		REProfile     *re.Profile `json:"re_profile"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.NetworkPolicy == nil && request.REProfile == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, network_policy or re_profile must be provided")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	var nextProfile *re.Profile
	if request.REProfile != nil || request.NetworkPolicy != nil {
		prof := curTask.REProfile
		if request.REProfile != nil {
			prof = *request.REProfile
		}
		if request.NetworkPolicy != nil {
			np := strings.ToLower(strings.TrimSpace(*request.NetworkPolicy))
			if np != "offline" && np != "restricted" {
				writeErr(w, http.StatusBadRequest, "network_policy must be 'offline' or 'restricted'")
				return
			}
			prof.NetworkPolicy = np
		}
		norm := prof.Normalized()
		nextProfile = &norm
	}
	task, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{
		Name:          request.Name,
		Pinned:        request.Pinned,
		PlanQuietMode: request.PlanQuietMode,
		TargetGate:    request.TargetGate,
		REProfile:     nextProfile,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}
