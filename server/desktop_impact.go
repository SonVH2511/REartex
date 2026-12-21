package server

import (
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

// DesktopExitImpact summarizes live backend workloads that would be interrupted
// if the local REartex service shuts down. Counts are only reported when
// measurable; idle HTTP/browser tabs cannot be enumerated reliably and are
// flagged explicitly via web_tabs_measurable=false.
type DesktopExitImpact struct {
	TaskMetricsAvailable bool `json:"task_metrics_available"`
	RunningTasks         int  `json:"running_tasks"`
	RunningSolverJobs    int  `json:"running_solver_jobs"`
	ActiveChatRuns       int  `json:"active_chat_runs"`
	ActiveStreams        int  `json:"active_streams"`
	WebTabsMeasurable    bool `json:"web_tabs_measurable"`
}

func (s *Server) computeDesktopExitImpact() DesktopExitImpact {
	impact := DesktopExitImpact{
		ActiveStreams:     int(s.activeStreams.Load()),
		WebTabsMeasurable: false,
	}

	s.chatMu.Lock()
	for _, busy := range s.chatBusy {
		if busy {
			impact.ActiveChatRuns++
		}
	}
	s.chatMu.Unlock()

	if s.m != nil {
		if blobs := s.m.REBlobs(); blobs != nil {
			if mgr := re.SolverJobManagerForBlobStore(blobs); mgr != nil {
				impact.RunningSolverJobs = mgr.RunningCount()
			}
		}
		var metrics map[int64]db.TaskListMetrics
		if pg := s.m.PG(); pg != nil {
			var err error
			metrics, err = pg.TaskListMetricsAll()
			impact.TaskMetricsAvailable = err == nil
		}
		for _, t := range s.m.List() {
			if t == nil {
				continue
			}
			snap := t.lifecycleSnapshot()
			if snap.Status == "done" || snap.Status == "failed" || snap.Status == "timeout" {
				continue
			}
			activeLLM := s.engine != nil && s.engine.ActiveLLMCalls(t.ID) > 0
			metric, found := metrics[t.ExpID]
			if !found {
				impact.TaskMetricsAvailable = false
			}
			inFlight := metric.RunningIntents > 0
			if activeLLM || inFlight {
				impact.RunningTasks++
			}
		}
	}

	return impact
}

func (s *Server) desktopExitImpact(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.computeDesktopExitImpact())
}
