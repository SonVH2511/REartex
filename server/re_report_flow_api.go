package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func reportFlowRenderOptions(r *http.Request) re.FlowRenderOptions {
	show := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("show_evidence_badges")))
	return re.FlowRenderOptions{
		HideEvidenceBadges: show != "1" && show != "true" && show != "yes",
	}
}

func (s *Server) reGetReportFlowGraph(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	rec, svg, execFG, err := pg.LoadREReportFlows(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hasExec := execFG != nil && len(execFG.Stages) > 0
	curExecHash := ""
	var execTopo *re.FlowTopologyDiagnostics
	if hasExec {
		if rec != nil {
			curExecHash = rec.CurrentExecutionHash
		} else {
			curExecHash = re.ComputeFlowGraphHash(*execFG)
		}
		t := re.InspectFlowGraphTopology(*execFG)
		execTopo = &t
	}
	includeSVG := r.URL.Query().Get("include_svg") != "0"
	renderOpts := reportFlowRenderOptions(r)
	var prov *re.FlowProvenanceSummary
	if rec != nil {
		if includeSVG && !re.IsCurrentFlowSVGWithOptions(svg, renderOpts) {
			svg = re.RenderFlowGraphSVGWithOptions(rec.Graph, renderOpts)
		}
		prov, _ = pg.ResolveREFlowProvenance(taskID, &rec.Graph)
	}
	if !includeSVG {
		svg = ""
	}
	resp := map[string]any{
		"report_flow":            rec,
		"svg":                    svg,
		"provenance":             prov,
		"has_execution_flow":     hasExec,
		"current_execution_hash": curExecHash,
		"execution_topology":     execTopo,
		"source_changed":         rec != nil && rec.SourceChanged,
	}
	if rec != nil {
		resp["topology"] = rec.Topology
		resp["source_execution_hash"] = rec.SourceExecutionHash
		resp["seeded_at"] = rec.SeededAt
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) reSaveReportFlowGraph(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	// Extract optional wrapper fields without triggering unknown-key warnings in ParseAndNormalizeFlowGraphJSON.
	var meta struct {
		AcknowledgeSourceChange bool            `json:"acknowledge_source_change"`
		UpdatedBy               string          `json:"updated_by"`
		Graph                   json.RawMessage `json:"graph"`
	}
	_ = json.Unmarshal(rawBody, &meta)
	graphPayload := rawBody
	if len(meta.Graph) > 0 && string(meta.Graph) != "null" {
		graphPayload = meta.Graph
	} else {
		// Strip acknowledge_source_change / updated_by before canonical FlowGraph parse.
		var rawMap map[string]json.RawMessage
		if json.Unmarshal(rawBody, &rawMap) == nil {
			delete(rawMap, "acknowledge_source_change")
			delete(rawMap, "updated_by")
			if cleaned, mErr := json.Marshal(rawMap); mErr == nil {
				graphPayload = cleaned
			}
		}
	}

	fg, parseWarnings, err := re.ParseAndNormalizeFlowGraphJSON(graphPayload)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(fg.Layout) == "" {
		fg.Layout = "auto_branched"
	}
	prov, provWarnings := pg.ResolveREFlowProvenance(taskID, &fg)
	strict := r.URL.Query().Get("strict") == "1" || strings.EqualFold(r.URL.Query().Get("strict"), "true")
	if strict {
		var strictErrs []string
		strictErrs = append(strictErrs, parseWarnings...)
		strictErrs = append(strictErrs, provWarnings...)
		if prov != nil && (len(prov.UnbackedStageIDs) > 0 || len(prov.UnbackedEdgeKeys) > 0) {
			strictErrs = append(strictErrs, fmt.Sprintf("unbacked confirmed stages=%v edges=%v", prov.UnbackedStageIDs, prov.UnbackedEdgeKeys))
		}
		if len(strictErrs) > 0 {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":      "strict report_flow validation failed",
				"code":       "strict_report_flow_validation_failed",
				"warnings":   strictErrs,
				"provenance": prov,
			})
			return
		}
	}

	svg := re.RenderFlowGraphSVGWithOptions(fg, re.FlowRenderOptions{HideEvidenceBadges: true})
	saved, err := pg.SaveREReportFlowGraph(taskID, fg, svg, db.SaveREReportFlowOptions{
		UpdatedBy:             meta.UpdatedBy,
		AcknowledgeSourceHash: meta.AcknowledgeSourceChange,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	allWarnings := append([]string(nil), parseWarnings...)
	allWarnings = append(allWarnings, provWarnings...)
	writeJSON(w, http.StatusOK, map[string]any{
		"report_flow":    saved,
		"svg":            svg,
		"provenance":     prov,
		"topology":       saved.Topology,
		"warnings":       allWarnings,
		"source_changed": saved.SourceChanged,
	})
}

// reSeedReportFlowFromExecution performs an explicit one-way copy from Binary Topology's
// Execution Flow (re_flow_graphs) into the decoupled Report Flow (re_report_flow_graphs),
// recording source_execution_hash and seeded_at. Refuses with 409 if a Report Flow already
// exists unless overwrite=true is explicitly passed, protecting analyst edits.
func (s *Server) reSeedReportFlowFromExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Overwrite bool   `json:"overwrite"`
		UpdatedBy string `json:"updated_by"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req)

	execFG, _, err := pg.GetREFlowGraph(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if execFG == nil || len(execFG.Stages) == 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error": "No Execution Flow exists on this task yet; build or save Execution Flow first before seeding Report Flow.",
			"code":  "execution_flow_missing",
		})
		return
	}

	existing, _, err := pg.GetREReportFlowGraph(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if existing != nil && !req.Overwrite {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":       "Report Flow already exists; pass overwrite=true to explicitly replace current Report Flow edits with Execution Flow.",
			"code":        "report_flow_exists",
			"report_flow": existing,
		})
		return
	}

	seededGraph := re.SeedReportFlowFromExecution(*execFG)
	srcHash := re.ComputeFlowGraphHash(*execFG)
	now := time.Now().UTC()
	svg := re.RenderFlowGraphSVGWithOptions(seededGraph, re.FlowRenderOptions{HideEvidenceBadges: true})
	saved, err := pg.SaveREReportFlowGraph(taskID, seededGraph, svg, db.SaveREReportFlowOptions{
		UpdatedBy:           req.UpdatedBy,
		SourceExecutionHash: &srcHash,
		SeededAt:            &now,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	prov, warnings := pg.ResolveREFlowProvenance(taskID, &saved.Graph)
	writeJSON(w, http.StatusOK, map[string]any{
		"seeded":         true,
		"report_flow":    saved,
		"svg":            svg,
		"provenance":     prov,
		"topology":       saved.Topology,
		"warnings":       warnings,
		"source_changed": saved.SourceChanged,
	})
}

func (s *Server) reRenderReportFlowSVG(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	rec, svg, err := pg.GetREReportFlowGraph(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil || len(rec.Graph.Stages) == 0 {
		writeErr(w, http.StatusNotFound, "no report flow graph saved for this task")
		return
	}
	renderOpts := reportFlowRenderOptions(r)
	if !re.IsCurrentFlowSVGWithOptions(svg, renderOpts) {
		svg = re.RenderFlowGraphSVGWithOptions(rec.Graph, renderOpts)
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="task_%d_report_flow.svg"`, taskID))
	}
	_, _ = w.Write([]byte(svg))
}

func (s *Server) reRenderReportFlowPNG(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	rec, svg, err := pg.GetREReportFlowGraph(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec == nil || len(rec.Graph.Stages) == 0 {
		writeErr(w, http.StatusNotFound, "no report flow graph saved for this task")
		return
	}
	renderOpts := reportFlowRenderOptions(r)
	if !re.IsCurrentFlowSVGWithOptions(svg, renderOpts) {
		svg = re.RenderFlowGraphSVGWithOptions(rec.Graph, renderOpts)
	}
	pngBytes, err := re.RenderFlowSVGToPNG(r.Context(), svg, "")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "render report flow PNG failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="task_%d_report_flow.png"`, taskID))
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(pngBytes)))
	_, _ = w.Write(pngBytes)
}
