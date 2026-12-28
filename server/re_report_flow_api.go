package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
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
		"is_custom_diagram":      rec != nil && rec.IsCustomDiagram,
	}
	if rec != nil {
		resp["topology"] = rec.Topology
		resp["source_execution_hash"] = rec.SourceExecutionHash
		resp["seeded_at"] = rec.SeededAt
	}
	writeJSON(w, http.StatusOK, resp)
}

func reportFlowWriteError(w http.ResponseWriter, pg *db.DB, taskID int64, status int, err error) {
	if errors.Is(err, db.ErrReportFlowConflict) {
		current, _, _ := pg.GetREReportFlowGraph(taskID)
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "code": "report_flow_conflict", "report_flow": current,
		})
		return
	}
	writeErr(w, status, err.Error())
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
	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 6<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	// Extract optional wrapper fields without triggering unknown-key warnings in ParseAndNormalizeFlowGraphJSON.
	var meta struct {
		ExpectedRevision        string          `json:"expected_revision"`
		ExpectedExecutionHash   string          `json:"expected_execution_hash"`
		UpdatedAt               time.Time       `json:"updated_at"`
		AcknowledgeSourceChange bool            `json:"acknowledge_source_change"`
		UpdatedBy               string          `json:"updated_by"`
		CustomSVG               string          `json:"custom_svg"`
		Title                   string          `json:"title"`
		SummaryBar              string          `json:"summary_bar"`
		Graph                   json.RawMessage `json:"graph"`
	}
	if err := json.Unmarshal(rawBody, &meta); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if meta.AcknowledgeSourceChange {
		if meta.ExpectedRevision == "" && !meta.UpdatedAt.IsZero() {
			meta.ExpectedRevision = meta.UpdatedAt.UTC().Format(time.RFC3339Nano)
		}
		saved, svg, err := pg.AcknowledgeREReportFlow(taskID, db.SaveREReportFlowOptions{
			UpdatedBy: meta.UpdatedBy, ExpectedRevision: meta.ExpectedRevision,
			ExpectedExecutionHash: meta.ExpectedExecutionHash,
		})
		if err != nil {
			reportFlowWriteError(w, pg, taskID, http.StatusInternalServerError, err)
			return
		}
		prov, warnings := pg.ResolveREFlowProvenance(taskID, &saved.Graph)
		writeJSON(w, http.StatusOK, map[string]any{
			"report_flow": saved, "svg": svg, "provenance": prov, "warnings": warnings,
			"topology": saved.Topology, "source_changed": saved.SourceChanged, "is_custom_diagram": saved.IsCustomDiagram,
		})
		return
	}
	customSVG := strings.TrimSpace(meta.CustomSVG)
	graphPayload := rawBody
	if len(meta.Graph) > 0 && string(meta.Graph) != "null" {
		graphPayload = meta.Graph
	} else {
		// Strip wrapper metadata fields before canonical FlowGraph parse.
		var rawMap map[string]json.RawMessage
		if json.Unmarshal(rawBody, &rawMap) == nil {
			delete(rawMap, "acknowledge_source_change")
			delete(rawMap, "expected_revision")
			delete(rawMap, "expected_execution_hash")
			delete(rawMap, "updated_by")
			delete(rawMap, "custom_svg")
			if cleaned, mErr := json.Marshal(rawMap); mErr == nil {
				graphPayload = cleaned
			}
		}
	}

	var (
		fg            re.FlowGraph
		parseWarnings []string
		svg           string
	)
	if customSVG != "" {
		sanitized, sErr := re.SanitizeCustomFlowSVG(customSVG)
		if sErr != nil {
			writeErr(w, http.StatusBadRequest, sErr.Error())
			return
		}
		svg = sanitized
		// Allow saving bespoke custom_svg with or without structured stages JSON.
		if parsed, pw, pErr := re.ParseAndNormalizeFlowGraphJSON(graphPayload); pErr == nil {
			fg = parsed
			parseWarnings = pw
		} else {
			existing, _, gErr := pg.GetREReportFlowGraph(taskID)
			if gErr != nil {
				writeErr(w, http.StatusInternalServerError, gErr.Error())
				return
			}
			if meta.ExpectedRevision == "" {
				meta.ExpectedRevision = "new"
			}
			if existing != nil {
				fg = existing.Graph
			}
			if strings.TrimSpace(meta.Title) != "" {
				fg.Title = strings.TrimSpace(meta.Title)
			}
			if strings.TrimSpace(meta.SummaryBar) != "" {
				fg.SummaryBar = strings.TrimSpace(meta.SummaryBar)
			}
			if fg.Title == "" {
				fg.Title = "Infection Flow"
			}
		}
		fg.Layout = "custom"
	} else {
		var pErr error
		fg, parseWarnings, pErr = re.ParseAndNormalizeFlowGraphJSON(graphPayload)
		if pErr != nil {
			writeErr(w, http.StatusBadRequest, pErr.Error())
			return
		}
		if strings.TrimSpace(fg.Layout) == "" {
			fg.Layout = "auto_branched"
		}
		svg = re.RenderFlowGraphSVGWithOptions(fg, re.FlowRenderOptions{HideEvidenceBadges: true})
	}
	prov, provWarnings := pg.ResolveREFlowProvenance(taskID, &fg)
	strict := r.URL.Query().Get("strict") == "1" || strings.EqualFold(r.URL.Query().Get("strict"), "true")
	if strict && customSVG == "" {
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

	saved, err := pg.SaveREReportFlowGraph(taskID, fg, svg, db.SaveREReportFlowOptions{
		UpdatedBy:        meta.UpdatedBy,
		ExpectedRevision: meta.ExpectedRevision,
	})
	if err != nil {
		reportFlowWriteError(w, pg, taskID, http.StatusBadRequest, err)
		return
	}
	allWarnings := append([]string(nil), parseWarnings...)
	allWarnings = append(allWarnings, provWarnings...)
	writeJSON(w, http.StatusOK, map[string]any{
		"report_flow":       saved,
		"svg":               svg,
		"provenance":        prov,
		"topology":          saved.Topology,
		"warnings":          allWarnings,
		"source_changed":    saved.SourceChanged,
		"is_custom_diagram": saved.IsCustomDiagram,
	})
}

// reUploadReportFlowImage saves bespoke agent- or analyst-generated Report Flow artwork
// (either hand-crafted 1920x1080 SVG or a rendered PNG/JPEG) directly as the task's
// decoupled Report Flow diagram (`assets/report_flow.png` / `assets/report_flow.svg`).
// Accepts multipart/form-data (`file`), JSON (`svg` or `image_base64`), or raw image/SVG bodies.
func (s *Server) reUploadReportFlowImage(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}

	var (
		rawBytes   []byte
		rawSVG     string
		title      string
		summaryBar string
		updatedBy  string
		isSVGHint  bool
	)

	expectedRevision := r.URL.Query().Get("expected_revision")
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	switch {
	case strings.HasPrefix(ct, "multipart/form-data"):
		if err := r.ParseMultipartForm(16 << 20); err != nil {
			writeErr(w, http.StatusBadRequest, "multipart parse failed: "+err.Error())
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "file field is required")
			return
		}
		defer f.Close()
		rawBytes, err = io.ReadAll(io.LimitReader(f, 10<<20))
		if err != nil || len(rawBytes) == 0 {
			writeErr(w, http.StatusBadRequest, "empty flow diagram upload")
			return
		}
		title = strings.TrimSpace(r.FormValue("title"))
		summaryBar = strings.TrimSpace(r.FormValue("summary_bar"))
		updatedBy = strings.TrimSpace(r.FormValue("updated_by"))
		if rev := r.FormValue("expected_revision"); rev != "" {
			expectedRevision = rev
		}
		if hdr != nil && strings.EqualFold(filepath.Ext(hdr.Filename), ".svg") {
			isSVGHint = true
		}
	case strings.HasPrefix(ct, "image/svg+xml"):
		b, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil || len(b) == 0 {
			writeErr(w, http.StatusBadRequest, "empty SVG body")
			return
		}
		rawSVG = string(b)
		isSVGHint = true
		title = strings.TrimSpace(r.URL.Query().Get("title"))
		summaryBar = strings.TrimSpace(r.URL.Query().Get("summary_bar"))
	case strings.HasPrefix(ct, "image/png"), strings.HasPrefix(ct, "image/jpeg"):
		b, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
		if err != nil || len(b) == 0 {
			writeErr(w, http.StatusBadRequest, "empty image body")
			return
		}
		rawBytes = b
		title = strings.TrimSpace(r.URL.Query().Get("title"))
		summaryBar = strings.TrimSpace(r.URL.Query().Get("summary_bar"))
	default:
		var req struct {
			SVG              string `json:"svg"`
			ImageBase64      string `json:"image_base64"`
			ExpectedRevision string `json:"expected_revision"`
			Title            string `json:"title"`
			SummaryBar       string `json:"summary_bar"`
			UpdatedBy        string `json:"updated_by"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
		title = strings.TrimSpace(req.Title)
		summaryBar = strings.TrimSpace(req.SummaryBar)
		updatedBy = strings.TrimSpace(req.UpdatedBy)
		if req.ExpectedRevision != "" {
			expectedRevision = req.ExpectedRevision
		}
		if strings.TrimSpace(req.SVG) != "" {
			rawSVG = req.SVG
			isSVGHint = true
		} else if strings.TrimSpace(req.ImageBase64) != "" {
			b64 := strings.TrimSpace(req.ImageBase64)
			if idx := strings.Index(b64, ","); idx >= 0 && strings.HasPrefix(strings.ToLower(b64[:idx]), "data:") {
				b64 = b64[idx+1:]
			}
			dec, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || len(dec) == 0 {
				writeErr(w, http.StatusBadRequest, "invalid image_base64")
				return
			}
			rawBytes = dec
		} else {
			writeErr(w, http.StatusBadRequest, "provide either svg, image_base64, or multipart file")
			return
		}
	}

	// Auto-detect SVG uploaded via multipart/binary without .svg extension.
	if rawSVG == "" && len(rawBytes) > 0 {
		trimmed := strings.TrimSpace(strings.TrimPrefix(string(rawBytes[:min(len(rawBytes), 256)]), "\uFEFF"))
		if isSVGHint || strings.HasPrefix(strings.ToLower(trimmed), "<svg") || strings.HasPrefix(strings.ToLower(trimmed), "<?xml") {
			rawSVG = string(rawBytes)
		}
	}

	var (
		finalSVG string
		fmtLabel string
		width    int
		height   int
		err      error
	)
	if rawSVG != "" {
		finalSVG, err = re.SanitizeCustomFlowSVG(rawSVG)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		fmtLabel = "svg"
	} else {
		finalSVG, width, height, err = re.WrapCustomFlowRasterPNG(rawBytes)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		fmtLabel = "png"
	}

	// Preserve existing structured graph metadata if present, updating title/summary when supplied.
	fg := re.FlowGraph{TaskID: taskID, Title: "Infection Flow", Layout: "custom"}
	existing, _, err := pg.GetREReportFlowGraph(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if expectedRevision == "" {
		// The graph read above is server-side metadata, not the caller's base.
		expectedRevision = "new"
	}
	if existing != nil {
		fg = existing.Graph
	}
	if title != "" {
		fg.Title = title
	}
	if summaryBar != "" {
		fg.SummaryBar = summaryBar
	}
	if strings.TrimSpace(fg.Title) == "" {
		fg.Title = "Infection Flow"
	}
	fg.Layout = "custom"
	if updatedBy == "" {
		updatedBy = "analyst"
	}

	saved, err := pg.SaveREReportFlowGraph(taskID, fg, finalSVG, db.SaveREReportFlowOptions{
		UpdatedBy: updatedBy, ExpectedRevision: expectedRevision,
	})
	if err != nil {
		reportFlowWriteError(w, pg, taskID, http.StatusInternalServerError, err)
		return
	}
	resp := map[string]any{
		"report_flow":       saved,
		"is_custom_diagram": true,
		"format":            fmtLabel,
		"svg_bytes":         len(finalSVG),
		"source_changed":    saved.SourceChanged,
	}
	if width > 0 && height > 0 {
		resp["width"] = width
		resp["height"] = height
	}
	writeJSON(w, http.StatusOK, resp)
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
		Overwrite             bool   `json:"overwrite"`
		ExpectedRevision      string `json:"expected_revision"`
		ExpectedExecutionHash string `json:"expected_execution_hash"`
		UpdatedBy             string `json:"updated_by"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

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
		UpdatedBy:             req.UpdatedBy,
		SourceExecutionHash:   &srcHash,
		ExpectedRevision:      req.ExpectedRevision,
		ExpectedExecutionHash: req.ExpectedExecutionHash,
		SeededAt:              &now,
	})
	if err != nil {
		reportFlowWriteError(w, pg, taskID, http.StatusInternalServerError, err)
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
	if rec == nil || (len(rec.Graph.Stages) == 0 && !re.IsCustomFlowSVG(svg)) {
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
	if rec == nil || (len(rec.Graph.Stages) == 0 && !re.IsCustomFlowSVG(svg)) {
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
