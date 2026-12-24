package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/re"
)

// GetREReportFlowGraph returns the decoupled Report Flow record (if created)
// along with its cached SVG and live drift status compared against Execution Flow.
func (d *DB) GetREReportFlowGraph(taskID int64) (*re.ReportFlowRecord, string, error) {
	rec, svg, _, err := d.readReportFlows(taskID, false)
	return rec, svg, err
}

// LoadREReportFlows also returns the execution graph used for drift detection.
// Callers needing both graphs must use this same version for fallback and metadata.
func (d *DB) LoadREReportFlows(taskID int64) (*re.ReportFlowRecord, string, *re.FlowGraph, error) {
	return d.readReportFlows(taskID, true)
}

func (d *DB) readReportFlows(taskID int64, needExecution bool) (*re.ReportFlowRecord, string, *re.FlowGraph, error) {
	rec, svg, err := d.readReportFlowRecord(taskID)
	if err != nil || (rec == nil && !needExecution) {
		return rec, svg, nil, err
	}
	execFG, _, err := d.GetREFlowGraph(taskID)
	if err != nil {
		return nil, "", nil, err
	}
	if rec != nil && execFG != nil && len(execFG.Stages) > 0 {
		rec.CurrentExecutionHash = re.ComputeFlowGraphHash(*execFG)
		rec.SourceChanged = rec.SourceExecutionHash != "" && rec.CurrentExecutionHash != "" && rec.SourceExecutionHash != rec.CurrentExecutionHash
	}
	return rec, svg, execFG, nil
}

func (d *DB) readReportFlowRecord(taskID int64) (*re.ReportFlowRecord, string, error) {
	var (
		title      string
		layout     string
		rawJSON    []byte
		svgCache   string
		sourceHash string
		seededAt   sql.NullTime
		updatedBy  string
		updatedAt  sql.NullTime
	)
	err := d.QueryRow(`
SELECT title, layout, graph_json, svg_cache, source_execution_hash, seeded_at, updated_by, updated_at
FROM re_report_flow_graphs
WHERE task_id = $1`, taskID).Scan(
		&title, &layout, &rawJSON, &svgCache, &sourceHash, &seededAt, &updatedBy, &updatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	var fg re.FlowGraph
	if len(rawJSON) > 0 {
		if err := json.Unmarshal(rawJSON, &fg); err != nil {
			return nil, "", fmt.Errorf("decode report flow: %w", err)
		}
	}
	fg.TaskID = taskID
	if fg.Title == "" {
		fg.Title = title
	}
	if fg.Layout == "" {
		fg.Layout = layout
	}
	if updatedAt.Valid {
		fg.UpdatedAt = updatedAt.Time
	}

	rec := &re.ReportFlowRecord{
		Graph:               fg,
		SourceExecutionHash: strings.TrimSpace(sourceHash),
		UpdatedBy:           updatedBy,
		UpdatedAt:           fg.UpdatedAt,
		Topology:            re.InspectFlowGraphTopology(fg),
		IsCustomDiagram:     re.IsCustomFlowSVG(svgCache),
		CustomDiagramFormat: re.CustomFlowDiagramFormat(svgCache),
	}
	if seededAt.Valid {
		ts := seededAt.Time
		rec.SeededAt = &ts
	}
	return rec, svgCache, nil
}

// SaveREReportFlowOptions controls optional provenance metadata updates when
// saving a decoupled Report Flow.
type SaveREReportFlowOptions struct {
	UpdatedBy             string
	SourceExecutionHash   *string    // nil = preserve existing source_execution_hash
	SeededAt              *time.Time // nil = preserve existing seeded_at
	AcknowledgeSourceHash bool       // true = update source_execution_hash to current Execution Flow hash without altering edits
}

// SaveREReportFlowGraph validates and persists the decoupled Report Flow record
// without touching Binary Topology's re_flow_graphs table.
func (d *DB) SaveREReportFlowGraph(taskID int64, fg re.FlowGraph, svgCache string, opts SaveREReportFlowOptions) (*re.ReportFlowRecord, error) {
	if taskID <= 0 {
		return nil, errors.New("task_id is required")
	}
	fg.TaskID = taskID
	if strings.TrimSpace(fg.Layout) == "" {
		fg.Layout = "auto_branched"
	}
	if fg.Stages == nil {
		fg.Stages = []re.FlowStage{}
	}
	if fg.Edges == nil {
		fg.Edges = []re.FlowEdge{}
	}
	if fg.Capabilities == nil {
		fg.Capabilities = []re.FlowCapability{}
	}
	stageIDs := make(map[string]bool, len(fg.Stages))
	for i := range fg.Stages {
		fg.Stages[i].ID = strings.TrimSpace(fg.Stages[i].ID)
		if fg.Stages[i].ID == "" {
			return nil, fmt.Errorf("stage[%d] id is required", i)
		}
		if stageIDs[fg.Stages[i].ID] {
			return nil, fmt.Errorf("duplicate stage id %q", fg.Stages[i].ID)
		}
		stageIDs[fg.Stages[i].ID] = true
		fg.Stages[i].Status = normalizeFlowStatus(fg.Stages[i].Status)
		fg.Stages[i].EvidenceRefs = cleanEvidenceRefList(fg.Stages[i].EvidenceRefs)
		fg.Stages[i].Zone = strings.TrimSpace(fg.Stages[i].Zone)
	}
	for i := range fg.Edges {
		fg.Edges[i].From = strings.TrimSpace(fg.Edges[i].From)
		fg.Edges[i].To = strings.TrimSpace(fg.Edges[i].To)
		if !stageIDs[fg.Edges[i].From] || !stageIDs[fg.Edges[i].To] {
			return nil, fmt.Errorf("edge[%d] (%s -> %s) references unknown stage id", i, fg.Edges[i].From, fg.Edges[i].To)
		}
		fg.Edges[i].Status = normalizeFlowStatus(fg.Edges[i].Status)
		fg.Edges[i].EvidenceRefs = cleanEvidenceRefList(fg.Edges[i].EvidenceRefs)
	}

	// Preserve existing source_execution_hash & seeded_at unless explicitly seeded/acknowledged.
	var existingHash string
	var existingSeeded sql.NullTime
	_ = d.QueryRow(`SELECT source_execution_hash, seeded_at FROM re_report_flow_graphs WHERE task_id = $1`, taskID).Scan(&existingHash, &existingSeeded)

	srcHash := existingHash
	if opts.SourceExecutionHash != nil {
		srcHash = strings.TrimSpace(*opts.SourceExecutionHash)
	} else if opts.AcknowledgeSourceHash {
		if execFG, _, eErr := d.GetREFlowGraph(taskID); eErr == nil && execFG != nil && len(execFG.Stages) > 0 {
			srcHash = re.ComputeFlowGraphHash(*execFG)
		}
	}

	var seededVal any
	if opts.SeededAt != nil {
		seededVal = *opts.SeededAt
	} else if existingSeeded.Valid {
		seededVal = existingSeeded.Time
	}

	updatedBy := strings.TrimSpace(opts.UpdatedBy)
	if updatedBy == "" {
		updatedBy = "analyst"
	}

	raw, err := json.Marshal(fg)
	if err != nil {
		return nil, err
	}
	if err := d.QueryRow(`
INSERT INTO re_report_flow_graphs(task_id, title, layout, graph_json, svg_cache, source_execution_hash, seeded_at, updated_by, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (task_id) DO UPDATE SET
    title = EXCLUDED.title,
    layout = EXCLUDED.layout,
    graph_json = EXCLUDED.graph_json,
    svg_cache = EXCLUDED.svg_cache,
    source_execution_hash = EXCLUDED.source_execution_hash,
    seeded_at = EXCLUDED.seeded_at,
    updated_by = EXCLUDED.updated_by,
    updated_at = now()
RETURNING updated_at`,
		taskID, strings.TrimSpace(fg.Title), fg.Layout, raw, svgCache, srcHash, seededVal, updatedBy,
	).Scan(&fg.UpdatedAt); err != nil {
		return nil, err
	}

	rec, _, err := d.GetREReportFlowGraph(taskID)
	if err != nil {
		return nil, err
	}
	return rec, nil
}
