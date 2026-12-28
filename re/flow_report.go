package re

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"time"
)

// FlowTopologyDiagnostics inspects the actual structure of a FlowGraph input
// BEFORE rendering so analysts and tests can distinguish a genuinely linear
// input from a branched or multi-zone input.
type FlowTopologyDiagnostics struct {
	StageCount              int      `json:"stage_count"`
	EdgeCount               int      `json:"edge_count"`
	HasExplicitEdges        bool     `json:"has_explicit_edges"`
	ForkStageIDs            []string `json:"fork_stage_ids,omitempty"`
	JoinStageIDs            []string `json:"join_stage_ids,omitempty"`
	Zones                   []string `json:"zones,omitempty"`
	HasBranching            bool     `json:"has_branching"`
	MaxDepth                int      `json:"max_depth"`
	ExternalOrInferredEdges int      `json:"external_or_inferred_edges"`
	EvidenceBackedStages    int      `json:"evidence_backed_stages"`
	EvidenceBackedEdges     int      `json:"evidence_backed_edges"`
	Classification          string   `json:"classification"` // empty | linear | branched | swimlane_branched
}

// ReportFlowRecord stores the decoupled Report Flow diagram independently of
// Binary Topology's Execution Flow (re_flow_graphs), tracking the seeded source
// Execution Flow digest so updates to Execution Flow trigger a non-destructive
// notice instead of overwriting analyst edits.
type ReportFlowRecord struct {
	Revision             string                  `json:"revision"`
	Graph                FlowGraph               `json:"graph"`
	SourceExecutionHash  string                  `json:"source_execution_hash,omitempty"`
	CurrentExecutionHash string                  `json:"current_execution_hash,omitempty"`
	SourceChanged        bool                    `json:"source_changed"`
	SeededAt             *time.Time              `json:"seeded_at,omitempty"`
	UpdatedBy            string                  `json:"updated_by,omitempty"`
	UpdatedAt            time.Time               `json:"updated_at,omitempty"`
	Topology             FlowTopologyDiagnostics `json:"topology"`
	IsCustomDiagram      bool                    `json:"is_custom_diagram,omitempty"`
	CustomDiagramFormat  string                  `json:"custom_diagram_format,omitempty"` // "svg" | "png"
}

// InspectFlowGraphTopology analyzes a FlowGraph's actual stage/edge/zone structure
// so input linearity vs branching is diagnosed transparently before layout.
func InspectFlowGraphTopology(fg FlowGraph) FlowTopologyDiagnostics {
	diag := FlowTopologyDiagnostics{
		StageCount:       len(fg.Stages),
		EdgeCount:        len(fg.Edges),
		HasExplicitEdges: len(fg.Edges) > 0,
	}
	if len(fg.Stages) == 0 {
		diag.Classification = "empty"
		return diag
	}

	stageIndex := make(map[string]int, len(fg.Stages))
	zoneSeen := map[string]bool{}
	for i, st := range fg.Stages {
		stageIndex[st.ID] = i
		if z := strings.TrimSpace(st.Zone); z != "" {
			if !zoneSeen[z] {
				zoneSeen[z] = true
				diag.Zones = append(diag.Zones, z)
			}
		}
		if len(st.EvidenceRefs) > 0 {
			diag.EvidenceBackedStages++
		}
	}

	outDeg := make(map[string]int, len(fg.Stages))
	inDeg := make(map[string]int, len(fg.Stages))
	adj := make(map[string][]string, len(fg.Stages))
	for _, ed := range fg.Edges {
		if len(ed.EvidenceRefs) > 0 {
			diag.EvidenceBackedEdges++
		}
		if strings.EqualFold(strings.TrimSpace(ed.Status), "inferred") ||
			strings.EqualFold(strings.TrimSpace(ed.Kind), "decoy") {
			diag.ExternalOrInferredEdges++
		}
		if _, ok1 := stageIndex[ed.From]; !ok1 {
			continue
		}
		if _, ok2 := stageIndex[ed.To]; !ok2 {
			continue
		}
		outDeg[ed.From]++
		inDeg[ed.To]++
		adj[ed.From] = append(adj[ed.From], ed.To)
	}

	for _, st := range fg.Stages {
		if outDeg[st.ID] > 1 {
			diag.ForkStageIDs = append(diag.ForkStageIDs, st.ID)
		}
		if inDeg[st.ID] > 1 {
			diag.JoinStageIDs = append(diag.JoinStageIDs, st.ID)
		}
	}

	// Compute longest-path DAG depth (cycle-safe) across stages.
	depths := computeFlowStageDepths(fg.Stages, adj, inDeg)
	maxD := 0
	for _, d := range depths {
		if d > maxD {
			maxD = d
		}
	}
	diag.MaxDepth = maxD
	diag.HasBranching = len(diag.ForkStageIDs) > 0 || len(diag.JoinStageIDs) > 0 || len(diag.Zones) >= 2
	switch {
	case len(diag.Zones) >= 2:
		diag.Classification = "swimlane_branched"
	case len(diag.ForkStageIDs) > 0 || len(diag.JoinStageIDs) > 0:
		diag.Classification = "branched"
	default:
		diag.Classification = "linear"
	}
	return diag
}

func computeFlowStageDepths(stages []FlowStage, adj map[string][]string, inDeg map[string]int) map[string]int {
	depth := make(map[string]int, len(stages))
	remIn := make(map[string]int, len(stages))
	var queue []string
	for _, st := range stages {
		remIn[st.ID] = inDeg[st.ID]
		if inDeg[st.ID] == 0 {
			depth[st.ID] = 0
			queue = append(queue, st.ID)
		}
	}
	if len(queue) == 0 && len(stages) > 0 {
		// Cycle fallback: start from first declared stage.
		depth[stages[0].ID] = 0
		queue = append(queue, stages[0].ID)
	}
	processed := map[string]bool{}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if processed[u] {
			continue
		}
		processed[u] = true
		du := depth[u]
		for _, v := range adj[u] {
			if nd := du + 1; nd > depth[v] {
				depth[v] = nd
			}
			remIn[v]--
			if remIn[v] <= 0 && !processed[v] {
				queue = append(queue, v)
			}
		}
	}
	// Assign any remaining cyclic/disconnected nodes cleanly.
	for i, st := range stages {
		if _, ok := depth[st.ID]; !ok {
			depth[st.ID] = i
		}
	}
	return depth
}

// ComputeFlowGraphHash returns a deterministic SHA-256 fingerprint over the
// semantic contents of a FlowGraph (title, layout, summary_bar, source_note,
// stages including evidence_refs/zones/substeps, edges, and capabilities),
// ignoring volatile timestamps such as UpdatedAt.
func ComputeFlowGraphHash(fg FlowGraph) string {
	type canonicalGraph struct {
		Title        string           `json:"title"`
		Layout       string           `json:"layout"`
		SourceNote   string           `json:"source_note"`
		SummaryBar   string           `json:"summary_bar"`
		Stages       []FlowStage      `json:"stages"`
		Edges        []FlowEdge       `json:"edges"`
		Capabilities []FlowCapability `json:"capabilities"`
	}
	layout := strings.TrimSpace(fg.Layout)
	if layout == "" {
		layout = "two_row_zigzag"
	}
	cg := canonicalGraph{
		Title:        strings.TrimSpace(fg.Title),
		Layout:       layout,
		SourceNote:   strings.TrimSpace(fg.SourceNote),
		SummaryBar:   strings.TrimSpace(fg.SummaryBar),
		Stages:       make([]FlowStage, len(fg.Stages)),
		Edges:        make([]FlowEdge, len(fg.Edges)),
		Capabilities: make([]FlowCapability, len(fg.Capabilities)),
	}
	normStatus := func(s string) string {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "inferred":
			return "inferred"
		case "unknown":
			return "unknown"
		default:
			return "confirmed"
		}
	}
	for i, st := range fg.Stages {
		cp := st
		cp.ID = strings.TrimSpace(cp.ID)
		cp.Status = normStatus(cp.Status)
		cp.Zone = strings.TrimSpace(cp.Zone)
		cp.Artifacts = append([]string(nil), st.Artifacts...)
		cp.Details = append([]string(nil), st.Details...)
		cp.Substeps = append([]string(nil), st.Substeps...)
		cp.EvidenceRefs = append([]string(nil), st.EvidenceRefs...)
		sort.Strings(cp.EvidenceRefs)
		cg.Stages[i] = cp
	}
	for i, ed := range fg.Edges {
		cp := ed
		cp.From = strings.TrimSpace(cp.From)
		cp.To = strings.TrimSpace(cp.To)
		cp.Status = normStatus(cp.Status)
		cp.EvidenceRefs = append([]string(nil), ed.EvidenceRefs...)
		sort.Strings(cp.EvidenceRefs)
		cg.Edges[i] = cp
	}
	copy(cg.Capabilities, fg.Capabilities)
	raw, _ := json.Marshal(cg)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// SeedReportFlowFromExecution produces a one-way initial copy of an Execution Flow
// tailored for Report Flow editing: preserves every stage, edge, and evidence_ref,
// promotes non-empty Phase values to Zone swimlanes when explicit Zones are absent,
// and selects the topology-aware "auto_branched" layout.
func SeedReportFlowFromExecution(execFG FlowGraph) FlowGraph {
	out := FlowGraph{
		TaskID:       execFG.TaskID,
		Title:        strings.TrimSpace(execFG.Title),
		Layout:       "auto_branched",
		SourceNote:   strings.TrimSpace(execFG.SourceNote),
		SummaryBar:   strings.TrimSpace(execFG.SummaryBar),
		Stages:       make([]FlowStage, len(execFG.Stages)),
		Edges:        make([]FlowEdge, len(execFG.Edges)),
		Capabilities: append([]FlowCapability(nil), execFG.Capabilities...),
	}
	hasExplicitZone := false
	distinctPhases := map[string]bool{}
	for _, st := range execFG.Stages {
		if strings.TrimSpace(st.Zone) != "" {
			hasExplicitZone = true
		}
		if p := strings.TrimSpace(st.Phase); p != "" {
			distinctPhases[p] = true
		}
	}
	promotePhaseToZone := !hasExplicitZone && len(distinctPhases) >= 2

	for i, st := range execFG.Stages {
		cp := st
		cp.Artifacts = append([]string(nil), st.Artifacts...)
		cp.Details = append([]string(nil), st.Details...)
		cp.Substeps = append([]string(nil), st.Substeps...)
		cp.EvidenceRefs = append([]string(nil), st.EvidenceRefs...)
		if promotePhaseToZone && strings.TrimSpace(cp.Zone) == "" {
			cp.Zone = strings.TrimSpace(cp.Phase)
		}
		out.Stages[i] = cp
	}
	for i, ed := range execFG.Edges {
		cp := ed
		cp.EvidenceRefs = append([]string(nil), ed.EvidenceRefs...)
		out.Edges[i] = cp
	}
	return out
}
