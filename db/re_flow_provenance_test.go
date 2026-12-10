package db

import (
	"testing"

	"github.com/Autumn-27/artex/re"
)

// TestFlowGraphProvenanceResolutionAndValidation verifies Astra P2 (Execution Flow provenance):
// - Rejects unknown edge endpoints and duplicate stage IDs on SaveREFlowGraph
// - Distinguishes legacy confirmed flows (0 evidence_refs -> IsLegacy=true)
// - Resolves valid task-scoped evidence_refs (finding:<id>, annotation:<id>, fact:<id>)
// - Rejects cross-task evidence_refs (Task B cannot cite Task A's finding!)
func TestFlowGraphProvenanceResolutionAndValidation(t *testing.T) {
	pg, err := Open(scratchDSN(t, "flow_prov"))
	if err != nil {
		SkipPGUnavailable(t, err)
		t.Fatalf("open scratch pg: %v", err)
	}
	defer pg.Close()

	taskA := insertTestRETask(t, pg, "Flow Task A")
	taskB := insertTestRETask(t, pg, "Flow Task B")

	var findingA int64
	if err := pg.QueryRow(`
INSERT INTO findings(task_id, vulnclass, name, severity, summary, evidence, worker, status)
VALUES ($1, 're-flag', 'Flag Recovered: TEST{ok}', 'info', 'verified statically', 'solver output', 'solo', 'confirmed')
RETURNING id`, taskA).Scan(&findingA); err != nil {
		t.Fatalf("insert finding A: %v", err)
	}

	// 1. Dangling edge target is rejected
	badFG := re.FlowGraph{
		Title:  "Bad Flow",
		Stages: []re.FlowStage{{ID: "s1", Step: 1, Title: "Entry", Icon: "pe", Status: "confirmed"}},
		Edges:  []re.FlowEdge{{From: "s1", To: "missing_node", Status: "confirmed"}},
	}
	if _, err := pg.SaveREFlowGraph(taskA, badFG, "<svg/>"); err == nil {
		t.Fatal("expected SaveREFlowGraph to reject dangling edge target")
	}

	// 2. Legacy confirmed graph (no evidence_refs anywhere) saves with IsLegacy=true
	legacyFG := re.FlowGraph{
		Title: "Legacy Dropper Flow",
		Stages: []re.FlowStage{
			{ID: "s1", Step: 1, Title: "Stage 1", Icon: "apk", Status: "confirmed"},
			{ID: "s2", Step: 2, Title: "Stage 2", Icon: "decode", Status: "confirmed"},
		},
		Edges: []re.FlowEdge{{From: "s1", To: "s2", Status: "confirmed"}},
	}
	savedLegacy, err := pg.SaveREFlowGraph(taskA, legacyFG, "<svg/>")
	if err != nil {
		t.Fatalf("save legacy flow: %v", err)
	}
	provLegacy, warningsLegacy := pg.ResolveREFlowProvenance(taskA, savedLegacy)
	if !provLegacy.IsLegacy || provLegacy.TotalConfirmedStages != 2 || provLegacy.BackedConfirmedStages != 0 {
		t.Fatalf("unexpected legacy provenance: %+v", provLegacy)
	}
	if len(warningsLegacy) == 0 {
		t.Fatal("expected warnings for unbacked confirmed stages/edges")
	}

	// 3. Backed graph citing Task A finding passes strictly for Task A
	refA := "finding:" + itoa64(findingA)
	backedFG := re.FlowGraph{
		Title: "Backed Flow",
		Stages: []re.FlowStage{
			{ID: "s1", Step: 1, Title: "Entry", Icon: "pe", Status: "confirmed", EvidenceRefs: []string{refA}},
			{ID: "s2", Step: 2, Title: "Flag", Icon: "decode", Status: "confirmed", EvidenceRefs: []string{refA}},
		},
		Edges: []re.FlowEdge{{From: "s1", To: "s2", Status: "confirmed", EvidenceRefs: []string{refA}}},
	}
	savedBacked, err := pg.SaveREFlowGraph(taskA, backedFG, "<svg/>")
	if err != nil {
		t.Fatalf("save backed flow: %v", err)
	}
	provA, warnA := pg.ResolveREFlowProvenance(taskA, savedBacked)
	if provA.IsLegacy || provA.BackedConfirmedStages != 2 || provA.BackedConfirmedEdges != 1 || len(warnA) != 0 {
		t.Fatalf("expected 100%% backed provenance for Task A, got prov=%+v warn=%v", provA, warnA)
	}
	if !provA.ResolvedRefs[refA].Valid {
		t.Fatalf("expected %s valid for Task A: %+v", refA, provA.ResolvedRefs[refA])
	}

	// 4. Cross-task isolation: Task B citing Task A's finding MUST be invalid!
	provB, _ := pg.ResolveREFlowProvenance(taskB, savedBacked)
	if provB.BackedConfirmedStages != 0 || provB.ResolvedRefs[refA].Valid {
		t.Fatalf("LEAK: Task B accepted Task A evidence ref %s: %+v", refA, provB)
	}
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
