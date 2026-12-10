package re

import (
	"strings"
	"testing"
)

func TestParseAndNormalizeFlowGraphJSON_CanonicalZeroWarnings(t *testing.T) {
	raw := []byte(`{
		"title": "Execution Flow — sample.exe",
		"summary_bar": "Entry -> PEB Check -> Core Checker -> Verdict",
		"layout": "two_row_zigzag",
		"stages": [
			{
				"id": "s1",
				"step": 1,
				"phase": "Entry",
				"title": "64-Hex Input Parser",
				"kind": "entry",
				"artifact_id": 43,
				"va": "0x140002FA0",
				"symbol_name": "main",
				"action": "Decode 64 hex chars",
				"technique": "Option<[u8;32]>",
				"details": ["Reads stdin", "Calls sub_140001780"],
				"status": "confirmed",
				"evidence_refs": ["fact:10"]
			},
			{
				"id": "s2",
				"step": 2,
				"phase": "Checker",
				"title": "Montgomery LCG Checker",
				"kind": "transform",
				"artifact_id": 43,
				"va": "0x140067530",
				"details": ["8 stages x 8 rounds"],
				"status": "confirmed",
				"evidence_refs": ["fact:11", "activity:2108"]
			}
		],
		"edges": [
			{
				"from": "s1",
				"to": "s2",
				"label": "clean PEB path",
				"kind": "branch_real",
				"status": "confirmed",
				"evidence_refs": ["fact:10"]
			}
		]
	}`)

	fg, warnings, err := ParseAndNormalizeFlowGraphJSON(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("expected 0 warnings for canonical payload, got %v", warnings)
	}
	if fg.SummaryBar != "Entry -> PEB Check -> Core Checker -> Verdict" {
		t.Fatalf("summary_bar mismatch: %q", fg.SummaryBar)
	}
	if len(fg.Stages) != 2 || fg.Stages[0].Step != 1 || fg.Stages[0].VA != "0x140002FA0" || len(fg.Stages[0].Details) != 2 {
		t.Fatalf("stages mismatch: %+v", fg.Stages)
	}
	if len(fg.Edges) != 1 || fg.Edges[0].Kind != "branch_real" {
		t.Fatalf("edges mismatch: %+v", fg.Edges)
	}
}

func TestParseAndNormalizeFlowGraphJSON_MapsAliasesNumericVAAndKindsWithWarnings(t *testing.T) {
	// An external client can supply aliases such as
	// stage.summary, stage.label, numeric va, non-canonical kinds, and an unknown field.
	raw := []byte(`{
		"title": "Synthetic Checker Flow",
		"summary": "Entry -> PEB -> Checker -> Verdict",
		"stages": [
			{
				"id": "entry",
				"label": "Entry Parser",
				"kind": "entry",
				"va": 5368721312,
				"summary": "Reads 64 hex chars; converts to 32 bytes",
				"status": "confirmed",
				"evidence_refs": ["fact:272"],
				"bogus_field": "x"
			},
			{
				"id": "peb",
				"title": "PEB Anti-Debug",
				"kind": "anti_analysis",
				"va": "0x140001780",
				"description": "Checks BeingDebugged and NtGlobalFlag",
				"status": "confirmed",
				"evidence_refs": ["fact:273"]
			},
			{
				"id": "curve",
				"title": "Curve Hash",
				"kind": "crypto",
				"va": "0x140067530",
				"details": "Single string detail",
				"status": "confirmed",
				"evidence_refs": ["fact:277"]
			},
			{
				"id": "done",
				"title": "Final Verdict",
				"kind": "verdict",
				"va": "0x14004524C",
				"status": "confirmed",
				"evidence_refs": ["fact:277"]
			}
		],
		"edges": [
			{"from": "entry", "to": "peb", "summary": "valid 64-hex", "kind": "call", "status": "confirmed", "evidence_refs": ["fact:272"]},
			{"from": "peb", "to": "curve", "label": "clean path", "kind": "branch", "status": "confirmed", "evidence_refs": ["fact:273"]},
			{"from": "curve", "to": "done", "label": "sealed mask", "kind": "data", "status": "confirmed", "evidence_refs": ["fact:277"]}
		]
	}`)

	fg, warnings, err := ParseAndNormalizeFlowGraphJSON(raw)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if fg.SummaryBar != "Entry -> PEB -> Checker -> Verdict" {
		t.Fatalf("expected top-level summary alias -> summary_bar, got %q", fg.SummaryBar)
	}
	if fg.Stages[0].Title != "Entry Parser" {
		t.Fatalf("expected label alias -> title, got %q", fg.Stages[0].Title)
	}
	if fg.Stages[0].VA != "0x140002fa0" {
		t.Fatalf("expected numeric va 5368721312 -> 0x140002fa0, got %q", fg.Stages[0].VA)
	}
	if len(fg.Stages[0].Details) != 2 || fg.Stages[0].Details[0] != "Reads 64 hex chars" || fg.Stages[0].Details[1] != "converts to 32 bytes" {
		t.Fatalf("expected summary preserved into details[], got %#v", fg.Stages[0].Details)
	}
	if fg.Stages[1].Kind != "decision" || len(fg.Stages[1].Details) != 1 {
		t.Fatalf("expected anti_analysis->decision and description->details, got %+v", fg.Stages[1])
	}
	if fg.Stages[2].Kind != "transform" || len(fg.Stages[2].Details) != 1 || fg.Stages[2].Details[0] != "Single string detail" {
		t.Fatalf("expected crypto->transform and string details coerced, got %+v", fg.Stages[2])
	}
	if fg.Stages[3].Kind != "real" {
		t.Fatalf("expected verdict->real, got %q", fg.Stages[3].Kind)
	}
	if fg.Edges[0].Label != "valid 64-hex" || fg.Edges[0].Kind != "flow" {
		t.Fatalf("edge[0] mismatch: %+v", fg.Edges[0])
	}
	if fg.Edges[1].Kind != "branch_real" || fg.Edges[2].Kind != "data_mutate" {
		t.Fatalf("edge kinds not normalized: %+v", fg.Edges)
	}

	joined := strings.Join(warnings, "\n")
	for _, want := range []string{
		`mapped alias "summary" -> "summary_bar"`,
		`mapped alias "label" -> "title"`,
		`mapped alias "summary" -> "details"`,
		`ignored unknown field(s) [bogus_field]`,
		`normalized non-canonical kind "anti_analysis" -> "decision"`,
		`normalized non-canonical kind "crypto" -> "transform"`,
		`normalized non-canonical kind "verdict" -> "real"`,
		`normalized non-canonical kind "call" -> "flow"`,
		`normalized non-canonical kind "branch" -> "branch_real"`,
		`normalized non-canonical kind "data" -> "data_mutate"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("expected warning containing %q, got:\n%s", want, joined)
		}
	}
}

func TestParseAndNormalizeFlowGraphJSON_RejectsEmptyTitle(t *testing.T) {
	raw := []byte(`{"title":"T","stages":[{"id":"s1","kind":"entry"}],"edges":[]}`)
	if _, _, err := ParseAndNormalizeFlowGraphJSON(raw); err == nil || !strings.Contains(err.Error(), "title is required") {
		t.Fatalf("expected title required error, got %v", err)
	}
}

func TestParseAnalysisImport_FlexHexAndUint64Addresses(t *testing.T) {
	raw := []byte(`{
		"provider": "external-static",
		"functions": [
			{"name": "entry_main", "va": "0x140002FA0", "size": "0x240"},
			{"name": "kern_high", "va": 18446735277921949304, "size": 64}
		],
		"symbols": [
			{"name": "g_target_tbl", "kind": "data", "va": "0x1406C2690", "size": 256},
			{"name": "g_num_sym", "kind": "data", "va": 5375796968}
		],
		"xrefs": [
			{"from_symbol": "entry_main", "from_va": "0x140002FA0", "to_symbol": "g_target_tbl", "to_va": "0x1406C2690", "kind": "data_read"}
		]
	}`)
	b, err := ParseAnalysisImport("", raw, nil)
	if err != nil {
		t.Fatalf("ParseAnalysisImport failed: %v", err)
	}
	if len(b.Symbols) != 4 || len(b.Xrefs) != 1 {
		t.Fatalf("expected 4 symbols & 1 xref, got %d / %d", len(b.Symbols), len(b.Xrefs))
	}
	if b.Symbols[0].VA == nil || *b.Symbols[0].VA != 0x140002FA0 || b.Symbols[0].Size != 0x240 {
		t.Fatalf("fn[0] bad VA/size: %+v", b.Symbols[0])
	}
	// Verify >2^53 uint64 preserved with full 64-bit precision (no float64 rounding!)
	if b.Symbols[1].VA == nil || *b.Symbols[1].VA != 0xfffff80012345678 {
		t.Fatalf("fn[1] lost 64-bit precision: got %#x want 0xfffff80012345678", *b.Symbols[1].VA)
	}
	if b.Symbols[2].VA == nil || *b.Symbols[2].VA != 0x1406C2690 {
		t.Fatalf("sym[0] bad hex VA: %+v", b.Symbols[2])
	}
	if b.Symbols[3].VA == nil || *b.Symbols[3].VA != 5375796968 {
		t.Fatalf("sym[1] bad uint64 VA: %+v", b.Symbols[3])
	}
	if b.Xrefs[0].FromVA == nil || *b.Xrefs[0].FromVA != 0x140002FA0 || b.Xrefs[0].ToVA == nil || *b.Xrefs[0].ToVA != 0x1406C2690 {
		t.Fatalf("xref[0] bad hex VAs: %+v", b.Xrefs[0])
	}
}
