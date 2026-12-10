package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/Autumn-27/artex/re"
)

func TestTopologyHelperExtractors(t *testing.T) {
	syms := extractSymNames("Caller sub_6AF5A3 registers callback sub_6AF78D from main")
	if len(syms) != 3 {
		t.Fatalf("unexpected syms: %#v", syms)
	}
	role := inferFunctionRole("sub_4F1B55", 512, false, 6, []string{"g_signal_connect_data", "webkit_download_get_destination"}, nil, "")
	if role != "WebView / GUI Bridge" {
		t.Fatalf("expected WebView / GUI Bridge, got %q", role)
	}
	ipcRole := inferFunctionRole("sub_6AF78D", 640, false, 8, nil, []string{"plugin:neon|e"}, "")
	if ipcRole != "IPC / Command Router" {
		t.Fatalf("expected IPC / Command Router, got %q", ipcRole)
	}
	if cat := classifyAPICategory("g_signal_connect_data"); cat != "IPC / Signal API" {
		t.Fatalf("unexpected API category: %q", cat)
	}
}

// TestREBinaryTopologyFixtureAndVerifiedCount replaces the legacy local-DB smoke test
// with a self-contained PostgreSQL fixture (compatible with CI's ARTEX_PG_DSN):
//   - Verifies Binary Topology emits no synthetic finding nodes or proves edges
//   - Verifies a hypothesis annotation does NOT inflate Stats.Verified / AnalysisState="verified"
//   - Verifies focused 2-hop mode and ListRESymbolsCatalog return consistent symbols
//   - Verifies full-scope xref import with 0 xrefs clears prior xrefs for that provider
func TestREBinaryTopologyFixtureAndVerifiedCount(t *testing.T) {
	pg, err := Open(scratchDSN(t, "topo_fix"))
	if err != nil {
		SkipPGUnavailable(t, err)
		t.Fatalf("open scratch pg: %v", err)
	}
	defer pg.Close()

	taskID := insertTestRETask(t, pg, "Topology Self-Contained Fixture")
	raw := []byte("REARTEX-TOPO-FIXTURE-ELF64")
	sum := sha256.Sum256(raw)

	vaEntry := uint64(0x401000)
	vaCheck := uint64(0x401100)
	vaHook := uint64(0x401200)

	am := re.AddressMap{ImageBase: 0x400000}
	art, err := pg.UpsertREArtifact(&re.InspectionResult{
		Artifact: re.Artifact{
			SHA256:     hex.EncodeToString(sum[:]),
			Size:       int64(len(raw)),
			Filename:   "fixture.elf",
			Format:     "elf",
			Arch:       "x86_64",
			Endianness: "little",
			Bits:       64,
			Metadata:   re.ArtifactMetadata{EntryPointVA: &vaEntry},
		},
		AddressMap: am,
		Symbols: []re.Symbol{
			{Kind: "function", Name: "main", Section: ".text", VA: &vaEntry, Size: 0x80, Pseudocode: "int main() { return sub_401100(); }", Source: "ida"},
			{Kind: "function", Name: "sub_401100", Section: ".text", VA: &vaCheck, Size: 0x60, Pseudocode: "int sub_401100() { return sub_401200(); }", Source: "ida"},
			{Kind: "function", Name: "sub_401200", Section: ".text", VA: &vaHook, Size: 0x40, Pseudocode: "int sub_401200() { return 0; }", Source: "ida"},
		},
	}, taskID, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact: %v", err)
	}

	// Import initial xrefs (provider="ida", scope="full")
	if _, err := pg.InsertREAnalysisBundle(taskID, art.ID, "test", &re.ImportedAnalysisBundle{
		Provider: "ida",
		Scope:    "full",
		Xrefs: []re.Xref{
			{FromVA: &vaEntry, FromSymbol: "main", ToVA: &vaCheck, ToSymbol: "sub_401100", Kind: "call", Source: "ida"},
			{FromVA: &vaCheck, FromSymbol: "sub_401100", ToVA: &vaHook, ToSymbol: "sub_401200", Kind: "call", Source: "ida"},
		},
	}); err != nil {
		t.Fatalf("InsertREAnalysisBundle initial: %v", err)
	}

	// Add a hypothesis annotation ONLY (must NOT count as verified!)
	if _, err := pg.CreateREAnnotation(re.Annotation{
		TaskID:     taskID,
		ArtifactID: art.ID,
		VA:         &vaCheck,
		Label:      "crypto-suspect",
		Comment:    "hypothesis only: may check key",
		Status:     "hypothesis",
	}); err != nil {
		t.Fatalf("CreateREAnnotation hypothesis: %v", err)
	}

	topo, err := pg.BuildREBinaryTopology(taskID, art.ID, nil, raw, &am)
	if err != nil {
		t.Fatalf("BuildREBinaryTopology: %v", err)
	}
	for _, n := range topo.Nodes {
		if n.Kind == "finding" {
			t.Fatalf("unexpected synthetic finding node %q in Binary Topology", n.Key)
		}
		if n.VA != nil && *n.VA == vaCheck && n.AnalysisState == "verified" {
			t.Fatalf("hypothesis-only function must NOT have AnalysisState=verified: %+v", n)
		}
	}
	for _, e := range topo.Edges {
		if e.Kind == "finding" || e.Label == "proves" {
			t.Fatalf("unexpected finding/proves edge %+v in Binary Topology", e)
		}
	}
	if topo.Stats.VerifiedNodes != 0 {
		t.Fatalf("expected 0 verified nodes when only a hypothesis exists, got %d", topo.Stats.VerifiedNodes)
	}

	focused, err := pg.BuildREBinaryTopology(taskID, art.ID, &vaCheck, raw, &am)
	if err != nil || len(focused.Nodes) == 0 {
		t.Fatalf("BuildREBinaryTopology focused failed: nodes=%d err=%v", len(focused.Nodes), err)
	}

	syms, counts, err := pg.ListRESymbolsCatalog(taskID, art.ID, re.SymbolListOptions{Sort: "priority", Limit: 15})
	if err != nil || len(syms) != 3 || counts.Total < 3 {
		t.Fatalf("ListRESymbolsCatalog unexpected: len=%d counts=%+v err=%v", len(syms), counts, err)
	}

	// Astra audit edge case: full-scope import with 0 xrefs MUST clear stale xrefs for that provider
	if _, err := pg.InsertREAnalysisBundle(taskID, art.ID, "test", &re.ImportedAnalysisBundle{
		Provider: "ida",
		Scope:    "full",
		Xrefs:    []re.Xref{},
	}); err != nil {
		t.Fatalf("InsertREAnalysisBundle empty full scope: %v", err)
	}
	var remaining int
	if err := pg.QueryRow(`SELECT count(*) FROM re_xrefs WHERE artifact_id = $1 AND source = 'ida'`, art.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("expected 0 remaining ida xrefs after full-scope 0-xref import, got %d", remaining)
	}
}
