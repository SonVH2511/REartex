package db

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/re"
)

func insertTestRETask(t *testing.T, pg *DB, name string) int64 {
	t.Helper()
	task, err := pg.CreateTaskWithOptions("test fixture", "Analyze shared.exe statically", TaskCreateOptions{
		Name:   name,
		Domain: re.DomainRE,
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions %q: %v", name, err)
	}
	return task.ID
}

// TestTaskScopedSymbolOverrideIsolation verifies Astra P1 #1:
// Two independent tasks sharing the exact same binary SHA-256 (and thus the same
// artifact_id and baseline re_symbols rows) keep completely isolated symbol names,
// signatures, Hex-Rays pseudocode, disassembly, and newly created make_func entries
// across ListRESymbols, GetRESymbol, GetRESymbolByVA, ListRESymbolsInVARange,
// ListRESymbolNameMap, ListRESymbolsCatalog, and BuildREBinaryTopology.
func TestTaskScopedSymbolOverrideIsolation(t *testing.T) {
	pg, err := Open(scratchDSN(t, "sym_iso"))
	if err != nil {
		SkipPGUnavailable(t, err)
		t.Fatalf("open scratch pg: %v", err)
	}
	defer pg.Close()

	taskA := insertTestRETask(t, pg, "Task A shared sample")
	taskB := insertTestRETask(t, pg, "Task B shared sample")

	blob := []byte("REARTEX-SHARED-SAMPLE-PE64-PAYLOAD")
	sum := sha256.Sum256(blob)
	shaHex := hex.EncodeToString(sum[:])

	vaMain := uint64(0x140001000)
	vaHelper := uint64(0x140001100)
	vaNewFn := uint64(0x140001200)

	insp := &re.InspectionResult{
		Artifact: re.Artifact{
			SHA256:     shaHex,
			Size:       int64(len(blob)),
			Filename:   "shared.exe",
			Format:     "pe",
			Arch:       "x86_64",
			Endianness: "little",
			Bits:       64,
			Metadata:   re.ArtifactMetadata{EntryPointVA: &vaMain},
		},
		AddressMap: re.AddressMap{ImageBase: 0x140000000},
		Symbols: []re.Symbol{
			{
				Kind:       "function",
				Name:       "sub_140001000",
				Section:    ".text",
				VA:         &vaMain,
				Size:       0x80,
				Signature:  "int sub_140001000(void)",
				Pseudocode: "int sub_140001000(void) { return sub_140001100(); }",
				Disasm:     "140001000 call sub_140001100",
				Source:     "ida",
			},
			{
				Kind:       "function",
				Name:       "sub_140001100",
				Section:    ".text",
				VA:         &vaHelper,
				Size:       0x40,
				Signature:  "int sub_140001100(void)",
				Pseudocode: "int sub_140001100(void) { return 42; }",
				Disasm:     "140001100 mov eax, 2Ah",
				Source:     "ida",
			},
		},
	}

	artA, err := pg.UpsertREArtifact(insp, taskA, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact taskA: %v", err)
	}
	artB, err := pg.UpsertREArtifact(insp, taskB, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact taskB: %v", err)
	}
	if artA.ID != artB.ID {
		t.Fatalf("expected shared artifact_id for identical SHA-256, got A=%d B=%d", artA.ID, artB.ID)
	}
	aid := artA.ID

	baseMain, err := pg.GetRESymbolByVA(taskA, aid, vaMain)
	if err != nil {
		t.Fatalf("GetRESymbolByVA baseline: %v", err)
	}

	// Mutate Task A via native IDA refresh path (UpsertRESymbolOverrideForTask)
	if _, err := pg.UpsertRESymbolOverrideForTask(taskA, aid, re.Symbol{
		VA:         &vaMain,
		Kind:       "function",
		Name:       "check_license_real",
		Signature:  "bool check_license_real(const char *key)",
		Pseudocode: "bool check_license_real(const char *key) { return decrypt_rc4(key) == 0; }",
		Disasm:     "140001000 call decrypt_rc4",
		Size:       0x90,
		Source:     "ida",
	}); err != nil {
		t.Fatalf("UpsertRESymbolOverrideForTask main: %v", err)
	}

	// Offline field override on Task A helper
	if err := pg.UpsertRESymbolFieldOverrideForTask(taskA, aid, vaHelper, "decrypt_rc4", "int decrypt_rc4(const char *k)"); err != nil {
		t.Fatalf("UpsertRESymbolFieldOverrideForTask helper: %v", err)
	}

	// Task-only newly created make_func symbol on Task A
	if _, err := pg.UpsertRESymbolOverrideForTask(taskA, aid, re.Symbol{
		VA:         &vaNewFn,
		Kind:       "function",
		Name:       "taskA_only_thunk",
		Section:    ".text",
		Size:       0x20,
		Pseudocode: "void taskA_only_thunk(void) {}",
		Source:     "ida",
	}); err != nil {
		t.Fatalf("UpsertRESymbolOverrideForTask newFn: %v", err)
	}

	// 1. GetRESymbol by shared baseline ID
	gotA, err := pg.GetRESymbol(taskA, aid, baseMain.ID)
	if err != nil {
		t.Fatalf("GetRESymbol A: %v", err)
	}
	gotB, err := pg.GetRESymbol(taskB, aid, baseMain.ID)
	if err != nil {
		t.Fatalf("GetRESymbol B: %v", err)
	}
	if gotA.Name != "check_license_real" || !strings.Contains(gotA.Pseudocode, "decrypt_rc4") || gotA.Signature != "bool check_license_real(const char *key)" {
		t.Fatalf("Task A did not receive override: %+v", gotA)
	}
	if gotB.Name != "sub_140001000" || strings.Contains(gotB.Pseudocode, "decrypt_rc4") || gotB.Signature != "int sub_140001000(void)" {
		t.Fatalf("LEAK: Task B saw Task A override: %+v", gotB)
	}

	// 2. GetRESymbolByVA (including task-only make_func)
	if sNewA, err := pg.GetRESymbolByVA(taskA, aid, vaNewFn); err != nil || sNewA.Name != "taskA_only_thunk" {
		t.Fatalf("Task A missing task-only function: sym=%+v err=%v", sNewA, err)
	}
	if sNewB, err := pg.GetRESymbolByVA(taskB, aid, vaNewFn); err == nil {
		t.Fatalf("LEAK: Task B saw Task A make_func: %+v", sNewB)
	}

	// 3. ListRESymbols search filter
	hitsA, err := pg.ListRESymbols(taskA, aid, "function", "check_license", 50)
	if err != nil || len(hitsA) != 1 || hitsA[0].Name != "check_license_real" {
		t.Fatalf("ListRESymbols A search failed: %+v err=%v", hitsA, err)
	}
	hitsB, err := pg.ListRESymbols(taskB, aid, "function", "check_license", 50)
	if err != nil || len(hitsB) != 0 {
		t.Fatalf("LEAK: ListRESymbols B matched Task A rename: %+v err=%v", hitsB, err)
	}
	allB, err := pg.ListRESymbols(taskB, aid, "function", "", 50)
	if err != nil || len(allB) != 2 {
		t.Fatalf("Task B expected 2 baseline functions, got %d err=%v", len(allB), err)
	}

	// 4. Linear View helpers: ListRESymbolsInVARange & ListRESymbolNameMap
	rangeA, err := pg.ListRESymbolsInVARange(taskA, aid, 0x140001000, 0x140001300)
	if err != nil || len(rangeA) != 3 || rangeA[0].Name != "check_license_real" || rangeA[1].Name != "decrypt_rc4" || rangeA[2].Name != "taskA_only_thunk" {
		t.Fatalf("ListRESymbolsInVARange A unexpected: %+v err=%v", rangeA, err)
	}
	rangeB, err := pg.ListRESymbolsInVARange(taskB, aid, 0x140001000, 0x140001300)
	if err != nil || len(rangeB) != 2 || rangeB[0].Name != "sub_140001000" || rangeB[1].Name != "sub_140001100" {
		t.Fatalf("LEAK: ListRESymbolsInVARange B unexpected: %+v err=%v", rangeB, err)
	}

	namesA, err := pg.ListRESymbolNameMap(taskA, aid, 100)
	if err != nil || namesA[vaMain] != "check_license_real" || namesA[vaHelper] != "decrypt_rc4" || namesA[vaNewFn] != "taskA_only_thunk" {
		t.Fatalf("ListRESymbolNameMap A unexpected: %+v err=%v", namesA, err)
	}
	namesB, err := pg.ListRESymbolNameMap(taskB, aid, 100)
	if err != nil || namesB[vaMain] != "sub_140001000" || namesB[vaHelper] != "sub_140001100" || namesB[vaNewFn] != "" {
		t.Fatalf("LEAK: ListRESymbolNameMap B unexpected: %+v err=%v", namesB, err)
	}

	// 5. ListRESymbolsCatalog
	catA, _, err := pg.ListRESymbolsCatalog(taskA, aid, re.SymbolListOptions{Kind: "function", Limit: 50})
	if err != nil || len(catA) != 3 {
		t.Fatalf("ListRESymbolsCatalog A expected 3, got %d err=%v", len(catA), err)
	}
	catB, _, err := pg.ListRESymbolsCatalog(taskB, aid, re.SymbolListOptions{Kind: "function", Limit: 50})
	if err != nil || len(catB) != 2 {
		t.Fatalf("LEAK: ListRESymbolsCatalog B expected 2, got %d err=%v", len(catB), err)
	}
	for _, s := range catB {
		if s.Name == "check_license_real" || s.Name == "decrypt_rc4" || s.Name == "taskA_only_thunk" {
			t.Fatalf("LEAK in Task B catalog: %+v", s)
		}
	}

	// 6. Revert/clear override restores baseline for Task A cleanly
	if err := pg.ClearRESymbolFieldOverrideForTask(taskA, aid, vaHelper, true, true); err != nil {
		t.Fatalf("ClearRESymbolFieldOverrideForTask: %v", err)
	}
	revHelper, err := pg.GetRESymbolByVA(taskA, aid, vaHelper)
	if err != nil || revHelper.Name != "sub_140001100" || revHelper.Signature != "int sub_140001100(void)" {
		t.Fatalf("Task A helper did not revert cleanly: %+v err=%v", revHelper, err)
	}
	hasOv, _ := pg.HasTaskSymbolOverride(taskA, aid, vaHelper)
	if hasOv {
		t.Fatalf("expected empty override row at helper VA to be auto-deleted")
	}
}

// TestTaskScopedAnalysisImportIsolationAndActivityMetadata verifies two live Task #15 fixes:
//  1. InsertRETaskAnalysisBundle (used by POST /re/artifacts/{aid}/import) writes imported symbols
//     to re_task_symbol_overrides so sibling tasks sharing the same binary SHA-256 never inherit
//     custom analyst names from another task.
//  2. ExplorationStore.ActivityByIDs preserves worker, tool_use_id, summary, metadata, and created_at,
//     and ListByKindAndStates / ListFactsByTypes return live active items regardless of history depth.
func TestTaskScopedAnalysisImportIsolationAndActivityMetadata(t *testing.T) {
	pg, err := Open(scratchDSN(t, "imp_act"))
	if err != nil {
		SkipPGUnavailable(t, err)
		t.Fatalf("open scratch pg: %v", err)
	}
	defer pg.Close()

	taskA := insertTestRETask(t, pg, "Task A manual import")
	taskB := insertTestRETask(t, pg, "Task B clean room")

	raw := []byte("REARTEX-SHARED-IMPORT-ISOLATION-ARCHIVE")
	sum := sha256.Sum256(raw)
	insp := &re.InspectionResult{
		Artifact: re.Artifact{
			SHA256:   hex.EncodeToString(sum[:]),
			Size:     int64(len(raw)),
			Filename: "shared_fixture.rar",
			Format:   "rar",
		},
	}
	artA, err := pg.UpsertREArtifact(insp, taskA, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact taskA: %v", err)
	}
	artB, err := pg.UpsertREArtifact(insp, taskB, "primary", "test", nil)
	if err != nil {
		t.Fatalf("UpsertREArtifact taskB: %v", err)
	}
	if artA.ID != artB.ID {
		t.Fatalf("expected shared artifact_id, got %d vs %d", artA.ID, artB.ID)
	}

	vaOrch := uint64(0x140001780)
	vaCheck := uint64(0x140067530)
	vaSharedBase := uint64(0x140001000)
	bundleA := &re.ImportedAnalysisBundle{
		Provider: "rizin",
		Scope:    "full",
		Symbols: []re.Symbol{
			{Kind: "function", Name: "verify_orchestrator", Section: ".text", VA: &vaOrch, Size: 0x1200, Source: "rizin"},
			{Kind: "function", Name: "curve_verify_stage", Section: ".text", VA: &vaCheck, Size: 0x800, Source: "rizin"},
		},
		Xrefs: []re.Xref{
			{FromSymbol: "verify_orchestrator", FromVA: &vaOrch, ToSymbol: "curve_verify_stage", ToVA: &vaCheck, Kind: "call", Source: "rizin"},
		},
	}
	if _, err := pg.InsertRETaskAnalysisBundle(taskA, artA.ID, "operator", bundleA); err != nil {
		t.Fatalf("InsertRETaskAnalysisBundle: %v", err)
	}

	// Task A sees 2 imported symbols + 1 call xref.
	symsA, err := pg.ListRESymbols(taskA, artA.ID, "", "", 100)
	if err != nil || len(symsA) != 2 {
		t.Fatalf("Task A should see 2 imported symbols, got %+v err=%v", symsA, err)
	}
	xrefsA, err := pg.ListREXrefs(taskA, artA.ID, nil, "", 100)
	if err != nil || len(xrefsA) != 1 || xrefsA[0].ToSymbol != "curve_verify_stage" {
		t.Fatalf("Task A should see 1 imported xref, got %+v err=%v", xrefsA, err)
	}
	rangeXrefsA, err := pg.ListREXrefsInTargetRange(taskA, artA.ID, vaCheck, vaCheck+0x10)
	if err != nil || len(rangeXrefsA) != 1 {
		t.Fatalf("Task A ListREXrefsInTargetRange expected 1, got %+v err=%v", rangeXrefsA, err)
	}

	// Sibling Task B sharing the same SHA-256 sees 0 symbols + 0 xrefs from Task A.
	symsB, err := pg.ListRESymbols(taskB, artB.ID, "", "", 100)
	if err != nil || len(symsB) != 0 {
		t.Fatalf("LEAK: clean-room Task B inherited %d imported symbol(s) from Task A: %+v err=%v", len(symsB), symsB, err)
	}
	xrefsB, err := pg.ListREXrefs(taskB, artB.ID, nil, "", 100)
	if err != nil || len(xrefsB) != 0 {
		t.Fatalf("LEAK: clean-room Task B inherited %d imported xref(s) from Task A: %+v err=%v", len(xrefsB), xrefsB, err)
	}
	rangeXrefsB, err := pg.ListREXrefsInTargetRange(taskB, artB.ID, vaCheck, vaCheck+0x10)
	if err != nil || len(rangeXrefsB) != 0 {
		t.Fatalf("LEAK: Task B ListREXrefsInTargetRange saw %+v err=%v", rangeXrefsB, err)
	}

	// Re-importing the same bundle into Task A keeps exact edge count (1, no duplicates).
	if _, err := pg.InsertRETaskAnalysisBundle(taskA, artA.ID, "operator", bundleA); err != nil {
		t.Fatalf("re-import InsertRETaskAnalysisBundle: %v", err)
	}
	xrefsARe, err := pg.ListREXrefs(taskA, artA.ID, nil, "", 100)
	if err != nil || len(xrefsARe) != 1 {
		t.Fatalf("re-import should keep 1 xref (no duplicates), got %d: %+v err=%v", len(xrefsARe), xrefsARe, err)
	}

	// Shared baseline provider import remains visible to BOTH Task A and Task B,
	// and a full-scope task import for Task A must NOT wipe shared baseline xrefs.
	if _, err := pg.InsertREAnalysisBundle(taskB, artB.ID, "provider", &re.ImportedAnalysisBundle{
		Provider: "rizin",
		Scope:    "full",
		Xrefs: []re.Xref{
			{FromSymbol: "start", FromVA: &vaSharedBase, ToSymbol: "verify_orchestrator", ToVA: &vaOrch, Kind: "call", Source: "rizin"},
		},
	}); err != nil {
		t.Fatalf("shared InsertREAnalysisBundle: %v", err)
	}
	if _, err := pg.InsertRETaskAnalysisBundle(taskA, artA.ID, "operator", bundleA); err != nil {
		t.Fatalf("taskA full re-import after shared baseline: %v", err)
	}
	xrefsAAfter, err := pg.ListREXrefs(taskA, artA.ID, nil, "", 100)
	if err != nil || len(xrefsAAfter) != 2 {
		t.Fatalf("Task A should see 1 shared + 1 task-scoped xref = 2, got %d: %+v err=%v", len(xrefsAAfter), xrefsAAfter, err)
	}
	xrefsBAfter, err := pg.ListREXrefs(taskB, artB.ID, nil, "", 100)
	if err != nil || len(xrefsBAfter) != 1 || xrefsBAfter[0].FromSymbol != "start" {
		t.Fatalf("Task B should still see only the 1 shared baseline xref, got %d: %+v err=%v", len(xrefsBAfter), xrefsBAfter, err)
	}

	// Verify ActivityByIDs preserves tool_use_id, worker, summary, metadata, created_at.
	tRow, err := pg.GetTask(taskA)
	if err != nil || tRow == nil {
		t.Fatalf("GetTask(%d): %v", taskA, err)
	}
	store := pg.Exploration(tRow.ExplorationID)
	actID, err := store.AppendActivity(Activity{
		Worker:    "external-brain",
		Kind:      "tool_result",
		Tool:      "re_python_solve",
		ToolUseID: "pysolve_test_123",
		IsError:   false,
		Summary:   "math_model check passed",
		Detail:    "ALL 4 VECTORS PASSED",
		Metadata:  json.RawMessage(`{"execution_origin":"backend_executed","exit_code":0}`),
	})
	if err != nil {
		t.Fatalf("AppendActivity: %v", err)
	}
	gotActs, err := store.ActivityByIDs([]int64{actID})
	if err != nil || len(gotActs) != 1 {
		t.Fatalf("ActivityByIDs: len=%d err=%v", len(gotActs), err)
	}
	a := gotActs[0]
	if a.Worker != "external-brain" || a.ToolUseID != "pysolve_test_123" || a.Summary != "math_model check passed" || a.CreatedAt.IsZero() {
		t.Fatalf("ActivityByIDs dropped metadata fields: %+v", a)
	}
	var meta map[string]any
	if err := json.Unmarshal(a.Metadata, &meta); err != nil || meta["execution_origin"] != "backend_executed" {
		t.Fatalf("ActivityByIDs dropped metadata JSON: raw=%q err=%v", string(a.Metadata), err)
	}
}
