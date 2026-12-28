package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, run)
}

func rwTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, run)
}

// SetDomain configures the task domain ("pentest" default | "re"), RE profile,
// PG handle, and content-addressed read-only artifact blob store on ToolSet.
func (t *ToolSet) SetDomain(domain string, profile re.Profile, pg *db.DB, blobs *re.BlobStore) {
	t.domain = re.NormalizeDomain(domain)
	t.reProfile = profile.Normalized()
	t.reDB = pg
	t.reBlobs = blobs
}

// IsREDomain reports whether this ToolSet is running inside a Reverse Engineering task.
func (t *ToolSet) IsREDomain() bool {
	return t.domain == re.DomainRE
}

// REWorkerTools returns the native static binary analysis + shared graph/finding
// write-back tools exposed to a worker on an RE task (omitting Pentest HTTP/scanner/credential tools).
func (t *ToolSet) REWorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.reListArtifacts(),
		t.reInspectArtifact(),
		t.reTranslateAddress(),
		t.reSearchStrings(),
		t.reReadBytes(),
		t.reListSymbols(),
		t.reGetSymbol(),
		t.reListXrefs(),
		t.reAnnotate(),
		t.reListAnnotations(),
		t.reIDBApplyOps(),
		t.reIDBSessionExec(),
		t.reImportAnalysis(),
		t.reExtractArchive(),
		t.reRunStaticProvider(),
		t.rePythonSolve(),
		t.rePythonSolveStart(),
		t.rePythonSolveStatus(),
		t.rePythonSolveCancel(),
		t.reBindFindingArtifact(),
		t.reDiagnoseProviders(),
		t.reListMalwareDossier(),
		t.reRecordIOC(),
		t.reRecordC2Command(),
		t.reGetFlowGraph(),
		t.reSetFlowGraph(),
		t.reGetReportFlow(),
		t.reSetReportFlow(),
		t.reUploadReportFlowImage(),
		t.reSeedReportFlow(),
		t.reCapturePoC(),
		t.reRenderWorldMap(),
		t.reSaveClientReport(),
		t.reTILookup(),
		t.reRecordIntelSource(),
		t.reRecordIntelClaim(),
		t.reValidateReportCitations(),
		t.recordFact(),
		t.addFinding(),
		t.listFindings(),
		t.nodeDetail(),
		t.searchAllWorkerTraces(),
		t.getWorkerTrace(),
	}
}

// REPlannerTools returns the planner tool set for an RE task (shared graph/intent/goal
// orchestration + read-only RE artifact/symbol/annotation inspection).
func (t *ToolSet) REPlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(),
		t.listFindings(),
		t.listFacts(),
		t.nodeDetail(),
		t.expandDigest(),
		t.getWorkerOutput(),
		t.getWorkerTrace(),
		t.searchAllWorkerTraces(),
		t.listGoals(),
		t.addIntent(),
		t.recordFact(),
		t.proveGoal(),
		t.goalMet(),
		t.killWorkTool(),
		t.steerWorkTool(),
		t.addFinding(),
		t.reListArtifacts(),
		t.reInspectArtifact(),
		t.reListSymbols(),
		t.reGetSymbol(),
		t.reListXrefs(),
		t.reListAnnotations(),
		t.rePythonSolveStatus(),
		t.reBindFindingArtifact(),
		t.reDiagnoseProviders(),
		t.reListMalwareDossier(),
		t.reGetFlowGraph(),
		t.reGetReportFlow(),
		t.reValidateReportCitations(),
	}
}

// REMainAgentTools returns the main-agent human interface tool set for an RE task.
func (t *ToolSet) REMainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(),
		t.listFindings(),
		t.listFacts(),
		t.nodeDetail(),
		t.expandDigest(),
		t.getWorkerOutput(),
		t.getWorkerTrace(),
		t.searchAllWorkerTraces(),
		t.addHint(),
		t.addIntent(),
		t.steerWorkTool(),
		t.setGoals(),
		t.setConstraints(),
		t.recordFact(),
		t.addFinding(),
		t.reListArtifacts(),
		t.reInspectArtifact(),
		t.reTranslateAddress(),
		t.reSearchStrings(),
		t.reReadBytes(),
		t.reListSymbols(),
		t.reGetSymbol(),
		t.reListXrefs(),
		t.reAnnotate(),
		t.reListAnnotations(),
		t.reIDBApplyOps(),
		t.reIDBSessionExec(),
		t.reImportAnalysis(),
		t.reExtractArchive(),
		t.reRunStaticProvider(),
		t.rePythonSolve(),
		t.rePythonSolveStart(),
		t.rePythonSolveStatus(),
		t.rePythonSolveCancel(),
		t.reBindFindingArtifact(),
		t.reDiagnoseProviders(),
		t.reListMalwareDossier(),
		t.reRecordIOC(),
		t.reRecordC2Command(),
		t.reGetFlowGraph(),
		t.reSetFlowGraph(),
		t.reGetReportFlow(),
		t.reSetReportFlow(),
		t.reUploadReportFlowImage(),
		t.reSeedReportFlow(),
		t.reCapturePoC(),
		t.reRenderWorldMap(),
		t.reSaveClientReport(),
		t.reTILookup(),
		t.reRecordIntelSource(),
		t.reRecordIntelClaim(),
		t.reValidateReportCitations(),
	}
}

func (t *ToolSet) requireREStore() error {
	if t.reDB == nil {
		return fmt.Errorf("RE database store is unavailable in this context")
	}
	if t.taskID <= 0 {
		return fmt.Errorf("RE artifact tools require an active task scope")
	}
	return nil
}

func (t *ToolSet) getREBinaryAttribution(artID int64, art *re.Artifact, am *re.AddressMap) *re.BinaryAttributionReport {
	if t.reDB == nil || art == nil {
		return nil
	}
	if cached := re.GetCachedBinaryAttribution(art.SHA256); cached != nil {
		return cached
	}
	var raw []byte
	if t.reBlobs != nil {
		raw, _ = t.reBlobs.ReadVerified(art.SHA256)
	}
	rep, err := t.reDB.ComputeREBinaryAttribution(t.taskID, artID, raw, am)
	if err != nil {
		return nil
	}
	return rep
}

// formatLibraryAttributionNotice returns a calibrated prioritization notice for
// symbols classified as native_lib. It explicitly distinguishes heuristic
// cluster attribution (derived) from direct anchors (observed) and reminds the
// worker to inspect the relevant slice when data flow or xrefs lead directly
// to a value consumed by the caller/checker.
func formatLibraryAttributionNotice(owner, reason, confidence string) string {
	ownerLabel := strings.TrimSpace(owner)
	if ownerLabel == "" {
		ownerLabel = "static runtime/library"
	}
	reasonLabel := strings.TrimSpace(reason)
	if reasonLabel == "" {
		reasonLabel = "unattributed"
	}
	confLabel := strings.TrimSpace(confidence)
	if confLabel == "" {
		confLabel = "unknown"
	}
	isClusterDerived := confLabel == re.ConfidenceDerived ||
		reasonLabel == "linker_cluster" ||
		reasonLabel == "adjacent_lib_cluster" ||
		reasonLabel == "std_cluster"
	if isClusterDerived {
		return fmt.Sprintf(
			"PRIORITIZATION NOTICE — native_lib (%s, reason=%s, confidence=%s): Attributed by linker address proximity, NOT direct proof of unmodified library code. A stripped callback, hook, or custom routine can live inside a library cluster. Deprioritize generic boilerplate, BUT if an execution trace, xref, or producer-consumer data flow shows this function writes to the compared buffer or produces a caller-consumed value, read the specific slice responsible for that value; otherwise pivot to callers or registered callbacks.",
			ownerLabel, reasonLabel, confLabel,
		)
	}
	return fmt.Sprintf(
		"PRIORITIZATION NOTICE — native_lib (%s, reason=%s, confidence=%s): Direct evidence links this function to static library code. Treat internal boilerplate as low priority and prefer tracing callers/callbacks back to application logic — UNLESS data flow or a trace leads directly here as the producer/writer of a compared buffer or caller-consumed value (e.g., a modified or hooked runtime routine), in which case inspect only the relevant slice.",
		ownerLabel, reasonLabel, confLabel,
	)
}

func (t *ToolSet) reListArtifacts() actool.CoreTool {
	return roTool("re_list_artifacts",
		"List all read-only binary, package, or firmware artifacts authorized for the current RE task, including SHA-256, format, architecture, word size, role, and provenance.",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			arts, err := t.reDB.ListTaskArtifacts(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			compact := make([]map[string]any, 0, len(arts))
			for _, a := range arts {
				compact = append(compact, map[string]any{
					"artifact_id":       a.ID,
					"artifact_key":      a.ArtifactKey,
					"filename":          a.Filename,
					"sha256":            a.SHA256,
					"size":              a.Size,
					"format":            a.Format,
					"category":          a.Metadata.Category,
					"subtype":           a.Metadata.Subtype,
					"arch":              a.Arch,
					"bits":              a.Bits,
					"endianness":        a.Endianness,
					"embedded_runtimes": a.Metadata.EmbeddedRuntimes,
					"role":              a.Role,
					"provenance":        a.Provenance,
				})
			}
			return jsonResult(map[string]any{"count": len(compact), "artifacts": compact})
		})
}

func (t *ToolSet) reInspectArtifact() actool.CoreTool {
	return roTool("re_inspect_artifact",
		"Inspect complete static metadata of an authorized task artifact (hashes, image base, entry point VA/RVA/file_offset, sections, segments, hardening mitigations, imports, exports, Go/Rust/.NET metadata, analysis records, AND a static library_attribution VA map separating author/user code from statically linked Rust crates / C++ engines / stdlib) without executing it.",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id from re_list_artifacts"),
		}, "artifact_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			if artID <= 0 {
				return actool.Errorf("artifact_id is required"), nil
			}
			art, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			analyses, _ := t.reDB.ListREAnalysisRecords(t.taskID, artID)
			out := map[string]any{
				"artifact":         art,
				"analysis_records": analyses,
			}
			if attr := t.getREBinaryAttribution(artID, art, am); attr != nil && attr.Summary.TotalFunctions > 0 {
				out["library_attribution"] = attr.Summary
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) reTranslateAddress() actool.CoreTool {
	return roTool("re_translate_address",
		"Translate a binary coordinate between VA (virtual address), RVA (relative virtual address), and file_offset using the artifact's exact segment/section map, flagging BSS zero-fill or unmapped regions.",
		obj(map[string]any{
			"artifact_id":  idp("task-authorized artifact_id"),
			"address_kind": str("input coordinate kind: va | rva | file_offset"),
			"address":      str("hexadecimal (e.g. 0x180001000) or decimal coordinate"),
			"size":         intp("optional span size in bytes (default 1)"),
		}, "artifact_id", "address_kind", "address"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID  json.RawMessage `json:"artifact_id"`
				AddressKind string          `json:"address_kind"`
				Address     string          `json:"address"`
				Size        int             `json:"size"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			if artID <= 0 {
				return actool.Errorf("artifact_id is required"), nil
			}
			_, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			_, val, err := re.ParseAddressString(a.Address)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			sz := uint64(1)
			if a.Size > 0 {
				sz = uint64(a.Size)
			}
			coords, trErr := am.Translate(re.AddressKind(strings.ToLower(strings.TrimSpace(a.AddressKind))), val, sz)
			out := map[string]any{
				"artifact_id": artID,
				"coordinates": coords,
			}
			if trErr != nil {
				out["mapping_warning"] = trErr.Error()
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) reSearchStrings() actool.CoreTool {
	return roTool("re_search_strings",
		"Search printable ASCII and optional UTF-16LE strings inside an authorized task artifact's read-only bytes, returning exact file_offset, VA, RVA, and owning section. Strings are untrusted artifact data.",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id"),
			"query":       str("substring or regex pattern to filter strings (optional)"),
			"is_regex":    map[string]any{"type": "boolean", "description": "treat query as case-insensitive regular expression"},
			"utf16le":     map[string]any{"type": "boolean", "description": "also scan UTF-16LE wide strings (recommended for PE/.NET/UEFI)"},
			"min_len":     intp("minimum character length (default 4)"),
			"max_items":   intp("maximum strings returned (default 100, max 2000)"),
		}, "artifact_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				Query      string          `json:"query"`
				IsRegex    bool            `json:"is_regex"`
				UTF16LE    bool            `json:"utf16le"`
				MinLen     int             `json:"min_len"`
				MaxItems   int             `json:"max_items"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			art, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, err := t.reBlobs.ReadVerified(art.SHA256)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			maxItems := a.MaxItems
			if maxItems <= 0 {
				maxItems = 100
			}
			items, truncated, err := re.SearchStrings(raw, am, re.StringSearchOptions{
				MinLen:   a.MinLen,
				MaxItems: maxItems,
				Query:    a.Query,
				IsRegex:  a.IsRegex,
				UTF16LE:  a.UTF16LE,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"artifact_id": artID,
				"sha256":      art.SHA256,
				"count":       len(items),
				"truncated":   truncated,
				"strings":     items,
			})
		})
}

func (t *ToolSet) reReadBytes() actool.CoreTool {
	return roTool("re_read_bytes",
		"Read a bounded slice of raw bytes (up to 4096 bytes) from an authorized artifact by va, rva, or file_offset, returning translated coordinates, hex bytes, and formatted hexdump.",
		obj(map[string]any{
			"artifact_id":  idp("task-authorized artifact_id"),
			"address_kind": str("va | rva | file_offset"),
			"address":      str("hexadecimal (e.g. 0x401000) or decimal coordinate"),
			"length":       intp("number of bytes to read (default 64, max 4096)"),
		}, "artifact_id", "address_kind", "address"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				ArtifactID  json.RawMessage `json:"artifact_id"`
				AddressKind string          `json:"address_kind"`
				Address     string          `json:"address"`
				Length      int             `json:"length"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			art, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			_, addr, err := re.ParseAddressString(a.Address)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, err := t.reBlobs.ReadVerified(art.SHA256)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			view, err := re.ReadBytesAt(raw, am, re.AddressKind(strings.ToLower(strings.TrimSpace(a.AddressKind))), addr, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(view)
		})
}

func (t *ToolSet) reListSymbols() actool.CoreTool {
	return roTool("re_list_symbols",
		"List indexed functions, unwind entries, exports, or symbols for an authorized artifact, enriched with origin_class (user | native_lib | dynamic_api) and library_owner (e.g. wry, tauri, v8, icu_69, rust::std). Pass origin_class='user' to filter out statically linked library boilerplate and focus on real author/application code.",
		obj(map[string]any{
			"artifact_id":  idp("task-authorized artifact_id"),
			"kind":         str("optional filter: function | unwind_function | symbol | import | export"),
			"origin_class": str("optional origin filter: user | native_lib | dynamic_api | analyzed | decompiled (recommended: 'user' on large stripped Rust/Go/C++ binaries)"),
			"query":        str("optional case-insensitive name, demangled name, 0xVA, or library_owner substring filter"),
			"sort":         str("optional sort order: priority (default, user/analyzed first) | va | size | name"),
			"limit":        intp("max entries (default 200, max 1000)"),
		}, "artifact_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID  json.RawMessage `json:"artifact_id"`
				Kind        string          `json:"kind"`
				OriginClass string          `json:"origin_class"`
				Query       string          `json:"query"`
				Sort        string          `json:"sort"`
				Limit       int             `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			limit := a.Limit
			if limit <= 0 {
				limit = 200
			}
			var rawBlob []byte
			if art, _, aErr := t.reDB.GetTaskArtifact(t.taskID, artID); aErr == nil && t.reBlobs != nil {
				if re.GetCachedBinaryAttribution(art.SHA256) == nil {
					rawBlob, _ = t.reBlobs.ReadVerified(art.SHA256)
				}
			}
			syms, counts, err := t.reDB.ListRESymbolsCatalog(t.taskID, artID, re.SymbolListOptions{
				Kind:     a.Kind,
				Category: a.OriginClass,
				Query:    a.Query,
				Sort:     a.Sort,
				Limit:    limit,
			}, rawBlob)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			// Omit bulky pseudocode/disasm in list view; fetch full body with re_get_symbol.
			compact := make([]map[string]any, 0, len(syms))
			for _, s := range syms {
				row := map[string]any{
					"symbol_id":      s.ID,
					"kind":           s.Kind,
					"origin_class":   s.OriginClass,
					"name":           s.Name,
					"section":        s.Section,
					"va":             s.VA,
					"size":           s.Size,
					"has_pseudocode": s.HasPseudocode,
					"has_disasm":     s.HasDisasm,
					"source":         s.Source,
				}
				if s.LibraryOwner != "" {
					row["library_owner"] = s.LibraryOwner
				}
				if s.OriginReason != "" {
					row["origin_reason"] = s.OriginReason
				}
				if s.OriginConfidence != "" {
					row["origin_confidence"] = s.OriginConfidence
				}
				if s.DemangledName != "" {
					row["demangled_name"] = s.DemangledName
				}
				if s.RenamedTo != "" {
					row["renamed_to"] = s.RenamedTo
				}
				if s.Role != "" && s.Role != "Application Logic" {
					row["role"] = s.Role
				}
				if s.RVA != nil {
					row["rva"] = s.RVA
				}
				if s.FileOffset != nil {
					row["file_offset"] = s.FileOffset
				}
				if s.Signature != "" {
					row["signature"] = s.Signature
				}
				compact = append(compact, row)
			}
			return jsonResult(map[string]any{
				"count":         len(compact),
				"catalog_stats": counts,
				"symbols":       compact,
			})
		})
}

func (t *ToolSet) reGetSymbol() actool.CoreTool {
	return roTool("re_get_symbol",
		"Retrieve full details of one symbol/function (including disassembly, Hex-Rays decompiler pseudocode reconstruction, signature, and VA/RVA/file_offset) by symbol_id OR by va (including any instruction VA inside the function!). If IDA's whole-binary .i64 cache exists and pseudocode has not been hydrated yet, Hex-Rays automatically decompiles the function and caches it.",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id"),
			"symbol_id":   idp("symbol_id from re_list_symbols (optional if va is provided)"),
			"va":          str("optional hex/decimal virtual address of the function or any instruction inside it (e.g. '0x6af65c')"),
		}, "artifact_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				SymbolID   json.RawMessage `json:"symbol_id"`
				VA         string          `json:"va"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			symID := pid(a.SymbolID)

			var (
				sym *re.Symbol
				err error
			)
			if symID != 0 {
				sym, err = t.reDB.GetRESymbol(t.taskID, artID, symID)
			} else if strings.TrimSpace(a.VA) != "" {
				_, parsedVA, pErr := re.ParseAddressString(a.VA)
				if pErr != nil {
					return actool.Errorf("invalid va: " + pErr.Error()), nil
				}
				sym, err = t.reDB.GetRESymbolByVA(t.taskID, artID, parsedVA)
			} else {
				return actool.Errorf("provide symbol_id or va"), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			// Lazy Hex-Rays hydration from task-private (or baseline) whole-binary .i64 cache
			if sym.VA != nil && t.reBlobs != nil {
				if art, am, aErr := t.reDB.GetTaskArtifact(t.taskID, artID); aErr == nil {
					if blobPath, bErr := t.reBlobs.BlobPath(art.SHA256); bErr == nil {
						hasActiveOps, _ := t.reDB.HasActiveREIDBOps(t.taskID, artID)
						hasTaskOv, _ := t.reDB.HasTaskSymbolOverride(t.taskID, artID, *sym.VA)
						useTaskOverride := hasActiveOps || hasTaskOv || sym.ID <= 0
						hydratedDB := false
						if sym.Kind == "function" && sym.Pseudocode == "" && re.HasCachedIDADatabaseForTask(blobPath, t.taskID) {
							if bundle, hErr := re.HydrateIDASymbolForTask(ctx, blobPath, t.taskID, am, *sym.VA); hErr == nil && len(bundle.Symbols) > 0 {
								hyd := bundle.Symbols[0]
								if hyd.Pseudocode != "" || hyd.Disasm != "" {
									if useTaskOverride {
										vaCopy := *sym.VA
										_, _ = t.reDB.UpsertRESymbolOverrideForTask(t.taskID, artID, re.Symbol{
											VA:         &vaCopy,
											Pseudocode: hyd.Pseudocode,
											Disasm:     hyd.Disasm,
											Signature:  hyd.Signature,
											Source:     hyd.Source,
											Attrs:      hyd.Attrs,
										})
									} else {
										_ = t.reDB.HydrateRESymbol(artID, sym.ID, hyd.Pseudocode, hyd.Disasm, hyd.Signature, hyd.Source)
									}
									hydratedDB = true
									if hyd.Pseudocode != "" {
										sym.Pseudocode = hyd.Pseudocode
									}
									if hyd.Disasm != "" {
										sym.Disasm = hyd.Disasm
									}
									if hyd.Signature != "" {
										sym.Signature = hyd.Signature
									}
								}
							}
						}
						if sym.Disasm == "" && sym.Kind == "function" {
							if asmText, dErr := re.DisassembleFunctionSlice(ctx, blobPath, *sym.VA, sym.Size); dErr == nil && asmText != "" {
								if sym.ID > 0 && !useTaskOverride {
									_ = t.reDB.HydrateRESymbol(artID, sym.ID, "", asmText, "", "llvm-objdump")
								} else {
									vaCopy := *sym.VA
									_, _ = t.reDB.UpsertRESymbolOverrideForTask(t.taskID, artID, re.Symbol{VA: &vaCopy, Disasm: asmText, Source: "llvm-objdump"})
								}
								hydratedDB = true
								sym.Disasm = asmText
							}
						}
						if hydratedDB {
							var refreshed *re.Symbol
							var rErr error
							if sym.ID > 0 {
								refreshed, rErr = t.reDB.GetRESymbol(t.taskID, artID, sym.ID)
							} else if sym.VA != nil {
								refreshed, rErr = t.reDB.GetRESymbolByVA(t.taskID, artID, *sym.VA)
							}
							if rErr == nil && refreshed != nil {
								sym = refreshed
							}
						}
						if sym.Disasm != "" && am != nil {
							if raw, rErr := t.reBlobs.ReadVerified(art.SHA256); rErr == nil {
								if enriched, changed := re.EnsureDisasmHasBytes(raw, am, sym.Disasm, *sym.VA+sym.Size); changed {
									sym.Disasm = enriched
								}
							}
						}
					}
				}
			}
			// Enrich with static library attribution so the agent immediately knows if this is user code vs static library boilerplate!
			if art, am, aErr := t.reDB.GetTaskArtifact(t.taskID, artID); aErr == nil && art != nil {
				_ = t.getREBinaryAttribution(artID, art, am)
				t.reDB.EnrichRESymbol(t.taskID, art, sym)
			}
			if sym.Disasm != "" {
				sym.Disasm = re.FormatIDADisasmListing(sym)
			}

			out := map[string]any{
				"symbol":            sym,
				"origin_class":      sym.OriginClass,
				"pseudocode_caveat": "Decompiler pseudocode (when present) is an inferred reconstruction and must be corroborated against disassembly/bytes/xrefs.",
			}
			if sym.LibraryOwner != "" {
				out["library_owner"] = sym.LibraryOwner
			}
			if sym.OriginReason != "" {
				out["origin_reason"] = sym.OriginReason
			}
			if sym.OriginConfidence != "" {
				out["origin_confidence"] = sym.OriginConfidence
			}
			if sym.OriginClass == "native_lib" {
				out["library_warning"] = formatLibraryAttributionNotice(sym.LibraryOwner, sym.OriginReason, sym.OriginConfidence)
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) reListXrefs() actool.CoreTool {
	return roTool("re_list_xrefs",
		"List observed incoming and outgoing cross-references (calls, jumps, RIP-relative string/data reads, and .data.rel.ro/.rdata pointer entries) for a virtual address or symbol in an authorized artifact. Automatically supplements DB xrefs with a fast byte-level scan when va is specified.",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id"),
			"va":          str("optional virtual address filter (e.g. 0x1ca0d9 or 0x6af5a3)"),
			"symbol_name": str("optional exact symbol/function name filter"),
			"limit":       intp("max entries (default 200)"),
		}, "artifact_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				VA         string          `json:"va"`
				SymbolName string          `json:"symbol_name"`
				Limit      int             `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			limit := a.Limit
			if limit <= 0 || limit > 500 {
				limit = 200
			}
			var vaPtr *uint64
			if strings.TrimSpace(a.VA) != "" {
				_, parsed, err := re.ParseAddressString(a.VA)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				vaPtr = &parsed
			}
			xrefs, err := t.reDB.ListREXrefs(t.taskID, artID, vaPtr, a.SymbolName, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var attrReport *re.BinaryAttributionReport
			if art, am, aErr := t.reDB.GetTaskArtifact(t.taskID, artID); aErr == nil && art != nil {
				attrReport = t.getREBinaryAttribution(artID, art, am)
				if vaPtr != nil && len(xrefs) < limit && t.reBlobs != nil {
					if raw, rErr := t.reBlobs.ReadVerified(art.SHA256); rErr == nil {
						scanned := re.ScanBinaryXrefs(raw, am, art.Metadata, *vaPtr, art.Bits, art.Arch, limit-len(xrefs))
						seen := make(map[[2]uint64]bool, len(xrefs))
						for _, x := range xrefs {
							if x.FromVA != nil && x.ToVA != nil {
								seen[[2]uint64{*x.FromVA, *x.ToVA}] = true
							}
						}
						for _, sx := range scanned {
							if sx.FromVA != nil && sx.ToVA != nil && !seen[[2]uint64{*sx.FromVA, *sx.ToVA}] {
								seen[[2]uint64{*sx.FromVA, *sx.ToVA}] = true
								sx.ArtifactID = artID
								xrefs = append(xrefs, sx)
								if len(xrefs) >= limit {
									break
								}
							}
						}
					}
				}
			}
			if attrReport != nil {
				for i := range xrefs {
					if xrefs[i].FromVA != nil {
						if fa, ok := attrReport.LookupVA(*xrefs[i].FromVA); ok {
							xrefs[i].FromOrigin = fa.OriginClass
							xrefs[i].FromOwner = fa.Owner
							xrefs[i].FromReason = fa.Reason
							xrefs[i].FromConfidence = fa.Confidence
						}
					}
					if xrefs[i].ToVA != nil {
						if ta, ok := attrReport.LookupVA(*xrefs[i].ToVA); ok {
							xrefs[i].ToOrigin = ta.OriginClass
							xrefs[i].ToOwner = ta.Owner
							xrefs[i].ToReason = ta.Reason
							xrefs[i].ToConfidence = ta.Confidence
						}
					}
				}
			}
			return jsonResult(map[string]any{"count": len(xrefs), "xrefs": xrefs})
		})
}

func (t *ToolSet) reAnnotate() actool.CoreTool {
	return rwTool("re_annotate",
		"Persist a symbol rename, label, or analytical note anchored to an artifact coordinate/symbol with explicit epistemic status (observation | hypothesis | verified). Survives session reopen.",
		obj(map[string]any{
			"artifact_id":  idp("task-authorized artifact_id"),
			"symbol_id":    idp("optional symbol_id from re_list_symbols"),
			"va":           str("optional virtual address (e.g. 0x180001000)"),
			"rva":          str("optional relative virtual address (e.g. 0x1000)"),
			"file_offset":  str("optional raw file offset (e.g. 0x400)"),
			"renamed_to":   str("optional proposed meaningful function/symbol name"),
			"label":        str("optional category label (e.g. packet_parser, crypto_init, crc32_check)"),
			"comment":      str("analytical note explaining what was observed or hypothesized"),
			"status":       str("epistemic state: observation | hypothesis | verified (use hypothesis or observation for working notes anchored to a VA; verified requires a system-traceable evidence_ref)"),
			"evidence_ref": str("required when status=verified: one or more comma-separated traceable record IDs (fact:<id>, activity:<id>, analysis:<id>, finding:<id>, or binding:<id>). A bare VA/offset locates code but cannot verify a claim."),
		}, "artifact_id", "comment"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID  json.RawMessage `json:"artifact_id"`
				SymbolID    json.RawMessage `json:"symbol_id"`
				VA          string          `json:"va"`
				RVA         string          `json:"rva"`
				FileOffset  string          `json:"file_offset"`
				RenamedTo   string          `json:"renamed_to"`
				Label       string          `json:"label"`
				Comment     string          `json:"comment"`
				Status      string          `json:"status"`
				EvidenceRef string          `json:"evidence_ref"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid annotation: " + err.Error()), nil
			}
			ann := re.Annotation{
				TaskID:      t.taskID,
				ArtifactID:  pid(a.ArtifactID),
				RenamedTo:   a.RenamedTo,
				Label:       a.Label,
				Comment:     a.Comment,
				Status:      strings.ToLower(strings.TrimSpace(a.Status)),
				EvidenceRef: a.EvidenceRef,
				Author:      t.worker,
			}
			if len(a.SymbolID) != 0 && string(a.SymbolID) != "null" {
				sid := pid(a.SymbolID)
				if sid == 0 {
					return actool.Errorf("invalid symbol_id"), nil
				}
				ann.SymbolID = &sid
			}
			if strings.TrimSpace(a.VA) != "" {
				_, v, err := re.ParseAddressString(a.VA)
				if err != nil {
					return actool.Errorf("invalid va: " + err.Error()), nil
				}
				ann.VA = &v
			}
			if strings.TrimSpace(a.RVA) != "" {
				_, v, err := re.ParseAddressString(a.RVA)
				if err != nil {
					return actool.Errorf("invalid rva: " + err.Error()), nil
				}
				ann.RVA = &v
			}
			if strings.TrimSpace(a.FileOffset) != "" {
				_, v, err := re.ParseAddressString(a.FileOffset)
				if err != nil {
					return actool.Errorf("invalid file_offset: " + err.Error()), nil
				}
				ann.FileOffset = &v
			}
			saved, err := t.reDB.CreateREAnnotation(ann)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(saved)
		})
}

func (t *ToolSet) reListAnnotations() actool.CoreTool {
	return roTool("re_list_annotations",
		"List persisted analyst and agent annotations for the current RE task (optionally narrowed by artifact_id).",
		obj(map[string]any{
			"artifact_id": idp("optional artifact_id filter"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
			}
			_ = json.Unmarshal(in, &a)
			list, err := t.reDB.ListREAnnotations(t.taskID, pid(a.ArtifactID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"count": len(list), "annotations": list})
		})
}

func (t *ToolSet) reImportAnalysis() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "re_import_analysis",
		Description: "Import static analysis JSON (Ghidra headless export, IDA hexrays JSON, Rizin aflj JSON, ILSpy JSON, or external isolated sandbox report) from a confined file in your working directory into this task's RE symbol/xref store.",
		Schema: obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id the JSON export belongs to"),
			"path":        str("relative path to the JSON file inside the current run directory"),
			"provider":    str("optional provider name hint (e.g. ghidra, rizin, ilspy, ida, sandbox-import)"),
		}, "artifact_id", "path"),
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				Path       string          `json:"path"`
				Provider   string          `json:"provider"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			_, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var workDir string
			if tc != nil {
				workDir = tc.WorkingDir
			}
			f, err := openScanOutputInBase(t.workBase, workDir, a.Path)
			if err != nil {
				return actool.Errorf("open analysis JSON: " + err.Error()), nil
			}
			defer f.Close()
			raw, err := io.ReadAll(io.LimitReader(f, 64<<20))
			if err != nil {
				return actool.Errorf("read analysis JSON: " + err.Error()), nil
			}
			bundle, err := re.ParseAnalysisImport(a.Provider, raw, am)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := t.reDB.InsertRETaskAnalysisBundle(t.taskID, artID, t.worker, bundle)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rec)
		},
	})
}

func (t *ToolSet) reRunStaticProvider() actool.CoreTool {
	return rwTool("re_run_static_provider",
		"Run an installed read-only static analysis engine against an authorized artifact. Choose by artifact format, installed providers (check re_diagnose_providers), existing indexed symbols/decompilation (check re_inspect_artifact first so you do not needlessly re-index), and the question: (1) Triage/Unpack: 'die' + 'upx'; (2) Quick Localized Disassembly (when you don't need full decompilation yet): 'llvm-objdump' (Intel syntax, pass start_address..stop_address or target_addresses='0x...'); (3) Whole-Binary Native Decompilation: 'ida' (caches .i64, Hex-Rays, lazy re_get_symbol) or 'ghidra' (valid both for standard PE/ELF/Mach-O binaries when IDA is unavailable or Ghidra is already indexed, and for game ROMs / exotic MCU/DSP architectures); (4) Fast Targeted Decompilation & VM Devirtualization: 'kuna' (pass target_addresses='0x...' with optional deobfuscate='devirtualize' for VMProtect/Themida/Tigress or assertions=['jumptable 0x...'] for resolved indirect jumps; without target_addresses lists discovered functions); (5) Managed/Mobile: 'jadx' for APK/DEX, 'dnspy' for .NET, 'rizin' as lightweight fallback. Never run disassemblers/decompilers directly on compressed archive containers (.rar/.zip/.7z/.tar/.gz) — extract first or inspect extracted child artifacts / existing imported symbols.",
		obj(map[string]any{
			"artifact_id":      idp("task-authorized artifact_id from re_list_artifacts"),
			"provider":         str("static analyzer ID: llvm-objdump (Intel-syntax slice) | ida (whole-binary .i64 + Hex-Rays) | ghidra (whole-binary PE/ELF/Mach-O when IDA is unavailable/already indexed, plus ROMs/exotic ISAs) | kuna (targeted decompile + Pushan VM devirtualization / assertions) | die | upx | jadx | dnspy | rizin"),
			"target_addresses": str("optional comma-separated hex VAs/RVAs (e.g. '0x6af65c,0x5cba30') — requests specific VAs for 'llvm-objdump' or 'kuna', or prioritizes/hydrates specific functions in 'ida'"),
			"start_address":    str("optional hex start VA for 'llvm-objdump' (defaults stop_address to start + 0x400 if omitted) or single target VA for 'kuna'"),
			"stop_address":     str("optional hex stop VA for 'llvm-objdump'"),
			"type_filter":      str("optional .NET type name filter (for dnspy)"),
			"deobfuscate":      str("optional 'kuna' --deobfuscate mode: 'auto' | 'off' | 'devirtualize' (requires target_addresses when selecting techniques)"),
			"assertions": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "optional inline 'kuna' --assert directives (e.g. 'jumptable 0x1000e9ab 0x1000e9c0 0x1000ea10', 'import 0x140010000 CreateFileW'); @file paths are disallowed",
			},
		}, "artifact_id", "provider"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				ArtifactID      json.RawMessage `json:"artifact_id"`
				Provider        string          `json:"provider"`
				TargetAddresses string          `json:"target_addresses"`
				StartAddress    string          `json:"start_address"`
				StopAddress     string          `json:"stop_address"`
				TypeFilter      string          `json:"type_filter"`
				Deobfuscate     string          `json:"deobfuscate"`
				Assertions      []string        `json:"assertions"`
			}
			_ = json.Unmarshal(in, &a)
			artID := pid(a.ArtifactID)
			art, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			blobPath, err := t.reBlobs.BlobPath(art.SHA256)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if IsBinaryDisassemblerProvider(a.Provider) {
				if isArch, archKind := IsCompressedArchiveArtifact(art.Filename, art.Format, blobPath); isArch {
					return actool.Errorf(fmt.Sprintf(
						"refused to run binary disassembler/decompiler %q directly on compressed archive artifact #%d (%s, container=%s). "+
							"Do NOT disassemble compressed archives (.rar/.zip/.7z/.tar/.gz). "+
							"Inspect extracted child artifacts from re_list_artifacts, inspect existing symbols/annotations/flow (re_list_symbols / re_list_annotations / re_get_flow_graph), "+
							"or unpack via re_extract_archive if not yet extracted (use provider=\"die\" if you only need container identification).",
						a.Provider, artID, art.Filename, archKind,
					)), nil
				}
			}
			bundle, err := re.RunStaticProvider(ctx, a.Provider, blobPath, am, re.StaticRunOptions{
				TargetAddresses: a.TargetAddresses,
				StartAddress:    a.StartAddress,
				StopAddress:     a.StopAddress,
				TypeFilter:      a.TypeFilter,
				Deobfuscate:     a.Deobfuscate,
				Assertions:      a.Assertions,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rec, err := t.reDB.InsertREAnalysisBundle(t.taskID, artID, t.worker, bundle)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			childArts := t.ingestExtractedArtifacts(bundle.Extracted, "unpacked", bundle.Provider+"_unpack", artID)
			return jsonResult(map[string]any{
				"analysis_record":     rec,
				"symbols_imported":    len(bundle.Symbols),
				"xrefs_imported":      len(bundle.Xrefs),
				"extracted_artifacts": childArts,
				"sharing_notice":      bundle.SharingNotice,
				"summary":             bundle.Summary,
			})
		})
}

func (t *ToolSet) ingestExtractedArtifacts(items []re.ExtractedArtifactFile, role, provenance string, parentArtifactID int64) []map[string]any {
	if len(items) == 0 || t.reBlobs == nil || t.reDB == nil || t.taskID <= 0 {
		return nil
	}
	var out []map[string]any
	for _, ex := range items {
		if len(ex.Data) == 0 {
			continue
		}
		if _, _, err := t.reBlobs.Put(bytes.NewReader(ex.Data)); err != nil {
			continue
		}
		insp, err := re.InspectBytes(ex.Data, ex.Filename)
		if err != nil {
			continue
		}
		saved, err := t.reDB.UpsertREArtifactWithParent(insp, t.taskID, role, provenance, nil, parentArtifactID)
		if err != nil || saved == nil {
			continue
		}
		out = append(out, map[string]any{
			"artifact_id": saved.ID,
			"filename":    saved.Filename,
			"format":      saved.Format,
			"arch":        saved.Arch,
			"bits":        saved.Bits,
			"size":        saved.Size,
			"sha256":      saved.SHA256,
		})
	}
	return out
}

func (t *ToolSet) reExtractArchive() actool.CoreTool {
	return rwTool("re_extract_archive",
		"Unpack a .7z/.zip/.rar/.tar/.gz archive (including password-protected CTF/malware archives like password='infected') OR ingest a local file/directory path mentioned in the task description directly into this task's read-only RE artifact store without executing anything.",
		obj(map[string]any{
			"artifact_id": idp("optional uploaded archive artifact_id from re_list_artifacts"),
			"path":        str("optional local host file or archive path stated in the task description (e.g. D:\\test\\challenge.7z)"),
			"password":    str("optional archive password (e.g. infected, flare, malware)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				Path       string          `json:"path"`
				Password   string          `json:"password"`
			}
			_ = json.Unmarshal(in, &a)

			srcPath := strings.TrimSpace(a.Path)
			if artID := pid(a.ArtifactID); artID > 0 {
				art, _, err := t.reDB.GetTaskArtifact(t.taskID, artID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				bp, err := t.reBlobs.BlobPath(art.SHA256)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				srcPath = bp
			}
			if srcPath == "" {
				return actool.Errorf("provide either artifact_id (uploaded archive) or path (local file/archive path from task description)"), nil
			}
			items, err := re.ExtractArchiveOrFile(ctx, srcPath, a.Password)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			ingested := t.ingestExtractedArtifacts(items, "primary", "archive_extract", pid(a.ArtifactID))
			return jsonResult(map[string]any{
				"extracted_count":     len(ingested),
				"extracted_artifacts": ingested,
			})
		})
}

func (t *ToolSet) rePythonSolve() actool.CoreTool {
	return rwTool("re_python_solve",
		"Execute an analytical Python 3 script against authorized task artifact blobs with automatic background promotion (check probed backend packages & alternate runtimes in task context or GET /api/tasks/{id}/re/solver-env: native python includes python-flint/galois/gmpy2/sympy/z3/scipy/unicorn/capstone/keystone/triton/pyvex/angr/lief/pefile/pyelftools when installed; pass runtime='sage' for sage --python with SageMath+fpylll BKZ/Coppersmith/Groebner or runtime='wsl_python' for WSL Linux Python with fpylll/angr/triton/keystone/lief when available). With auto_promote enabled, a job still running after wait_seconds (default 30s) returns promoted=true and job_id. The execution timeout still applies. The script must save and restore its own state using ARTEX_CHECKPOINT_FILE. Poll promoted jobs via re_python_solve_status or stop cleanly via re_python_solve_cancel. Target binaries are never executed as host OS processes and payloads are never auto-loaded into memory. Env vars provided: ARTEX_ARTIFACT_PATH, ARTEX_ARTIFACTS_JSON, ARTEX_EXTRACT_DIR, ARTEX_CHECKPOINT_DIR, ARTEX_CHECKPOINT_FILE, ARTEX_SOLVER_RUNTIME, ARTEX_SOLVER_JOB_ID, and ARTEX_NETWORK_POLICY.",
		obj(map[string]any{
			"script":          str("complete Python 3 solver / bounded Unicorn emulator / Triton symbolic & MBA simplifier / Keystone+LIEF binary patcher / custom VM lifter / header-repair / decryptor script (when runtime='sage', runs under sage --python with standard Python 3 syntax)"),
			"runtime":         str("optional solver runtime: 'python' (default) | 'sage' (SageMath + fpylll via sage --python) | 'wsl_python' (WSL Linux Python with fpylll/angr/triton/keystone/lief); check solver-env first"),
			"artifact_id":     idp("optional primary task-authorized artifact_id (sets ARTEX_ARTIFACT_PATH)"),
			"wait_seconds":    intp("optional sync wait window in seconds before auto-promoting to a background job (default 30, max 180)"),
			"timeout_seconds": intp("optional total execution timeout in seconds (default 600, max 3600)"),
			"auto_promote":    boolp("default true. Continue in background after the wait window, subject to the execution timeout"),
			"checkpoint_key":  str("optional persistent checkpoint namespace (exposes ARTEX_CHECKPOINT_DIR and ARTEX_CHECKPOINT_FILE across calls)"),
		}, "script"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				Script         string          `json:"script"`
				Runtime        string          `json:"runtime"`
				ArtifactID     json.RawMessage `json:"artifact_id"`
				WaitSeconds    int             `json:"wait_seconds"`
				TimeoutSeconds int             `json:"timeout_seconds"`
				AutoPromote    *bool           `json:"auto_promote"`
				CheckpointKey  string          `json:"checkpoint_key"`
			}
			_ = json.Unmarshal(in, &a)

			arts, err := t.reDB.ListTaskArtifacts(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			blobMap := make(map[string]string, len(arts))
			exposedArtIDs := make([]int64, 0, len(arts))
			var primaryPath string
			var primaryArtID int64
			wantID := pid(a.ArtifactID)
			for _, art := range arts {
				if bp, bErr := t.reBlobs.BlobPath(art.SHA256); bErr == nil {
					blobMap[strconv.FormatInt(art.ID, 10)] = bp
					exposedArtIDs = append(exposedArtIDs, art.ID)
					if (wantID > 0 && art.ID == wantID) || (wantID <= 0 && primaryPath == "") {
						primaryPath = bp
						primaryArtID = art.ID
					}
				}
			}
			if wantID > 0 && primaryPath == "" {
				return actool.Errorf("artifact_id is not authorized for this task"), nil
			}

			autoPromote := true
			if a.AutoPromote != nil {
				autoPromote = *a.AutoPromote
			}
			timeout := re.DefaultSolverJobTimeout
			if a.TimeoutSeconds > 0 {
				timeout = time.Duration(a.TimeoutSeconds) * time.Second
			}
			if !autoPromote && timeout > 180*time.Second {
				timeout = 180 * time.Second
			}
			waitDur := 30 * time.Second
			if a.WaitSeconds > 0 {
				waitDur = time.Duration(a.WaitSeconds) * time.Second
				if waitDur > 180*time.Second {
					waitDur = 180 * time.Second
				}
			} else if !autoPromote || (a.TimeoutSeconds > 0 && timeout <= 30*time.Second) {
				waitDur = timeout + 2*time.Second
			}

			var ingMu sync.Mutex
			var childArts []map[string]any
			mgr := re.SolverJobManagerForBlobStore(t.reBlobs)
			job, err := mgr.Start(re.StartSolverJobRequest{
				TaskID:            t.taskID,
				IntentID:          t.ownerNode,
				PrimaryArtifactID: primaryArtID,
				Worker:            t.worker,
				Label:             "re_python_solve",
				Runtime:           a.Runtime,
				Script:            a.Script,
				PrimaryBlob:       primaryPath,
				ArtifactBlobs:     blobMap,
				Timeout:           timeout,
				NetworkPolicy:     t.reProfile.NetworkPolicy,
				CheckpointKey:     a.CheckpointKey,
			}, func(_ *re.SolverJob, extracted []re.ExtractedArtifactFile) ([]int64, int64) {
				ing := t.ingestExtractedArtifacts(extracted, "extracted", "re_python_solve", primaryArtID)
				ingMu.Lock()
				childArts = ing
				ingMu.Unlock()
				ids := make([]int64, 0, len(ing))
				for _, m := range ing {
					if idVal, ok := m["id"].(int64); ok && idVal > 0 {
						ids = append(ids, idVal)
					}
				}
				return ids, 0
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}

			waitCtx, waitCancel := context.WithTimeout(ctx, waitDur)
			defer waitCancel()
			doneJob, waitErr := mgr.Wait(waitCtx, t.taskID, job.ID)
			if waitErr != nil {
				if !autoPromote {
					_, _ = mgr.Cancel(t.taskID, job.ID)
					return actool.Errorf(fmt.Sprintf("python solver timed out after %s", timeout)), nil
				}
				snap, _ := mgr.Get(t.taskID, job.ID)
				if snap == nil {
					snap = job
				}
				out := map[string]any{
					"promoted":        true,
					"status":          snap.Status,
					"job_id":          snap.ID,
					"runtime":         snap.Runtime,
					"checkpoint_key":  snap.CheckpointKey,
					"checkpoint_dir":  snap.CheckpointDir,
					"elapsed_seconds": snap.ElapsedSeconds,
					"stdout":          snap.StdoutTail,
					"stderr":          snap.StderrTail,
					"isolation":       snap.Isolation,
					"job":             snap,
					"next_action":     fmt.Sprintf("Script exceeded %ds wait window and was auto-promoted to background job %s (NOT killed; timeout=%ds). Inspect progress with re_python_solve_status(job_id=%q) or stop cleanly with re_python_solve_cancel(job_id=%q).", int(waitDur.Seconds()), snap.ID, snap.TimeoutSeconds, snap.ID, snap.ID),
				}
				if primaryArtID > 0 {
					out["artifact_id"] = primaryArtID
				}
				return jsonResult(out)
			}

			if doneJob.Status == re.SolverJobStatusTimedOut || doneJob.Status == re.SolverJobStatusCancelled {
				return actool.Errorf(doneJob.Error), nil
			}
			ingMu.Lock()
			ingOut := childArts
			ingMu.Unlock()
			exitCode := 0
			if doneJob.ExitCode != nil {
				exitCode = *doneJob.ExitCode
			}
			out := map[string]any{
				"job_id":              doneJob.ID,
				"status":              doneJob.Status,
				"promoted":            false,
				"elapsed_seconds":     doneJob.ElapsedSeconds,
				"runtime":             doneJob.Runtime,
				"checkpoint_key":      doneJob.CheckpointKey,
				"checkpoint_dir":      doneJob.CheckpointDir,
				"exit_code":           exitCode,
				"stdout":              doneJob.StdoutTail,
				"stderr":              doneJob.StderrTail,
				"truncated":           doneJob.Truncated,
				"extracted_artifacts": ingOut,
				"isolation":           doneJob.Isolation,
			}
			if primaryArtID > 0 {
				out["artifact_id"] = primaryArtID
			}
			if len(exposedArtIDs) > 0 {
				out["artifact_ids"] = exposedArtIDs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) rePythonSolveStart() actool.CoreTool {
	return rwTool("re_python_solve_start",
		"Start or resume an asynchronous long-running Python 3 solver job (default 600s, max 3600s, non-blocking) with a persistent ARTEX_CHECKPOINT_DIR / ARTEX_CHECKPOINT_FILE so multi-minute brute-force, BSGS, ECM, or Z3 sweeps never block a turn and survive timeouts/cancellations cleanly. Returns job_id immediately; inspect progress via re_python_solve_status and stop cleanly via re_python_solve_cancel.",
		obj(map[string]any{
			"script":             str("Python 3 solver script (optional when resume_from_job_id is set to reuse the parent job's saved script)"),
			"runtime":            str("optional solver runtime: 'python' (default) | 'sage' (SageMath + fpylll via sage --python) | 'wsl_python'"),
			"artifact_id":        idp("optional primary task-authorized artifact_id"),
			"timeout_seconds":    intp("execution timeout in seconds (default 600, max 3600)"),
			"checkpoint_key":     str("optional persistent checkpoint namespace shared across runs (e.g. 'bsgs_stage0')"),
			"resume_from_job_id": str("optional finished/cancelled/timed_out/interrupted job_id to resume from its saved checkpoint_dir"),
			"label":              str("short human-readable label for this search job"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store is unavailable"), nil
			}
			var a struct {
				Script          string          `json:"script"`
				Runtime         string          `json:"runtime"`
				ArtifactID      json.RawMessage `json:"artifact_id"`
				TimeoutSeconds  int             `json:"timeout_seconds"`
				CheckpointKey   string          `json:"checkpoint_key"`
				ResumeFromJobID string          `json:"resume_from_job_id"`
				Label           string          `json:"label"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Script) == "" && strings.TrimSpace(a.ResumeFromJobID) == "" {
				return actool.Errorf("provide script or resume_from_job_id"), nil
			}
			arts, err := t.reDB.ListTaskArtifacts(t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			blobMap := make(map[string]string, len(arts))
			var primaryPath string
			var primaryArtID int64
			wantID := pid(a.ArtifactID)
			for _, art := range arts {
				if bp, bErr := t.reBlobs.BlobPath(art.SHA256); bErr == nil {
					blobMap[strconv.FormatInt(art.ID, 10)] = bp
					if (wantID > 0 && art.ID == wantID) || (wantID <= 0 && primaryPath == "") {
						primaryPath = bp
						primaryArtID = art.ID
					}
				}
			}
			if wantID > 0 && primaryPath == "" {
				return actool.Errorf("artifact_id is not authorized for this task"), nil
			}

			timeout := re.DefaultSolverJobTimeout
			if a.TimeoutSeconds > 0 {
				timeout = time.Duration(a.TimeoutSeconds) * time.Second
			}
			mgr := re.SolverJobManagerForBlobStore(t.reBlobs)
			job, err := mgr.Start(re.StartSolverJobRequest{
				TaskID:            t.taskID,
				IntentID:          t.ownerNode,
				PrimaryArtifactID: primaryArtID,
				Worker:            t.worker,
				Label:             a.Label,
				Runtime:           a.Runtime,
				Script:            a.Script,
				PrimaryBlob:       primaryPath,
				ArtifactBlobs:     blobMap,
				Timeout:           timeout,
				NetworkPolicy:     t.reProfile.NetworkPolicy,
				CheckpointKey:     a.CheckpointKey,
				ResumeFromJobID:   a.ResumeFromJobID,
			}, func(_ *re.SolverJob, extracted []re.ExtractedArtifactFile) ([]int64, int64) {
				ing := t.ingestExtractedArtifacts(extracted, "extracted", "re_python_solve_job", primaryArtID)
				ids := make([]int64, 0, len(ing))
				for _, m := range ing {
					if idVal, ok := m["id"].(int64); ok && idVal > 0 {
						ids = append(ids, idVal)
					}
				}
				return ids, 0
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"job_id": job.ID,
				"status": job.Status,
				"job":    job,
			})
		})
}

func (t *ToolSet) rePythonSolveStatus() actool.CoreTool {
	return roTool("re_python_solve_status",
		"Inspect a running or completed asynchronous Python solver job (live stdout/stderr tail, elapsed seconds, checkpoint_files, parsed checkpoint.json preview, extracted artifacts) or list all solver jobs for the current task when job_id is omitted.",
		obj(map[string]any{
			"job_id": str("optional solver job_id; omit to list recent jobs for this task"),
			"limit":  intp("optional max jobs to list when job_id is omitted (default 15)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				JobID string `json:"job_id"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			mgr := re.SolverJobManagerForBlobStore(t.reBlobs)
			if jid := strings.TrimSpace(a.JobID); jid != "" {
				job, ok := mgr.Get(t.taskID, jid)
				if !ok {
					return actool.Errorf(fmt.Sprintf("solver job %q not found in task %d", jid, t.taskID)), nil
				}
				return jsonResult(map[string]any{"job": job})
			}
			return jsonResult(map[string]any{
				"jobs":                    mgr.List(t.taskID, a.Limit),
				"max_timeout_seconds":     int(re.SolverJobMaxTimeout().Seconds()),
				"default_timeout_seconds": int(re.DefaultSolverJobTimeout.Seconds()),
			})
		})
}

func (t *ToolSet) rePythonSolveCancel() actool.CoreTool {
	return rwTool("re_python_solve_cancel",
		"Cancel a running asynchronous Python solver job cleanly while preserving all files written to ARTEX_CHECKPOINT_DIR so a later job can resume from saved progress.",
		obj(map[string]any{
			"job_id": str("running solver job_id to cancel"),
		}, "job_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				JobID string `json:"job_id"`
			}
			_ = json.Unmarshal(in, &a)
			job, err := re.SolverJobManagerForBlobStore(t.reBlobs).Cancel(t.taskID, strings.TrimSpace(a.JobID))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"job": job})
		})
}

func (t *ToolSet) reBindFindingArtifact() actool.CoreTool {
	return rwTool("re_bind_finding_artifact",
		"Bind a standalone finding_id (returned by report_finding) to an authorized task artifact with exact binary coordinates (va, rva, file_offset, or symbol_name) and disasm/hex/pseudocode excerpt so prove_goal and reports can verify its provenance.",
		obj(map[string]any{
			"finding_id":  idp("standalone finding_id returned by report_finding"),
			"artifact_id": idp("task-authorized artifact_id"),
			"role":        str("proof | supporting | unpatched_baseline | patched_target (default proof)"),
			"symbol_name": str("function or symbol name (optional if coordinate supplied)"),
			"va":          str("virtual address in hex, e.g. 0x180001000 (optional)"),
			"rva":         str("relative virtual address in hex, e.g. 0x1000 (optional)"),
			"file_offset": str("raw file offset in hex, e.g. 0x400 (optional)"),
			"byte_len":    intp("byte span length (optional)"),
			"excerpt":     str("verbatim disassembly, hex bytes, or structure excerpt"),
			"provider":    str("evidence producer, e.g. go-native or ghidra (default go-native)"),
			"note":        str("brief provenance explanation"),
		}, "finding_id", "artifact_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				FindingID  json.RawMessage `json:"finding_id"`
				ArtifactID json.RawMessage `json:"artifact_id"`
				Role       string          `json:"role"`
				SymbolName string          `json:"symbol_name"`
				VA         string          `json:"va"`
				RVA        string          `json:"rva"`
				FileOffset string          `json:"file_offset"`
				ByteLen    int             `json:"byte_len"`
				Excerpt    string          `json:"excerpt"`
				Provider   string          `json:"provider"`
				Note       string          `json:"note"`
			}
			_ = json.Unmarshal(in, &a)
			b := re.FindingArtifactBinding{
				FindingID:  pid(a.FindingID),
				ArtifactID: pid(a.ArtifactID),
				Role:       strings.TrimSpace(a.Role),
				SymbolName: a.SymbolName,
				ByteLen:    a.ByteLen,
				Excerpt:    a.Excerpt,
				Provider:   a.Provider,
				Note:       a.Note,
			}
			if b.FindingID <= 0 || b.ArtifactID <= 0 {
				return actool.Errorf("finding_id and artifact_id are required"), nil
			}
			if strings.TrimSpace(a.VA) != "" {
				_, v, err := re.ParseAddressString(a.VA)
				if err != nil {
					return actool.Errorf("invalid va: " + err.Error()), nil
				}
				b.VA = &v
			}
			if strings.TrimSpace(a.RVA) != "" {
				_, v, err := re.ParseAddressString(a.RVA)
				if err != nil {
					return actool.Errorf("invalid rva: " + err.Error()), nil
				}
				b.RVA = &v
			}
			if strings.TrimSpace(a.FileOffset) != "" {
				_, v, err := re.ParseAddressString(a.FileOffset)
				if err != nil {
					return actool.Errorf("invalid file_offset: " + err.Error()), nil
				}
				b.FileOffset = &v
			}
			saved, err := t.reDB.BindFindingArtifact(t.taskID, b)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(saved)
		})
}

func (t *ToolSet) reDiagnoseProviders() actool.CoreTool {
	return roTool("re_diagnose_providers",
		"Inspect static binary analysis providers and Python solver isolation posture available in the environment (built-in go-native inspector, Ghidra headless, Rizin, LLVM binutils, ILSpy, JADX, YARA, Python solver sandbox backend, and license notices).",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			diags := re.DiagnoseEnvironment()
			return jsonResult(map[string]any{
				"providers":        diags,
				"python_isolation": re.DiagnosePythonSolverIsolation(t.reProfile.NetworkPolicy),
			})
		})
}

func (t *ToolSet) reIDBApplyOps() actool.CoreTool {
	return rwTool("re_idb_apply_ops",
		"Apply a batch of real IDA Pro (.i64) edits via REartex's managed persistent headless idalib session (with idat64 fallback) and undoable ledger: rename_symbol (also refreshes up to 50 callers), rename_lvar, retype_symbol, retype_lvar, define_type (C struct/enum or '#til ntapi'), set_num_format (char|hex|dec|bin|oct|default|enum:<EnumOrConstantName>, e.g. 'enum:STATUS_ACCESS_VIOLATION', 'enum:PAGE_EXECUTE_READWRITE'), set_comment (use target_name='L<n>' for Hex-Rays pseudocode line), patch_bytes, undefine, make_code, make_func, make_data, make_offset, make_string.",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id"),
			"ops": map[string]any{
				"type":        "array",
				"description": "Batch of IDA mutations to apply in order (max 50)",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"op_kind":     str("rename_symbol | rename_lvar | retype_symbol | retype_lvar | define_type | set_num_format | set_comment | patch_bytes | undefine | make_code | make_func | make_data | make_offset | make_string"),
						"va":          str("virtual address (hex, e.g. 0x5cba30; optional/0 for define_type)"),
						"func_va":     str("owning function start VA (recommended for rename_lvar / retype_lvar / set_num_format / L<n> set_comment)"),
						"target_name": str("local var name (rename_lvar/retype_lvar), 'L<n>' pseudocode line (set_comment), or literal value / 'L<n>' / 'L<n>:0x...' (set_num_format)"),
						"new_value":   str("new name, C type declaration, format (char|hex|dec|bin|oct|default|enum:<EnumOrConstantName>), or comment text"),
						"hex_bytes":   str("hex bytes for patch_bytes (e.g. '90 90')"),
						"size":        intp("byte length for undefine (default 1)"),
						"note":        str("brief rationale"),
					},
					"required": []string{"op_kind", "va"},
				},
			},
		}, "artifact_id", "ops"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				Ops        []re.IDBOpInput `json:"ops"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid args: " + err.Error()), nil
			}
			artID := pid(a.ArtifactID)
			if artID <= 0 || len(a.Ops) == 0 {
				return actool.Errorf("artifact_id and non-empty ops array are required"), nil
			}
			if len(a.Ops) > 50 {
				a.Ops = a.Ops[:50]
			}
			art, am, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var raw []byte
			var blobPath string
			if t.reBlobs != nil {
				raw, _ = t.reBlobs.ReadVerified(art.SHA256)
				blobPath, _ = t.reBlobs.BlobPath(art.SHA256)
			}

			var persisted []re.IDBOp
			for _, opIn := range a.Ops {
				kind := strings.ToLower(strings.TrimSpace(opIn.OpKind))
				var va uint64
				if rawVA := strings.TrimSpace(opIn.VA); rawVA != "" {
					_, parsedVA, pErr := re.ParseAddressString(rawVA)
					if pErr != nil {
						return actool.Errorf(fmt.Sprintf("invalid va %q: %v", opIn.VA, pErr)), nil
					}
					va = parsedVA
				} else if kind != "define_type" {
					return actool.Errorf(fmt.Sprintf("va is required for %s", kind)), nil
				}
				var funcVA *uint64
				if strings.TrimSpace(opIn.FuncVA) != "" {
					if _, fv, fErr := re.ParseAddressString(strings.TrimSpace(opIn.FuncVA)); fErr == nil {
						funcVA = &fv
					}
				}
				op := re.IDBOp{
					TaskID:     t.taskID,
					ArtifactID: artID,
					OpKind:     kind,
					VA:         va,
					FuncVA:     funcVA,
					TargetName: strings.TrimSpace(opIn.TargetName),
					NewValue:   strings.TrimSpace(opIn.NewValue),
					Author:     "ai",
					Note:       strings.TrimSpace(opIn.Note),
				}
				if kind == "patch_bytes" {
					pb, normHex, hErr := re.ParseHexByteString(opIn.HexBytes)
					if hErr != nil {
						return actool.Errorf(fmt.Sprintf("patch_bytes invalid hex: %v", hErr)), nil
					}
					op.PatchedBytes = normHex
					op.ByteLen = len(pb)
					if len(raw) > 0 && am != nil {
						if tr, tErr := am.Translate(re.AddrVA, va, uint64(len(pb))); tErr == nil && tr.FileOffset != nil {
							off := *tr.FileOffset
							if off+uint64(len(pb)) <= uint64(len(raw)) {
								parts := make([]string, len(pb))
								for i := range pb {
									parts[i] = fmt.Sprintf("%02X", raw[off+uint64(i)])
								}
								op.OriginalBytes = strings.Join(parts, " ")
							}
						}
					}
				} else if kind == "undefine" {
					op.ByteLen = opIn.Size
					if op.ByteLen <= 0 {
						op.ByteLen = 1
					}
				} else if kind == "set_num_format" {
					normFmt, valid := re.NormalizeIDBNumFormat(op.NewValue)
					if !valid {
						return actool.Errorf(fmt.Sprintf("set_num_format invalid new_value %q (expected char|hex|dec|bin|oct|default|enum:<EnumOrConstantName>)", op.NewValue)), nil
					}
					op.NewValue = normFmt
				}
				saved, iErr := t.reDB.InsertREIDBOp(op)
				if iErr != nil {
					return actool.Errorf(iErr.Error()), nil
				}
				persisted = append(persisted, *saved)
			}

			synced := false
			idbSaved := false
			syncedCount := 0
			var warnings []string
			refreshedCount := 0
			var backendMode string
			var elapsedMs int64
			if blobPath != "" {
				mutRes, mErr := re.ApplyIDBOpsForTask(ctx, blobPath, t.taskID, persisted, "")
				if mErr != nil {
					warnings = append(warnings, mErr.Error())
				} else {
					idbSaved = mutRes.Saved
					backendMode = mutRes.BackendMode
					elapsedMs = mutRes.ElapsedMs
					if mutRes.SaveError != "" {
						warnings = append(warnings, mutRes.SaveError)
					} else if !mutRes.Saved {
						warnings = append(warnings, "IDA database was not saved; operations remain pending sync")
					}
					warnings = append(warnings, mutRes.Warnings...)
					var issues []string
					syncedCount, issues = re.RecordIDBSync(persisted, mutRes.Results, mutRes.Saved, t.reDB.MarkREIDBOpSynced)
					warnings = append(warnings, issues...)
					upsertErrors := 0
					if mutRes.Saved {
						for _, sym := range mutRes.Symbols {
							if _, uErr := t.reDB.UpsertRESymbolOverrideForTask(t.taskID, artID, sym); uErr == nil {
								refreshedCount++
							} else {
								upsertErrors++
								warnings = append(warnings, fmt.Sprintf("refresh symbol failed: %v", uErr))
							}
						}
					}
					synced = len(issues) == 0 && re.IDBBatchSynced(mutRes.Saved, len(persisted), syncedCount, upsertErrors)
				}
			}
			if !idbSaved {
				for _, op := range persisted {
					if op.OpKind == "rename_symbol" && op.NewValue != "" {
						_ = t.reDB.UpsertRESymbolFieldOverrideForTask(t.taskID, artID, op.VA, op.NewValue, "")
					} else if op.OpKind == "retype_symbol" && op.NewValue != "" {
						_ = t.reDB.UpsertRESymbolFieldOverrideForTask(t.taskID, artID, op.VA, "", op.NewValue)
					}
				}
			}
			return jsonResult(map[string]any{
				"applied_ops":       len(persisted),
				"total_count":       len(persisted),
				"synced_count":      syncedCount,
				"synced_to_i64":     synced,
				"synced_to_idb":     synced,
				"backend_mode":      backendMode,
				"elapsed_ms":        elapsedMs,
				"refreshed_symbols": refreshedCount,
				"warning":           strings.Join(warnings, "; "),
				"warnings":          warnings,
			})
		})
}

func (t *ToolSet) reIDBSessionExec() actool.CoreTool {
	return rwTool("re_idb_session_exec",
		"Execute bounded IDAPython directly inside REartex's managed persistent headless idalib session on the task's isolated .i64 overlay (~15-50ms warm). Use mutate=false (default) for fast read-only IDB queries (structs, types, xrefs, microcode, ctree) or mutate=true to apply advanced IDA/Hex-Rays edits, commit an atomic .i64 snapshot, record an audit op, and sync refreshed pseudocode/ASM for refresh_vas and modified functions. Pre-loaded helpers: ida_*, idautils, idc, idaapi, hexrays, image_base, refresh_va(ea), apply_enum(func_ea, target, enum_spec), ensure_standard_tils().",
		obj(map[string]any{
			"artifact_id": idp("task-authorized artifact_id"),
			"script":      str("IDAPython script to execute (max 32 KiB)"),
			"mutate":      boolp("set true to persist .i64 changes and refresh symbols in DB (default false)"),
			"refresh_vas": map[string]any{"type": "array", "items": str("hex VA of function to re-decompile & sync after mutate=true")},
			"note":        str("brief rationale"),
			"timeout_sec": intp("timeout in seconds (default 30, max 90)"),
		}, "artifact_id", "script"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if err := t.requireREStore(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var a struct {
				ArtifactID json.RawMessage `json:"artifact_id"`
				Script     string          `json:"script"`
				Mutate     bool            `json:"mutate"`
				RefreshVAs []string        `json:"refresh_vas"`
				Note       string          `json:"note"`
				TimeoutSec int             `json:"timeout_sec"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid args: " + err.Error()), nil
			}
			artID := pid(a.ArtifactID)
			if artID <= 0 || strings.TrimSpace(a.Script) == "" {
				return actool.Errorf("artifact_id and non-empty script are required"), nil
			}
			art, _, err := t.reDB.GetTaskArtifact(t.taskID, artID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.reBlobs == nil {
				return actool.Errorf("artifact blob store unavailable"), nil
			}
			blobPath, err := t.reBlobs.BlobPath(art.SHA256)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res, err := re.ExecIDASessionScriptForTask(ctx, blobPath, t.taskID, re.IDASessionExecRequest{
				Script:     a.Script,
				Mutate:     a.Mutate,
				RefreshVAs: a.RefreshVAs,
				Note:       a.Note,
				TimeoutSec: a.TimeoutSec,
			}, "")
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			refreshed := 0
			var warnings []string
			if a.Mutate {
				var firstVA uint64
				if len(res.Symbols) > 0 && res.Symbols[0].VA != nil {
					firstVA = *res.Symbols[0].VA
				}
				_, _ = t.reDB.InsertREIDBOp(re.IDBOp{
					TaskID:      t.taskID,
					ArtifactID:  artID,
					OpKind:      "idapython",
					VA:          firstVA,
					NewValue:    strings.TrimSpace(a.Script),
					SyncedToIDB: res.OK && res.Saved,
					Author:      "ai",
					Note:        strings.TrimSpace(a.Note),
				})
				if res.SaveError != "" {
					warnings = append(warnings, res.SaveError)
				}
				if res.OK && res.Saved {
					for _, sym := range res.Symbols {
						if _, uErr := t.reDB.UpsertRESymbolOverrideForTask(t.taskID, artID, sym); uErr == nil {
							refreshed++
						} else {
							warnings = append(warnings, uErr.Error())
						}
					}
				}
			}
			return jsonResult(map[string]any{
				"ok":                res.OK,
				"error":             res.Error,
				"stdout":            res.Stdout,
				"stderr":            res.Stderr,
				"saved":             res.Saved,
				"save_error":        res.SaveError,
				"backend_mode":      res.BackendMode,
				"ida_version":       res.IDAVersion,
				"elapsed_ms":        res.ElapsedMs,
				"refreshed_symbols": refreshed,
				"warnings":          warnings,
			})
		})
}
