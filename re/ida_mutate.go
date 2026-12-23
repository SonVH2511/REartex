package re

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ParseHexByteString parses flexible hex byte inputs such as "90 90", "0x74 0x33", "9090", or "\x90\x90".
func ParseHexByteString(s string) ([]byte, string, error) {
	cleaned := strings.NewReplacer(",", " ", "0x", " ", "0X", " ", `\x`, " ", `\X`, " ").Replace(strings.TrimSpace(s))
	fields := strings.Fields(cleaned)
	if len(fields) == 0 {
		return nil, "", errors.New("empty hex byte sequence")
	}
	var raw []byte
	if len(fields) == 1 && len(fields[0]) > 2 && len(fields[0])%2 == 0 {
		b, err := hex.DecodeString(fields[0])
		if err != nil {
			return nil, "", fmt.Errorf("invalid hex bytes: %w", err)
		}
		raw = b
	} else {
		raw = make([]byte, 0, len(fields))
		for _, f := range fields {
			if len(f) == 1 {
				f = "0" + f
			}
			if len(f) != 2 {
				return nil, "", fmt.Errorf("invalid byte token %q (expected 2-digit hex)", f)
			}
			b, err := hex.DecodeString(f)
			if err != nil {
				return nil, "", fmt.Errorf("invalid hex byte %q", f)
			}
			raw = append(raw, b[0])
		}
	}
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, "", fmt.Errorf("patch length %d out of bounds (1..4096 bytes)", len(raw))
	}
	parts := make([]string, len(raw))
	for i, b := range raw {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return raw, strings.Join(parts, " "), nil
}

type IDBOpResult struct {
	ID            int64  `json:"id"`
	OpKind        string `json:"op_kind"`
	VA            uint64 `json:"va"`
	OK            bool   `json:"ok"`
	Error         string `json:"error"`
	OriginalBytes string `json:"original_bytes"`
}

type idaMutateScriptResult struct {
	Saved       bool          `json:"saved"`
	SaveError   string        `json:"save_error"`
	Warnings    []string      `json:"warnings,omitempty"`
	Results     []IDBOpResult `json:"results"`
	Symbols     []Symbol      `json:"symbols"`
	BackendMode string        `json:"backend_mode,omitempty"`
	ElapsedMs   int64         `json:"elapsed_ms,omitempty"`
}

// ApplyIDBOps executes one or more IDA mutations against the cached .i64 database.
// Prefer ApplyIDBOpsForTask so each task writes only to its isolated copy-on-write .i64 overlay.
func ApplyIDBOps(ctx context.Context, blobPath string, ops []IDBOp, scriptDir string) (*idaMutateScriptResult, error) {
	return ApplyIDBOpsForTask(ctx, blobPath, 0, ops, scriptDir)
}

// ApplyIDBOpsForTask executes one or more IDA mutations against a task-private copy-on-write
// `.i64` overlay (`tasks/task_<taskID>/sample.i64`), keeping the SHA-keyed baseline `.i64`
// immutable so independent tasks analyzing the same binary never contaminate each other.
func ApplyIDBOpsForTask(ctx context.Context, blobPath string, taskID int64, ops []IDBOp, scriptDir string) (*idaMutateScriptResult, error) {
	if len(ops) == 0 {
		return &idaMutateScriptResult{Saved: true}, nil
	}
	bin, ok := FindProviderBinary("ida")
	if !ok {
		return nil, errors.New("IDA headless binary (idat64) not found; operations recorded in ledger only")
	}
	scriptPath, err := locateREScript("ida_mutate.py", scriptDir)
	if err != nil {
		return nil, err
	}
	baseDir, baseI64, taskDir, taskI64, err := resolveTaskIDBCachePaths(blobPath, taskID)
	if err != nil {
		return nil, err
	}

	mu := lockIDAArtifact(baseDir)
	defer mu.Unlock()

	workDir, workI64, err := prepareMutateWorkIDB(baseDir, baseI64, taskDir, taskI64, taskID)
	if err != nil {
		return nil, err
	}
	cleanIDAUnpackedFragments(workDir, workI64)

	// Fast path: REartex-managed persistent headless idalib session (~20-50ms vs ~5-15s idat64 cold start).
	if sessRes, sErr := tryApplyIDBOpsViaSession(ctx, baseDir, workDir, workI64, blobPath, taskID, ops, scriptDir); sErr == nil && sessRes != nil {
		return sessRes, nil
	}

	// Fallback path: cold idat64 subprocess (ensure no stale idalib session remains for this overlay).
	invalidateIDASessionByBaseDir(baseDir, taskID)
	tStart := time.Now()

	tmpDir, err := MkdirScratchForBlob(blobPath, "artex-ida-mut-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	opsJSON := filepath.Join(tmpDir, "ops.json")
	outJSON := filepath.Join(tmpDir, "out.json")
	logFile := filepath.Join(tmpDir, "ida_mut.log")

	b, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(opsJSON, b, 0o600); err != nil {
		return nil, err
	}

	extraEnv := tempDirEnv(tmpDir)
	if cleanUsr := prepareCleanIDAUserDir(baseDir); cleanUsr != "" {
		extraEnv = append(extraEnv, "IDAUSR="+cleanUsr)
	}

	saveTmp := filepath.Join(workDir, "sample.next.i64")
	_ = os.Remove(saveTmp)
	defer os.Remove(saveTmp)

	scriptArg := fmt.Sprintf(`%s "%s" "%s" "%s"`, scriptPath, opsJSON, outJSON, saveTmp)
	cliArgs := []string{"-A", "-L" + logFile, "-S" + scriptArg, workI64}
	_, stderr, runErr := runBoundedCmdEnv(ctx, extraEnv, bin, cliArgs...)
	cleanIDAUnpackedFragments(workDir, workI64)

	rawOut, readErr := os.ReadFile(outJSON)
	if readErr != nil {
		logTail := ""
		lb, lErr := os.ReadFile(logFile)
		if lErr == nil && len(lb) > 0 {
			logTail = trimLogTail(lb, 1600)
		}
		hint := ""
		if isCorruptIDBOutput(stderr, lb) {
			quarantineCorruptIDB(workI64)
			if workI64 != baseI64 {
				hint = " (corrupted task .i64 quarantined; baseline .i64 is intact — replay active IDB ops)"
			} else {
				hint = " (corrupted baseline .i64 quarantined; rebuild baseline .i64 and replay active IDB ops)"
			}
		}
		return nil, fmt.Errorf("IDA mutator did not produce output (%v)%s: %s %s", runErr, hint, trimLogTail(stderr, 400), logTail)
	}
	var parsed idaMutateScriptResult
	if err := json.Unmarshal(rawOut, &parsed); err != nil {
		return nil, fmt.Errorf("parse IDA mutator JSON: %w", err)
	}
	parsed.BackendMode = "idat64_batch"
	parsed.ElapsedMs = time.Since(tStart).Milliseconds()
	if parsed.Saved {
		if !isValidIDBFile(saveTmp) {
			parsed.Saved = false
			parsed.Symbols = nil
			parsed.SaveError = "IDA produced a corrupted staged .i64 (missing Root Node); preserved previous .i64 and discarded refreshed symbols"
		} else if rErr := os.Rename(saveTmp, workI64); rErr != nil {
			parsed.Saved = false
			parsed.Symbols = nil
			parsed.SaveError = fmt.Sprintf("commit staged .i64: %v", rErr)
		}
	}
	return &parsed, nil
}

// prepareMutateWorkIDB validates the shared baseline .i64 and (when taskID > 0) validates
// an existing task-private overlay instead of blindly running IDA against a corrupt file.
// If the task overlay is corrupt, it is quarantined without silently cloning the baseline,
// avoiding accidental loss of prior synced ops before the caller replays them.
func prepareMutateWorkIDB(baseDir, baseI64, taskDir, taskI64 string, taskID int64) (string, string, error) {
	if st, sErr := os.Stat(baseI64); sErr != nil || st.IsDir() || st.Size() == 0 {
		return "", "", errors.New("cached .i64 database not built yet; run IDA static analyzer once first")
	}
	if !isValidIDBFile(baseI64) {
		return "", "", errors.New("cached baseline .i64 appears corrupted or empty (missing Root Node); rebuild it first")
	}
	if taskID <= 0 {
		return baseDir, baseI64, nil
	}
	if st, sErr := os.Stat(taskI64); sErr == nil && !st.IsDir() && st.Size() > 0 {
		if !isValidIDBFile(taskI64) {
			cleanIDAUnpackedFragments(taskDir, taskI64)
			quarantineCorruptIDB(taskI64)
			return "", "", errors.New("cached task .i64 appears corrupted or empty (missing Root Node) and was quarantined; baseline .i64 is healthy — replay active IDB ops before mutating")
		}
		return taskDir, taskI64, nil
	}
	cleanIDAUnpackedFragments(baseDir, baseI64)
	if cErr := copyFileAtomic(baseI64, taskI64); cErr != nil {
		return "", "", fmt.Errorf("create task-scoped .i64 overlay: %w", cErr)
	}
	return taskDir, taskI64, nil
}

// CopyIDBSnapshot safely copies the cached baseline `.i64` database while holding the artifact lock.
func CopyIDBSnapshot(blobPath string) ([]byte, error) {
	return CopyIDBSnapshotForTask(blobPath, 0)
}

// CopyIDBSnapshotForTask safely copies the task-private `.i64` overlay when present
// (falling back to the clean SHA baseline `.i64` when the task has no mutations).
func CopyIDBSnapshotForTask(blobPath string, taskID int64) ([]byte, error) {
	baseDir, baseI64, taskDir, taskI64, err := resolveTaskIDBCachePaths(blobPath, taskID)
	if err != nil {
		return nil, err
	}
	mu := lockIDAArtifact(baseDir)
	defer mu.Unlock()

	targetDir, targetI64 := baseDir, baseI64
	if taskID > 0 {
		if st, sErr := os.Stat(taskI64); sErr == nil && !st.IsDir() && st.Size() > 0 {
			if !isValidIDBFile(taskI64) {
				return nil, errors.New("cached task .i64 appears corrupted or empty (missing Root Node); baseline .i64 is separate — replay active task IDB ops before exporting")
			}
			targetDir, targetI64 = taskDir, taskI64
		}
	}
	if st, sErr := os.Stat(targetI64); sErr != nil || st.IsDir() || st.Size() == 0 {
		return nil, errors.New("no cached .i64 database exists for this artifact yet — run the IDA analyzer first")
	}
	if targetI64 == baseI64 && !isValidIDBFile(baseI64) {
		return nil, errors.New("cached baseline .i64 appears corrupted or empty (missing Root Node); rebuild it before exporting")
	}
	cleanIDAUnpackedFragments(targetDir, targetI64)
	return os.ReadFile(targetI64)
}

// BuildPatchedBinary creates an in-memory copy of the immutable read-only artifact bytes
// and applies all active `patch_bytes` operations in chronological order.
func BuildPatchedBinary(raw []byte, am *AddressMap, ops []IDBOp) ([]byte, int, error) {
	patched, applied, _, err := BuildPatchedBinaryDetailed(raw, am, ops)
	return patched, applied, err
}

// BuildPatchedBinaryDetailed applies all active `patch_bytes` operations in chronological
// order and reports every patch operation that could not be mapped onto file-backed bytes.
func BuildPatchedBinaryDetailed(raw []byte, am *AddressMap, ops []IDBOp) ([]byte, int, []SkippedPatchOp, error) {
	if len(raw) == 0 {
		return nil, 0, nil, errors.New("empty artifact blob")
	}
	patched := make([]byte, len(raw))
	copy(patched, raw)

	applied := 0
	var skipped []SkippedPatchOp
	for _, op := range ops {
		if op.Reverted || op.OpKind != "patch_bytes" {
			continue
		}
		if strings.TrimSpace(op.PatchedBytes) == "" {
			skipped = append(skipped, SkippedPatchOp{
				OpID: op.ID, VA: op.VA, VAHex: fmt.Sprintf("0x%x", op.VA),
				Reason: "empty patched_bytes payload",
			})
			continue
		}
		pb, _, err := ParseHexByteString(op.PatchedBytes)
		if err != nil || len(pb) == 0 {
			reason := "empty decoded bytes"
			if err != nil {
				reason = "invalid hex bytes: " + err.Error()
			}
			skipped = append(skipped, SkippedPatchOp{
				OpID: op.ID, VA: op.VA, VAHex: fmt.Sprintf("0x%x", op.VA),
				Reason: reason,
			})
			continue
		}
		var fileOff uint64
		if am != nil {
			tr, tErr := am.Translate(AddrVA, op.VA, uint64(len(pb)))
			if tErr != nil || tr.FileOffset == nil {
				reason := "VA has no file-backed offset (BSS or unmapped)"
				if tErr != nil {
					reason = tErr.Error()
				}
				skipped = append(skipped, SkippedPatchOp{
					OpID: op.ID, VA: op.VA, VAHex: fmt.Sprintf("0x%x", op.VA),
					Reason: reason,
				})
				continue
			}
			fileOff = *tr.FileOffset
		} else {
			fileOff = op.VA
		}
		if fileOff+uint64(len(pb)) > uint64(len(patched)) {
			skipped = append(skipped, SkippedPatchOp{
				OpID: op.ID, VA: op.VA, VAHex: fmt.Sprintf("0x%x", op.VA),
				Reason: fmt.Sprintf("file span [0x%x..0x%x) exceeds file size 0x%x", fileOff, fileOff+uint64(len(pb)), len(patched)),
			})
			continue
		}
		copy(patched[fileOff:], pb)
		applied++
	}
	return patched, applied, skipped, nil
}

// GenerateIDAPythonSyncScript emits a standalone IDAPython script (IDA 8.x / 9.x)
// that replays all recorded renames, variable renames/retypes, prototypes, comments,
// undefine/make_code/make_func actions, and byte patches inside an already-open IDA Pro GUI.
func GenerateIDAPythonSyncScript(filename string, ops []IDBOp, anns []Annotation) string {
	var sb strings.Builder
	sb.WriteString("#!/usr/bin/env python3\n")
	sb.WriteString("# ARTEX -> IDA Pro Live Sync Script\n")
	sb.WriteString(fmt.Sprintf("# Target: %s\n", filename))
	sb.WriteString(fmt.Sprintf("# Generated: %s\n", time.Now().UTC().Format(time.RFC3339)))
	sb.WriteString("# Usage in IDA Pro GUI: File -> Script file... (Alt+F7)\n\n")
	sb.WriteString("import ida_auto, ida_bytes, ida_funcs, ida_nalt, ida_name, ida_offset, ida_typeinf, ida_ua, idc\n")
	sb.WriteString("try:\n    import ida_hexrays\n    HAS_HR = bool(ida_hexrays.init_hexrays_plugin())\nexcept Exception:\n    HAS_HR = False\n\n")
	sb.WriteString(`def _set_lvar_type(func_ea, var_name, type_str):
    if not HAS_HR:
        return
    tif = ida_typeinf.tinfo_t()
    flags = getattr(ida_typeinf, "PT_SIL", 0) | getattr(ida_typeinf, "PT_TYP", 0)
    if ida_typeinf.parse_decl(tif, None, type_str.rstrip(";") + ";", flags) is None:
        ida_typeinf.parse_decl(tif, None, type_str.rstrip(";") + " __tmp;", getattr(ida_typeinf, "PT_SIL", 0))
    if tif.empty():
        return
    cfunc = ida_hexrays.decompile(func_ea)
    if not cfunc:
        return
    for lv in cfunc.get_lvars():
        if lv.name == var_name:
            lsi = ida_hexrays.lvar_saved_info_t()
            lsi.ll = lv
            lsi.type = tif
            ida_hexrays.modify_user_lvar_info(func_ea, ida_hexrays.MLI_TYPE, lsi)
            break

def apply_artex_edits():
    applied = 0
`)

	for _, op := range ops {
		if op.Reverted {
			continue
		}
		fva := op.VA
		if op.FuncVA != nil && *op.FuncVA > 0 {
			fva = *op.FuncVA
		}
		switch op.OpKind {
		case "rename_symbol":
			sb.WriteString(fmt.Sprintf("    ida_name.set_name(0x%X, %q, ida_name.SN_NOWARN | ida_name.SN_FORCE); applied += 1\n", op.VA, op.NewValue))
		case "rename_lvar":
			sb.WriteString(fmt.Sprintf("    if HAS_HR: ida_hexrays.rename_lvar(0x%X, %q, %q); applied += 1\n", fva, op.TargetName, op.NewValue))
		case "retype_symbol":
			sb.WriteString(fmt.Sprintf("    idc.SetType(0x%X, %q); applied += 1\n", op.VA, op.NewValue))
		case "retype_lvar":
			sb.WriteString(fmt.Sprintf("    _set_lvar_type(0x%X, %q, %q); applied += 1\n", fva, op.TargetName, op.NewValue))
		case "set_comment":
			sb.WriteString(fmt.Sprintf("    idc.set_cmt(0x%X, %q, 1); applied += 1\n", op.VA, op.NewValue))
		case "patch_bytes":
			if pb, _, err := ParseHexByteString(op.PatchedBytes); err == nil {
				sb.WriteString(fmt.Sprintf("    ida_bytes.patch_bytes(0x%X, bytes.fromhex(%q)); applied += 1\n", op.VA, hex.EncodeToString(pb)))
			}
		case "undefine":
			sz := op.ByteLen
			if sz <= 0 {
				sz = 1
			}
			sb.WriteString(fmt.Sprintf("    ida_bytes.del_items(0x%X, ida_bytes.DELIT_EXPAND, %d); applied += 1\n", op.VA, sz))
		case "make_code":
			sb.WriteString(fmt.Sprintf("    ida_ua.create_insn(0x%X); applied += 1\n", op.VA))
		case "make_func":
			sb.WriteString(fmt.Sprintf("    ida_ua.create_insn(0x%X); ida_funcs.add_func(0x%X); applied += 1\n", op.VA, op.VA))
		case "make_data":
			sz := normalizeDataSize(op.ByteLen, op.NewValue)
			sb.WriteString(fmt.Sprintf("    ida_bytes.del_items(0x%X, ida_bytes.DELIT_EXPAND, %d); ", op.VA, sz))
			switch sz {
			case 2:
				sb.WriteString(fmt.Sprintf("ida_bytes.create_word(0x%X, 2); applied += 1\n", op.VA))
			case 4:
				sb.WriteString(fmt.Sprintf("ida_bytes.create_dword(0x%X, 4); applied += 1\n", op.VA))
			case 8:
				sb.WriteString(fmt.Sprintf("ida_bytes.create_qword(0x%X, 8); applied += 1\n", op.VA))
			default:
				sb.WriteString(fmt.Sprintf("ida_bytes.create_byte(0x%X, 1); applied += 1\n", op.VA))
			}
		case "make_offset":
			sz := op.ByteLen
			if sz != 4 && sz != 8 {
				sz = 8
			}
			createFn := "create_qword"
			if sz == 4 {
				createFn = "create_dword"
			}
			if strings.EqualFold(strings.TrimSpace(op.NewValue), "scalar") {
				sb.WriteString(fmt.Sprintf("    ida_bytes.del_items(0x%X, ida_bytes.DELIT_EXPAND, %d); ida_bytes.%s(0x%X, %d); applied += 1\n", op.VA, sz, createFn, op.VA, sz))
			} else {
				sb.WriteString(fmt.Sprintf("    ida_bytes.del_items(0x%X, ida_bytes.DELIT_EXPAND, %d); ida_bytes.%s(0x%X, %d); ida_offset.op_plain_offset(0x%X, 0, 0); applied += 1\n", op.VA, sz, createFn, op.VA, sz, op.VA))
			}
		case "make_string":
			sb.WriteString(fmt.Sprintf("    ida_bytes.create_strlit(0x%X, %d, ida_nalt.STRTYPE_C); applied += 1\n", op.VA, op.ByteLen))
		case "define_type":
			sb.WriteString(fmt.Sprintf("    ida_typeinf.parse_decls(ida_typeinf.get_idati(), %q, None, ida_typeinf.HTI_DCL); applied += 1\n", strings.TrimSpace(op.NewValue)))
		case "set_num_format":
			nv := strings.TrimSpace(op.NewValue)
			low := strings.ToLower(nv)
			if strings.HasPrefix(low, "enum:") && op.VA != 0 {
				spec := strings.TrimSpace(nv[5:])
				sb.WriteString(fmt.Sprintf("    _tid = ida_typeinf.get_named_type_tid(%q); (ida_bytes.op_enum(0x%X, 1, _tid, 0) if _tid != idc.BADADDR else None); applied += 1\n", spec, op.VA))
			} else if fnName := map[string]string{"char": "op_chr", "hex": "op_hex", "dec": "op_dec", "bin": "op_bin", "oct": "op_oct"}[low]; fnName != "" && op.VA != 0 {
				sb.WriteString(fmt.Sprintf("    ida_bytes.%s(0x%X, 1); applied += 1\n", fnName, op.VA))
			}
		case "idapython":
			sb.WriteString(fmt.Sprintf("    # Recorded idapython mutation at 0x%X (%s)\n", op.VA, op.Note))
		}
	}

	// Also export verified/analyst annotations that weren't already emitted as IDB ops
	for _, a := range anns {
		if a.VA == nil {
			continue
		}
		if strings.TrimSpace(a.RenamedTo) != "" {
			sb.WriteString(fmt.Sprintf("    ida_name.set_name(0x%X, %q, ida_name.SN_NOWARN | ida_name.SN_FORCE); applied += 1\n", *a.VA, a.RenamedTo))
		}
		if strings.TrimSpace(a.Comment) != "" {
			cmt := a.Comment
			if a.Label != "" {
				cmt = "[" + a.Label + "] " + cmt
			}
			sb.WriteString(fmt.Sprintf("    idc.set_cmt(0x%X, %q, 1); applied += 1\n", *a.VA, cmt))
		}
	}

	sb.WriteString("    ida_auto.auto_wait()\n")
	sb.WriteString("    print('[ARTEX] Applied %d edits to IDA database.' % applied)\n\n")
	sb.WriteString("if __name__ == '__main__':\n    apply_artex_edits()\n")
	return sb.String()
}
