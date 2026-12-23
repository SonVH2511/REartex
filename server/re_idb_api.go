package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func shouldMarkIDBOpSynced(idbSaved, opOK bool) bool {
	return idbSaved && opOK
}

func (s *Server) reGetArtifactLinearView(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	art, am, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.m.REBlobs() == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}
	blobPath, _, verifyBytes, err := s.m.REBlobs().VerifyOnce(art.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	q := r.URL.Query()
	var focusVA uint64
	if rawVA := strings.TrimSpace(q.Get("va")); rawVA != "" {
		if _, v, pErr := re.ParseAddressString(rawVA); pErr == nil {
			focusVA = v
		}
	}
	windowBytes := uint64(0xC00)
	if rawWin := strings.TrimSpace(q.Get("window")); rawWin != "" {
		if _, v, pErr := re.ParseAddressString(rawWin); pErr == nil && v >= 0x40 && v <= 0x2000 {
			windowBytes = v
		}
	}
	var beforeBytes uint64
	if q.Get("center") == "1" || q.Get("center") == "true" {
		beforeBytes = 0x400
	}

	// Query symbols & incoming DATA XREFs in a slightly wider range around focusVA
	symStart := uint64(0)
	if focusVA > windowBytes {
		symStart = focusVA - windowBytes
	}
	symEnd := focusVA + windowBytes*2
	syms, symErr := pg.ListRESymbolsInVARange(taskID, aid, symStart, symEnd)
	if symErr != nil {
		writeErr(w, http.StatusInternalServerError, "read symbols in range failed: "+symErr.Error())
		return
	}
	incomingXrefs, xErr := pg.ListREXrefsInTargetRange(taskID, aid, symStart, symEnd)
	if xErr != nil {
		writeErr(w, http.StatusInternalServerError, "read xrefs in range failed: "+xErr.Error())
		return
	}
	symNames, nErr := s.symbolNames.load(pg, taskID, aid)
	if nErr != nil {
		writeErr(w, http.StatusInternalServerError, "read symbol name map failed: "+nErr.Error())
		return
	}
	activeOps, opErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
	if opErr != nil {
		writeErr(w, http.StatusInternalServerError, "read IDB patch ledger failed: "+opErr.Error())
		return
	}
	hasIDB := re.HasCachedIDADatabaseForTask(blobPath, taskID)

	resp, err := re.BuildLinearViewWithExtras(
		r.Context(), art, am, nil, blobPath, focusVA, windowBytes, beforeBytes, syms, activeOps, hasIDB,
		re.LinearViewExtras{IncomingXrefs: incomingXrefs, SymbolNames: symNames},
	)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp.BytesRead += verifyBytes
	w.Header().Set("X-Artex-Blob-Bytes-Read", strconv.FormatInt(resp.BytesRead, 10))
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) reListIDBOps(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	art, _, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	incRev := r.URL.Query().Get("include_reverted") == "1" || r.URL.Query().Get("include_reverted") == "true"
	ops, err := pg.ListREIDBOps(taskID, aid, incRev)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	hasIDB := false
	if s.m.REBlobs() != nil {
		if bp, bErr := s.m.REBlobs().BlobPath(art.SHA256); bErr == nil {
			hasIDB = re.HasCachedIDADatabaseForTask(bp, taskID)
		}
	}
	if ops == nil {
		ops = []re.IDBOp{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ops":     ops,
		"has_idb": hasIDB,
	})
}

func (s *Server) reMutateIDB(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, liveTask, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	art, am, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var body struct {
		Ops     []re.IDBOpInput `json:"ops"`
		Author  string          `json:"author"`
		Compact bool            `json:"compact"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	compact := body.Compact || r.URL.Query().Get("compact") == "1" || strings.EqualFold(r.URL.Query().Get("compact"), "true")
	if len(body.Ops) == 0 {
		writeErr(w, http.StatusBadRequest, "ops array is required")
		return
	}
	if len(body.Ops) > 100 {
		writeErr(w, http.StatusBadRequest, "max 100 ops per batch")
		return
	}
	author := strings.TrimSpace(body.Author)
	if author == "" {
		author = "analyst"
	}

	var raw []byte
	var blobPath string
	if s.m.REBlobs() != nil {
		raw, _ = s.m.REBlobs().ReadVerified(art.SHA256)
		blobPath, _ = s.m.REBlobs().BlobPath(art.SHA256)
	}

	// Compute current effective binary state (prior active patches applied) so stacked
	// patch_bytes ops record true prior bytes instead of always recording the unpatched blob.
	var effectiveBytes []byte
	if len(raw) > 0 {
		priorOps, _ := pg.ListActiveREIDBOpsAsc(taskID, aid)
		if eff, _, _, pErr := re.BuildPatchedBinaryDetailed(raw, am, priorOps); pErr == nil && len(eff) > 0 {
			effectiveBytes = eff
		} else {
			effectiveBytes = make([]byte, len(raw))
			copy(effectiveBytes, raw)
		}
	}

	// Pass 1: Validate the ENTIRE batch before writing anything to the database ledger.
	toInsert := make([]re.IDBOp, 0, len(body.Ops))
	for idx, in := range body.Ops {
		kind := strings.ToLower(strings.TrimSpace(in.OpKind))
		switch kind {
		case "rename_symbol", "rename_lvar", "retype_symbol", "retype_lvar",
			"set_comment", "patch_bytes", "undefine", "make_code", "make_func",
			"make_data", "make_offset", "make_string",
			"define_type", "set_num_format":
		default:
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: unsupported op_kind: %s", idx, in.OpKind))
			return
		}

		var va uint64
		if rawVA := strings.TrimSpace(in.VA); rawVA != "" {
			_, parsedVA, pErr := re.ParseAddressString(rawVA)
			if pErr != nil {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: invalid va %s: %v", idx, in.VA, pErr))
				return
			}
			va = parsedVA
		} else if in.SymbolID != 0 {
			if symObj, sErr := pg.GetRESymbol(taskID, aid, in.SymbolID); sErr == nil && symObj != nil && symObj.VA != nil {
				va = *symObj.VA
			}
		} else if kind == "define_type" {
			va = 0
		} else {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: va or symbol_id is required", idx))
			return
		}
		var funcVA *uint64
		if strings.TrimSpace(in.FuncVA) != "" {
			if _, fv, fErr := re.ParseAddressString(strings.TrimSpace(in.FuncVA)); fErr == nil {
				funcVA = &fv
			} else {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: invalid func_va %s: %v", idx, in.FuncVA, fErr))
				return
			}
		}

		op := re.IDBOp{
			TaskID:     taskID,
			ArtifactID: aid,
			OpKind:     kind,
			VA:         va,
			FuncVA:     funcVA,
			TargetName: strings.TrimSpace(in.TargetName),
			NewValue:   strings.TrimSpace(in.NewValue),
			Author:     author,
			Note:       strings.TrimSpace(in.Note),
		}
		if in.SymbolID > 0 {
			sid := in.SymbolID
			op.SymbolID = &sid
		}

		// Capture prior state / effective bytes for clean Undo/Revert
		switch kind {
		case "rename_symbol":
			if op.NewValue == "" {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: new_value is required for rename_symbol", idx))
				return
			}
			var existing *re.Symbol
			if op.SymbolID != nil && *op.SymbolID != 0 {
				existing, _ = pg.GetRESymbol(taskID, aid, *op.SymbolID)
			}
			if existing == nil && va > 0 {
				existing, _ = pg.GetRESymbolByVA(taskID, aid, va)
			}
			if existing != nil {
				op.OldValue = existing.Name
				if op.SymbolID == nil && existing.ID > 0 {
					sid := existing.ID
					op.SymbolID = &sid
				}
			}
		case "rename_lvar", "retype_lvar":
			if op.TargetName == "" || op.NewValue == "" {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: target_name and new_value are required for %s", idx, kind))
				return
			}
		case "retype_symbol":
			if op.NewValue == "" {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: new_value is required for retype_symbol", idx))
				return
			}
			var existing *re.Symbol
			if op.SymbolID != nil && *op.SymbolID > 0 {
				existing, _ = pg.GetRESymbol(taskID, aid, *op.SymbolID)
			}
			if existing == nil && va > 0 {
				existing, _ = pg.GetRESymbolByVA(taskID, aid, va)
			}
			if existing != nil {
				op.OldValue = existing.Signature
			}
		case "patch_bytes":
			pb, normHex, hErr := re.ParseHexByteString(in.HexBytes)
			if hErr != nil {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: %v", idx, hErr))
				return
			}
			op.PatchedBytes = normHex
			op.ByteLen = len(pb)
			if len(effectiveBytes) > 0 && am != nil {
				if tr, tErr := am.Translate(re.AddrVA, va, uint64(len(pb))); tErr == nil && tr.FileOffset != nil {
					off := *tr.FileOffset
					if off+uint64(len(pb)) <= uint64(len(effectiveBytes)) {
						origParts := make([]string, len(pb))
						for i := range pb {
							origParts[i] = fmt.Sprintf("%02X", effectiveBytes[off+uint64(i)])
						}
						op.OriginalBytes = strings.Join(origParts, " ")
						// Advance in-memory effectiveBytes so a second patch in the same batch sees the updated bytes
						copy(effectiveBytes[off:], pb)
					}
				}
			}
		case "undefine":
			sz := in.Size
			if sz <= 0 {
				sz = 1
			}
			if sz > 4096 {
				sz = 4096
			}
			op.ByteLen = sz
		case "make_data":
			sz := in.Size
			switch strings.ToLower(op.NewValue) {
			case "db", "byte":
				sz = 1
				op.NewValue = "db"
			case "dw", "word":
				sz = 2
				op.NewValue = "dw"
			case "dd", "dword":
				sz = 4
				op.NewValue = "dd"
			case "dq", "qword":
				sz = 8
				op.NewValue = "dq"
			default:
				switch sz {
				case 2:
					op.NewValue = "dw"
				case 4:
					op.NewValue = "dd"
				case 8:
					op.NewValue = "dq"
				default:
					sz = 1
					op.NewValue = "db"
				}
			}
			op.ByteLen = sz
		case "make_offset":
			sz := in.Size
			if sz != 2 && sz != 4 && sz != 8 {
				if art.Bits == 32 {
					sz = 4
				} else {
					sz = 8
				}
			}
			op.ByteLen = sz
			if op.NewValue == "" {
				op.NewValue = "offset"
			}
		case "make_string":
			sz := in.Size
			if sz < 0 {
				sz = 0
			}
			if sz > 1024 {
				sz = 1024
			}
			op.ByteLen = sz
			if op.NewValue == "" {
				op.NewValue = "ascii"
			}
		case "define_type":
			if op.NewValue == "" {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: new_value (C type declaration) is required for define_type", idx))
				return
			}
		case "set_num_format":
			normFmt, valid := re.NormalizeIDBNumFormat(op.NewValue)
			if !valid {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("ops[%d]: new_value must be one of char|hex|dec|bin|oct|default|enum:<EnumOrMemberName>", idx))
				return
			}
			op.NewValue = normFmt
		}

		toInsert = append(toInsert, op)
	}

	// Pass 2: Commit the entire validated batch atomically in one SQL transaction.
	persisted, iErr := pg.InsertREIDBOpsTx(toInsert)
	if iErr != nil {
		writeErr(w, http.StatusInternalServerError, iErr.Error())
		return
	}

	// Pass 3: Detect managed (.NET dnSpy/ILSpy or Android/Java JADX) overlay path vs native IDA .i64!
	resp := re.IDBMutateResponse{
		Ops:           persisted,
		LedgerUpdated: true,
		TotalCount:    len(persisted),
	}

	var managedTargets []*re.Symbol
	seenSymID := map[int64]bool{}
	isManagedArtifact := false
	for _, op := range persisted {
		var symObj *re.Symbol
		if op.SymbolID != nil && *op.SymbolID > 0 {
			symObj, _ = pg.GetRESymbol(taskID, aid, *op.SymbolID)
		}
		if symObj == nil && op.VA > 0 {
			symObj, _ = pg.GetRESymbolByVA(taskID, aid, op.VA)
		}
		if symObj != nil && re.IsManagedSource(symObj.Source) {
			isManagedArtifact = true
			if !seenSymID[symObj.ID] {
				seenSymID[symObj.ID] = true
				managedTargets = append(managedTargets, symObj)
			}
		}
	}

	idbSaved := false
	if isManagedArtifact {
		resp.BackendMode = "managed_overlay"
		// Instant task-scoped managed source overlay (~1ms, zero external decompiler relaunch).
		allActive, _ := pg.ListActiveREIDBOpsAsc(taskID, aid)
		for idx := range persisted {
			if err := pg.MarkREIDBOpSynced(persisted[idx].ID, true); err != nil {
				resp.Warnings = append(resp.Warnings, fmt.Sprintf("operation %d: mark synced failed: %v", persisted[idx].ID, err))
				continue
			}
			persisted[idx].SyncedToIDB = true
			resp.SyncedCount++
		}
		resp.IDBWarning = strings.Join(resp.Warnings, "; ")
		resp.SyncedToIDB = re.IDBBatchSynced(true, len(persisted), resp.SyncedCount, 0)
		for _, symObj := range managedTargets {
			re.ApplyManagedSourceOverlay(symObj, allActive)
			pg.EnrichRESymbol(taskID, art, symObj)
			if compact {
				symObj.Disasm = ""
				symObj.Pseudocode = ""
			}
			resp.Symbols = append(resp.Symbols, symObj)
		}
	} else if blobPath != "" {
		mutRes, mErr := re.ApplyIDBOpsForTask(r.Context(), blobPath, taskID, persisted, "")
		if mErr != nil {
			resp.IDBWarning = mErr.Error()
			resp.Warnings = []string{mErr.Error()}
		} else {
			idbSaved = mutRes.Saved
			resp.BackendMode = mutRes.BackendMode
			resp.ElapsedMs = mutRes.ElapsedMs
			var allWarnings []string
			if mutRes.SaveError != "" {
				allWarnings = append(allWarnings, mutRes.SaveError)
			} else if !mutRes.Saved {
				allWarnings = append(allWarnings, "IDA database was not saved; operations remain pending sync")
			}
			allWarnings = append(allWarnings, mutRes.Warnings...)
			syncedCount, issues := re.RecordIDBSync(persisted, mutRes.Results, mutRes.Saved, pg.MarkREIDBOpSynced)
			allWarnings = append(allWarnings, issues...)

			// Persist refreshed Hex-Rays pseudocode + disasm + name + signature into task-scoped overrides
			// (never mutate shared baseline re_symbols across tasks sharing the same binary SHA-256).
			upsertErrors := 0
			if mutRes.Saved {
				for _, refreshed := range mutRes.Symbols {
					up, uErr := pg.UpsertRESymbolOverrideForTask(taskID, aid, refreshed)
					if uErr != nil {
						upsertErrors++
						vaHex := uint64(0)
						if refreshed.VA != nil {
							vaHex = *refreshed.VA
						}
						allWarnings = append(allWarnings, fmt.Sprintf("refresh symbol 0x%x failed: %v", vaHex, uErr))
						continue
					}
					if up != nil {
						pg.EnrichRESymbol(taskID, art, up)
						if compact {
							// DB already persisted full refreshed pseudocode/disasm; omit bulky bodies from HTTP response.
							up.Disasm = ""
							up.Pseudocode = ""
						} else if up.Disasm != "" {
							up.Disasm = re.FormatIDADisasmListing(up)
						}
						resp.Symbols = append(resp.Symbols, up)
					}
				}
			}
			resp.SyncedCount = syncedCount
			resp.SyncedToIDB = len(issues) == 0 && re.IDBBatchSynced(mutRes.Saved, len(persisted), syncedCount, upsertErrors)
			if len(allWarnings) > 0 {
				resp.Warnings = allWarnings
				resp.IDBWarning = strings.Join(allWarnings, "; ")
			}
		}
	}

	// Even when .i64 didn't exist or failed to save (native only — managed uses overlay on read),
	// persist rename/retype strictly into task-scoped overrides so sibling tasks stay isolated.
	if !idbSaved && !isManagedArtifact {
		for _, op := range persisted {
			if op.OpKind == "rename_symbol" && op.NewValue != "" {
				_ = pg.UpsertRESymbolFieldOverrideForTask(taskID, aid, op.VA, op.NewValue, "")
			} else if op.OpKind == "retype_symbol" && op.NewValue != "" {
				_ = pg.UpsertRESymbolFieldOverrideForTask(taskID, aid, op.VA, "", op.NewValue)
			}
		}
	}

	resp.Ops = persisted
	if liveTask != nil {
		var detailLines []string
		for _, op := range persisted {
			line := fmt.Sprintf("- #%d %s @ 0x%x", op.ID, op.OpKind, op.VA)
			if op.FuncVA != nil && *op.FuncVA > 0 && *op.FuncVA != op.VA {
				line += fmt.Sprintf(" (func 0x%x)", *op.FuncVA)
			}
			if op.TargetName != "" {
				line += fmt.Sprintf(" target=%q", op.TargetName)
			}
			if op.NewValue != "" {
				val := op.NewValue
				if len(val) > 160 {
					val = val[:160] + "..."
				}
				line += fmt.Sprintf(" -> %q", val)
			}
			if op.PatchedBytes != "" {
				line += fmt.Sprintf(" bytes=%q", op.PatchedBytes)
			}
			if op.SyncedToIDB {
				line += " [synced]"
			} else {
				line += " [pending]"
			}
			detailLines = append(detailLines, line)
		}
		if len(resp.Warnings) > 0 {
			detailLines = append(detailLines, "Warnings: "+strings.Join(resp.Warnings, "; "))
		}
		modeLabel := resp.BackendMode
		if modeLabel == "" {
			modeLabel = "ledger_only"
		}
		metaBytes, _ := json.Marshal(map[string]any{
			"artifact_id":   aid,
			"backend_mode":  modeLabel,
			"elapsed_ms":    resp.ElapsedMs,
			"synced_count":  resp.SyncedCount,
			"total_count":   resp.TotalCount,
			"synced_to_idb": resp.SyncedToIDB,
			"author":        author,
		})
		worker := "external-brain"
		if strings.EqualFold(author, "analyst") || strings.EqualFold(author, "ui") {
			worker = "analyst"
		}
		act := s.emitTaskActivity(liveTask, db.Activity{
			Worker:    worker,
			Kind:      "tool_result",
			Tool:      "re_idb_apply_ops",
			ToolUseID: newServerToolUseID("idbmut"),
			IsError:   !resp.SyncedToIDB && len(resp.Warnings) > 0,
			Summary:   fmt.Sprintf("IDB mutate (%s, %dms): %d/%d synced on artifact #%d (%s)", modeLabel, resp.ElapsedMs, resp.SyncedCount, resp.TotalCount, aid, art.Filename),
			Detail:    strings.Join(detailLines, "\n"),
			Metadata:  stampExecutionOrigin(metaBytes, re.ExecOriginBackend),
		})
		resp.ActivityID = act.ID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) reRevertIDBOp(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, liveTask, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok1 := pathInt(r, "aid")
	opID, err2 := strconv.ParseInt(strings.TrimSpace(r.PathValue("opID")), 10, 64)
	if !ok1 || err2 != nil || opID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid artifact or op id")
		return
	}
	art, am, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	op, err := pg.GetREIDBOp(taskID, aid, opID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := pg.MarkREIDBOpReverted(taskID, aid, opID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	op.Reverted = true

	// Recompute effective state from ALL remaining active ops so stacked edits
	// (e.g. byte 0x10 -> 0x20 -> 0x30, then undo 0x30) restore 0x20 instead of raw 0x10!
	remainingOps, remErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
	var inverse *re.IDBOp
	switch op.OpKind {
	case "patch_bytes":
		restoredHex := ""
		if remErr == nil && s.m.REBlobs() != nil {
			if raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256); rErr == nil && len(raw) > 0 {
				if eff, _, _, pErr := re.BuildPatchedBinaryDetailed(raw, am, remainingOps); pErr == nil {
					byteLen := op.ByteLen
					if byteLen <= 0 {
						if pb, _, hErr := re.ParseHexByteString(op.PatchedBytes); hErr == nil {
							byteLen = len(pb)
						}
					}
					var fileOff uint64
					mapped := false
					if am != nil && byteLen > 0 {
						if tr, tErr := am.Translate(re.AddrVA, op.VA, uint64(byteLen)); tErr == nil && tr.FileOffset != nil {
							fileOff = *tr.FileOffset
							mapped = true
						}
					} else if byteLen > 0 {
						fileOff = op.VA
						mapped = true
					}
					if mapped && fileOff+uint64(byteLen) <= uint64(len(eff)) {
						parts := make([]string, byteLen)
						for i := 0; i < byteLen; i++ {
							parts[i] = fmt.Sprintf("%02X", eff[fileOff+uint64(i)])
						}
						restoredHex = strings.Join(parts, " ")
					}
				}
			}
		}
		if restoredHex == "" {
			restoredHex = strings.TrimSpace(op.OriginalBytes)
		}
		if restoredHex != "" {
			inverse = &re.IDBOp{OpKind: "patch_bytes", VA: op.VA, FuncVA: op.FuncVA, PatchedBytes: restoredHex}
		}
	case "rename_symbol":
		restoreName := ""
		for i := len(remainingOps) - 1; i >= 0; i-- {
			if remainingOps[i].OpKind == "rename_symbol" && remainingOps[i].VA == op.VA && remainingOps[i].NewValue != "" {
				restoreName = remainingOps[i].NewValue
				break
			}
		}
		if restoreName == "" {
			restoreName = op.OldValue
		}
		if restoreName == "" {
			restoreName = fmt.Sprintf("sub_%X", op.VA)
		}
		inverse = &re.IDBOp{OpKind: "rename_symbol", VA: op.VA, FuncVA: op.FuncVA, NewValue: restoreName}
	case "retype_symbol":
		restoreSig := ""
		for i := len(remainingOps) - 1; i >= 0; i-- {
			if remainingOps[i].OpKind == "retype_symbol" && remainingOps[i].VA == op.VA && remainingOps[i].NewValue != "" {
				restoreSig = remainingOps[i].NewValue
				break
			}
		}
		if restoreSig == "" {
			restoreSig = op.OldValue
		}
		if restoreSig != "" {
			inverse = &re.IDBOp{OpKind: "retype_symbol", VA: op.VA, FuncVA: op.FuncVA, NewValue: restoreSig}
		}
	case "rename_lvar":
		if op.NewValue != "" && op.TargetName != "" {
			inverse = &re.IDBOp{OpKind: "rename_lvar", VA: op.VA, FuncVA: op.FuncVA, TargetName: op.NewValue, NewValue: op.TargetName}
		}
	case "set_comment":
		restoreCmt := ""
		for i := len(remainingOps) - 1; i >= 0; i-- {
			if remainingOps[i].OpKind == "set_comment" && remainingOps[i].VA == op.VA && remainingOps[i].TargetName == op.TargetName {
				restoreCmt = remainingOps[i].NewValue
				break
			}
		}
		inverse = &re.IDBOp{OpKind: "set_comment", VA: op.VA, FuncVA: op.FuncVA, TargetName: op.TargetName, NewValue: restoreCmt}
	case "undefine":
		inverse = &re.IDBOp{OpKind: "make_code", VA: op.VA, FuncVA: op.FuncVA}
	case "make_code":
		inverse = &re.IDBOp{OpKind: "undefine", VA: op.VA, FuncVA: op.FuncVA, ByteLen: 1}
	case "make_data", "make_offset", "make_string":
		sz := op.ByteLen
		if sz <= 0 {
			sz = 1
		}
		inverse = &re.IDBOp{OpKind: "undefine", VA: op.VA, FuncVA: op.FuncVA, ByteLen: sz}
	case "set_num_format":
		restoreFmt := "default"
		for i := len(remainingOps) - 1; i >= 0; i-- {
			if remainingOps[i].OpKind == "set_num_format" && remainingOps[i].VA == op.VA && remainingOps[i].TargetName == op.TargetName && remainingOps[i].NewValue != "" {
				restoreFmt = remainingOps[i].NewValue
				break
			}
		}
		inverse = &re.IDBOp{OpKind: "set_num_format", VA: op.VA, FuncVA: op.FuncVA, TargetName: op.TargetName, NewValue: restoreFmt}
	}

	resp := re.IDBMutateResponse{
		Ops:           []re.IDBOp{*op},
		LedgerUpdated: true,
	}
	compact := r.URL.Query().Get("compact") == "1" || strings.EqualFold(r.URL.Query().Get("compact"), "true")
	var managedSym *re.Symbol
	if op.SymbolID != nil && *op.SymbolID > 0 {
		managedSym, _ = pg.GetRESymbol(taskID, aid, *op.SymbolID)
	}
	if managedSym == nil && op.VA > 0 {
		managedSym, _ = pg.GetRESymbolByVA(taskID, aid, op.VA)
	}
	if managedSym != nil && re.IsManagedSource(managedSym.Source) {
		resp.SyncedToIDB = true
		resp.TotalCount = 1
		resp.SyncedCount = 1
		re.ApplyManagedSourceOverlay(managedSym, remainingOps)
		pg.EnrichRESymbol(taskID, art, managedSym)
		if compact {
			managedSym.Disasm = ""
			managedSym.Pseudocode = ""
		}
		resp.Symbols = append(resp.Symbols, managedSym)
	} else if !op.SyncedToIDB {
		// Never synced to IDA; ledger revert alone is complete (still refresh field overrides below).
		resp.SyncedToIDB = true
		resp.TotalCount = 1
		resp.SyncedCount = 1
	} else if inverse != nil && s.m.REBlobs() != nil {
		if bp, bErr := s.m.REBlobs().BlobPath(art.SHA256); bErr == nil {
			if mutRes, mErr := re.ApplyIDBOpsForTask(r.Context(), bp, taskID, []re.IDBOp{*inverse}, ""); mErr != nil {
				resp.IDBWarning = mErr.Error()
				resp.Warnings = []string{mErr.Error()}
				resp.TotalCount = 1
			} else {
				var allWarnings []string
				if mutRes.SaveError != "" {
					allWarnings = append(allWarnings, mutRes.SaveError)
				} else if !mutRes.Saved {
					allWarnings = append(allWarnings, "IDA database was not saved; revert remains pending sync")
				}
				allWarnings = append(allWarnings, mutRes.Warnings...)
				okCount := 0
				for _, rItem := range mutRes.Results {
					if rItem.OK {
						okCount++
					} else if rItem.Error != "" {
						allWarnings = append(allWarnings, fmt.Sprintf("%s@0x%x: %s", rItem.OpKind, rItem.VA, rItem.Error))
					} else {
						allWarnings = append(allWarnings, fmt.Sprintf("%s@0x%x: revert rejected by IDA", rItem.OpKind, rItem.VA))
					}
				}
				upsertErrors := 0
				if mutRes.Saved {
					for _, refreshed := range mutRes.Symbols {
						up, uErr := pg.UpsertRESymbolOverrideForTask(taskID, aid, refreshed)
						if uErr != nil {
							upsertErrors++
							allWarnings = append(allWarnings, fmt.Sprintf("refresh symbol failed: %v", uErr))
							continue
						}
						if up != nil {
							pg.EnrichRESymbol(taskID, art, up)
							if compact {
								up.Disasm = ""
								up.Pseudocode = ""
							} else if up.Disasm != "" {
								up.Disasm = re.FormatIDADisasmListing(up)
							}
							resp.Symbols = append(resp.Symbols, up)
						}
					}
				}
				resp.TotalCount = 1
				resp.SyncedCount = 0
				if len(mutRes.Results) != 1 {
					allWarnings = append(allWarnings, fmt.Sprintf("expected one revert result, received %d", len(mutRes.Results)))
				} else if shouldMarkIDBOpSynced(mutRes.Saved, okCount == 1 && mutRes.Results[0].Error == "") {
					resp.SyncedCount = 1
				}
				resp.SyncedToIDB = re.IDBBatchSynced(mutRes.Saved, 1, resp.SyncedCount, upsertErrors)
				if len(allWarnings) > 0 {
					resp.Warnings = allWarnings
					resp.IDBWarning = strings.Join(allWarnings, "; ")
				}
			}
		}
	} else if op.OpKind == "idapython" {
		resp.TotalCount = 1
		resp.SyncedCount = 0
		resp.SyncedToIDB = false
		msg := "idapython mutations cannot be automatically inverted in the cached .i64; marked reverted in ledger only — run a compensating op/script or replay active ops from the baseline .i64"
		resp.Warnings = []string{msg}
		resp.IDBWarning = msg
	}
	if (!resp.SyncedToIDB || !op.SyncedToIDB) && (managedSym == nil || !re.IsManagedSource(managedSym.Source)) {
		switch op.OpKind {
		case "rename_symbol":
			prevName := ""
			for i := len(remainingOps) - 1; i >= 0; i-- {
				if remainingOps[i].OpKind == "rename_symbol" && remainingOps[i].VA == op.VA && remainingOps[i].NewValue != "" {
					prevName = remainingOps[i].NewValue
					break
				}
			}
			if prevName != "" {
				_ = pg.UpsertRESymbolFieldOverrideForTask(taskID, aid, op.VA, prevName, "")
			} else {
				_ = pg.ClearRESymbolFieldOverrideForTask(taskID, aid, op.VA, true, false)
			}
		case "retype_symbol":
			prevSig := ""
			for i := len(remainingOps) - 1; i >= 0; i-- {
				if remainingOps[i].OpKind == "retype_symbol" && remainingOps[i].VA == op.VA && remainingOps[i].NewValue != "" {
					prevSig = remainingOps[i].NewValue
					break
				}
			}
			if prevSig != "" {
				_ = pg.UpsertRESymbolFieldOverrideForTask(taskID, aid, op.VA, "", prevSig)
			} else {
				_ = pg.ClearRESymbolFieldOverrideForTask(taskID, aid, op.VA, false, true)
			}
		case "make_func":
			_ = pg.DeleteRESymbolOverrideForTask(taskID, aid, op.VA)
		}
	}

	if liveTask != nil {
		metaBytes, _ := json.Marshal(map[string]any{
			"artifact_id":   aid,
			"op_id":         op.ID,
			"op_kind":       op.OpKind,
			"synced_to_idb": resp.SyncedToIDB,
		})
		act := s.emitTaskActivity(liveTask, db.Activity{
			Worker:    "analyst",
			Kind:      "tool_result",
			Tool:      "re_idb_revert_op",
			ToolUseID: newServerToolUseID("idbrev"),
			IsError:   !resp.SyncedToIDB && len(resp.Warnings) > 0,
			Summary:   fmt.Sprintf("IDB revert op #%d (%s @ 0x%x) on artifact #%d (%s)", op.ID, op.OpKind, op.VA, aid, art.Filename),
			Detail:    strings.Join(resp.Warnings, "\n"),
			Metadata:  stampExecutionOrigin(metaBytes, re.ExecOriginBackend),
		})
		resp.ActivityID = act.ID
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) reExportArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(r.PathValue("kind")))
	art, am, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if s.m.REBlobs() == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}

	baseName := strings.TrimSpace(art.Filename)
	if baseName == "" {
		baseName = fmt.Sprintf("artifact_%d", art.ID)
	}
	cleanBase := strings.Map(func(c rune) rune {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			return c
		}
		return '_'
	}, filepath.Base(baseName))

	switch kind {
	case "i64":
		bp, bErr := s.m.REBlobs().BlobPath(art.SHA256)
		if bErr != nil {
			writeErr(w, http.StatusInternalServerError, bErr.Error())
			return
		}
		data, cErr := re.CopyIDBSnapshotForTask(bp, taskID)
		if cErr != nil {
			writeErr(w, http.StatusNotFound, cErr.Error())
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s_artex.i64"`, cleanBase))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)

	case "patched":
		raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256)
		if rErr != nil {
			writeErr(w, http.StatusInternalServerError, rErr.Error())
			return
		}
		activeOps, lErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
		if lErr != nil {
			writeErr(w, http.StatusInternalServerError, "read patch ledger failed: "+lErr.Error())
			return
		}
		patched, appliedCount, skipped, pErr := re.BuildPatchedBinaryDetailed(raw, am, activeOps)
		if pErr != nil {
			writeErr(w, http.StatusInternalServerError, pErr.Error())
			return
		}
		allowPartial := r.URL.Query().Get("allow_partial") == "1" || r.URL.Query().Get("allow_partial") == "true"
		if len(skipped) > 0 && !allowPartial {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
				"error":           fmt.Sprintf("%d patch_bytes operation(s) could not be mapped to file-backed bytes; pass ?allow_partial=1 to export partial binary", len(skipped)),
				"applied_patches": appliedCount,
				"skipped_patches": skipped,
			})
			return
		}
		ext := filepath.Ext(cleanBase)
		stem := strings.TrimSuffix(cleanBase, ext)
		outName := fmt.Sprintf("%s_patched%s", stem, ext)
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Artex-Patches-Applied", strconv.Itoa(appliedCount))
		w.Header().Set("X-Artex-Patches-Skipped", strconv.Itoa(len(skipped)))
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, outName))
		w.Header().Set("Content-Length", strconv.Itoa(len(patched)))
		_, _ = w.Write(patched)

	case "idapython":
		activeOps, lErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
		if lErr != nil {
			writeErr(w, http.StatusInternalServerError, "read op ledger failed: "+lErr.Error())
			return
		}
		anns, _ := pg.ListREAnnotations(taskID, aid)
		script := re.GenerateIDAPythonSyncScript(cleanBase, activeOps, anns)
		w.Header().Set("Content-Type", "text/x-python; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s_artex_sync.py"`, cleanBase))
		_, _ = w.Write([]byte(script))

	case "jobf":
		activeOps, lErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
		if lErr != nil {
			writeErr(w, http.StatusInternalServerError, "read op ledger failed: "+lErr.Error())
			return
		}
		jobf := re.GenerateJADXJobf(activeOps)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.jobf"`, cleanBase))
		_, _ = w.Write([]byte(jobf))

	case "renamemap":
		activeOps, lErr := pg.ListActiveREIDBOpsAsc(taskID, aid)
		if lErr != nil {
			writeErr(w, http.StatusInternalServerError, "read op ledger failed: "+lErr.Error())
			return
		}
		rawMap := re.GenerateManagedRenameMapJSON(cleanBase, activeOps)
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s_renames.json"`, cleanBase))
		_, _ = w.Write(rawMap)

	default:
		writeErr(w, http.StatusBadRequest, "export kind must be i64 | patched | idapython | jobf | renamemap")
	}
}

func (s *Server) reListIDASessions(w http.ResponseWriter, r *http.Request) {
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"idalib":   re.IDALibRuntimeInfo(),
		"sessions": re.ListIDASessions(taskID),
	})
}

func (s *Server) reCloseTaskIDASessions(w http.ResponseWriter, r *http.Request) {
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	re.InvalidateIDASessionsForTask(taskID)
	writeJSON(w, http.StatusOK, map[string]any{
		"closed":   true,
		"task_id":  taskID,
		"sessions": re.ListIDASessions(taskID),
	})
}

func (s *Server) reExecIDASession(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, liveTask, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	art, _, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.m.REBlobs() == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}
	blobPath, err := s.m.REBlobs().BlobPath(art.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req struct {
		Script     string   `json:"script"`
		Mutate     bool     `json:"mutate"`
		RefreshVAs []string `json:"refresh_vas"`
		Note       string   `json:"note"`
		TimeoutSec int      `json:"timeout_sec"`
		Compact    bool     `json:"compact"`
		Author     string   `json:"author"`
		IntentID   int64    `json:"intent_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	req.Script = strings.TrimSpace(req.Script)
	if req.Script == "" {
		writeErr(w, http.StatusBadRequest, "script is required")
		return
	}
	author := strings.TrimSpace(req.Author)
	if author == "" {
		author = "external-brain"
	}
	worker := "external-brain"
	if strings.EqualFold(author, "analyst") || strings.EqualFold(author, "ui") {
		worker = "analyst"
	}
	var nodeRef *int64
	if req.IntentID > 0 {
		nid := req.IntentID
		nodeRef = &nid
	}
	toolUseID := newServerToolUseID("idasess")
	modeLabel := "read-only"
	if req.Mutate {
		modeLabel = "mutate"
	}
	callSummary := fmt.Sprintf("IDB session exec (%s) on artifact #%d (%s)", modeLabel, aid, art.Filename)
	if strings.TrimSpace(req.Note) != "" {
		callSummary += " — " + strings.TrimSpace(req.Note)
	}
	baseMeta, _ := json.Marshal(map[string]any{
		"artifact_id": aid,
		"mutate":      req.Mutate,
		"author":      author,
		"note":        strings.TrimSpace(req.Note),
	})
	if liveTask != nil {
		s.emitTaskActivity(liveTask, db.Activity{
			NodeID:    nodeRef,
			Worker:    worker,
			Kind:      "tool_use",
			Tool:      "re_idb_session_exec",
			ToolUseID: toolUseID,
			Summary:   callSummary,
			Detail:    req.Script,
			Metadata:  stampExecutionOrigin(baseMeta, re.ExecOriginBackend),
		})
	}

	execRes, execErr := re.ExecIDASessionScriptForTask(r.Context(), blobPath, taskID, re.IDASessionExecRequest{
		Script:     req.Script,
		Mutate:     req.Mutate,
		RefreshVAs: req.RefreshVAs,
		Note:       req.Note,
		TimeoutSec: req.TimeoutSec,
	}, "")
	if execErr != nil {
		var actID int64
		if liveTask != nil {
			act := s.emitTaskActivity(liveTask, db.Activity{
				NodeID:    nodeRef,
				Worker:    worker,
				Kind:      "tool_result",
				Tool:      "re_idb_session_exec",
				ToolUseID: toolUseID,
				IsError:   true,
				Summary:   fmt.Sprintf("IDB session exec error on artifact #%d: %s", aid, execErr.Error()),
				Detail:    execErr.Error(),
				Metadata:  stampExecutionOrigin(baseMeta, re.ExecOriginBackend),
			})
			actID = act.ID
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"ok":          false,
			"error":       execErr.Error(),
			"activity_id": actID,
			"idalib":      re.IDALibRuntimeInfo(),
		})
		return
	}

	var refreshed []*re.Symbol
	var warnings []string
	var opID int64
	if req.Mutate {
		var firstVA uint64
		if len(execRes.Symbols) > 0 && execRes.Symbols[0].VA != nil {
			firstVA = *execRes.Symbols[0].VA
		}
		savedOp, opErr := pg.InsertREIDBOp(re.IDBOp{
			TaskID:      taskID,
			ArtifactID:  aid,
			OpKind:      "idapython",
			VA:          firstVA,
			NewValue:    req.Script,
			SyncedToIDB: execRes.OK && execRes.Saved,
			Author:      author,
			Note:        strings.TrimSpace(req.Note),
		})
		if opErr != nil {
			warnings = append(warnings, "record idapython ledger op failed: "+opErr.Error())
		} else if savedOp != nil {
			opID = savedOp.ID
		}
		if execRes.SaveError != "" {
			warnings = append(warnings, execRes.SaveError)
		}
		if execRes.OK && execRes.Saved {
			for _, sym := range execRes.Symbols {
				up, uErr := pg.UpsertRESymbolOverrideForTask(taskID, aid, sym)
				if uErr != nil {
					warnings = append(warnings, fmt.Sprintf("refresh symbol override failed: %v", uErr))
					continue
				}
				if up != nil {
					pg.EnrichRESymbol(taskID, art, up)
					if req.Compact {
						up.Disasm = ""
						up.Pseudocode = ""
					} else if up.Disasm != "" {
						up.Disasm = re.FormatIDADisasmListing(up)
					}
					refreshed = append(refreshed, up)
				}
			}
		}
	}

	var actID int64
	if liveTask != nil {
		var detail strings.Builder
		if execRes.Stdout != "" {
			detail.WriteString("=== stdout ===\n")
			detail.WriteString(execRes.Stdout)
			if !strings.HasSuffix(execRes.Stdout, "\n") {
				detail.WriteByte('\n')
			}
		}
		if execRes.Stderr != "" {
			detail.WriteString("=== stderr ===\n")
			detail.WriteString(execRes.Stderr)
			if !strings.HasSuffix(execRes.Stderr, "\n") {
				detail.WriteByte('\n')
			}
		}
		if execRes.Error != "" {
			detail.WriteString("=== error ===\n")
			detail.WriteString(execRes.Error)
			detail.WriteByte('\n')
		}
		if len(warnings) > 0 {
			detail.WriteString("=== warnings ===\n")
			detail.WriteString(strings.Join(warnings, "\n"))
			detail.WriteByte('\n')
		}
		resMeta, _ := json.Marshal(map[string]any{
			"artifact_id":     aid,
			"mutate":          req.Mutate,
			"saved":           execRes.Saved,
			"op_id":           opID,
			"refreshed_count": len(refreshed),
			"elapsed_ms":      execRes.ElapsedMs,
			"backend_mode":    execRes.BackendMode,
			"ida_version":     execRes.IDAVersion,
		})
		sum := fmt.Sprintf("IDB session exec (%s, %dms): ok=%v, saved=%v, refreshed=%d on artifact #%d", modeLabel, execRes.ElapsedMs, execRes.OK, execRes.Saved, len(refreshed), aid)
		act := s.emitTaskActivity(liveTask, db.Activity{
			NodeID:    nodeRef,
			Worker:    worker,
			Kind:      "tool_result",
			Tool:      "re_idb_session_exec",
			ToolUseID: toolUseID,
			IsError:   !execRes.OK || (req.Mutate && !execRes.Saved),
			Summary:   sum,
			Detail:    detail.String(),
			Metadata:  stampExecutionOrigin(resMeta, re.ExecOriginBackend),
		})
		actID = act.ID
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              execRes.OK,
		"error":           execRes.Error,
		"stdout":          execRes.Stdout,
		"stderr":          execRes.Stderr,
		"saved":           execRes.Saved,
		"save_error":      execRes.SaveError,
		"op_id":           opID,
		"activity_id":     actID,
		"backend_mode":    execRes.BackendMode,
		"ida_version":     execRes.IDAVersion,
		"elapsed_ms":      execRes.ElapsedMs,
		"refreshed_count": len(refreshed),
		"symbols":         refreshed,
		"warnings":        warnings,
	})
}
