package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func (s *Server) registerRERoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/re/providers", s.reProviders)
	mux.HandleFunc("GET /api/re/toolchain", s.reToolchain)
	mux.HandleFunc("POST /api/re/toolchain", s.reToolchain)
	mux.HandleFunc("POST /api/re/toolchain/icon", s.saveToolIcon)
	mux.HandleFunc("POST /api/re/artifacts/upload", s.reUploadArtifact)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts", s.reListTaskArtifacts)
	mux.HandleFunc("GET /api/tasks/{id}/re/topology", s.reGetTaskTopology)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/attach", s.reAttachTaskArtifact)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}", s.reGetTaskArtifact)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/strings", s.reSearchArtifactStrings)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/bytes", s.reReadArtifactBytes)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/symbols", s.reListArtifactSymbols)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/symbols/{sid}", s.reGetArtifactSymbol)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/xrefs", s.reListArtifactXrefs)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/linear", s.reGetArtifactLinearView)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/idb/ops", s.reListIDBOps)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/idb/mutate", s.reMutateIDB)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/idb/ops/{opID}/revert", s.reRevertIDBOp)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/idb/session/exec", s.reExecIDASession)
	mux.HandleFunc("GET /api/tasks/{id}/re/idb/sessions", s.reListIDASessions)
	mux.HandleFunc("DELETE /api/tasks/{id}/re/idb/sessions", s.reCloseTaskIDASessions)
	mux.HandleFunc("GET /api/tasks/{id}/re/artifacts/{aid}/export/{kind}", s.reExportArtifact)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/import", s.reImportArtifactAnalysis)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/analyze", s.reRunStaticProvider)
	mux.HandleFunc("GET /api/tasks/{id}/re/analyze/jobs", s.reListAnalyzeJobs)
	mux.HandleFunc("GET /api/tasks/{id}/re/analyze/jobs/{jid}", s.reGetAnalyzeJob)
	mux.HandleFunc("POST /api/tasks/{id}/re/analyze/jobs/{jid}/cancel", s.reCancelAnalyzeJob)
	mux.HandleFunc("POST /api/tasks/{id}/re/artifacts/{aid}/extract", s.reExtractArtifactArchive)
	mux.HandleFunc("GET /api/tasks/{id}/re/annotations", s.reListTaskAnnotations)
	mux.HandleFunc("POST /api/tasks/{id}/re/annotations", s.reCreateTaskAnnotation)
	mux.HandleFunc("DELETE /api/tasks/{id}/re/annotations/{annID}", s.reDeleteTaskAnnotation)
	mux.HandleFunc("GET /api/exploration/findings/{id}/artifacts", s.reListFindingArtifacts)
	mux.HandleFunc("POST /api/exploration/findings/{id}/artifacts", s.reBindFindingArtifact)
	s.registerBrainRoutes(mux)
	s.registerMalwareRoutes(mux)
}

func (s *Server) reProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers": re.DiagnoseEnvironment(),
		"idalib":    re.IDALibRuntimeInfo(),
	})
}

func (s *Server) resolveLiveTaskID(r *http.Request) (int64, *Task, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok || t == nil {
		return 0, nil, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 {
		return 0, nil, false
	}
	return id, t, true
}

// reUploadArtifact ingests a binary/package/firmware file into the immutable
// SHA-256 read-only blob store, runs static format & metadata inspection, and
// stores the artifact row (plus optional task attachment when ?task_id= is set).
func (s *Server) reUploadArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	blobs := s.m.REBlobs()
	if blobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}

	maxBytes := re.EffectiveMaxArtifactBytes()
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+(2<<20))
	var (
		fileReader io.Reader
		filename   string
	)
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(strings.ToLower(ct), "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid multipart upload: "+err.Error())
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "missing 'file' form field")
			return
		}
		defer f.Close()
		fileReader = f
		filename = filepath.Base(hdr.Filename)
	} else {
		fileReader = r.Body
		filename = filepath.Base(strings.TrimSpace(r.URL.Query().Get("filename")))
	}
	if filename == "." || filename == "/" || filename == "" {
		filename = "artifact.bin"
	}

	raw, err := io.ReadAll(io.LimitReader(fileReader, maxBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read upload failed: "+err.Error())
		return
	}
	if int64(len(raw)) > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("artifact exceeds %d MiB cap (set ARTEX_RE_MAX_ARTIFACT_MB up to %d to override)", maxBytes>>20, re.HardMaxArtifactBytes>>20))
		return
	}
	if len(raw) == 0 {
		writeErr(w, http.StatusBadRequest, "artifact file is empty")
		return
	}

	var taskID int64
	if rawTID := strings.TrimSpace(r.URL.Query().Get("task_id")); rawTID != "" {
		tid, err := strconv.ParseInt(rawTID, 10, 64)
		if err != nil || tid <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid task_id")
			return
		}
		if _, ok := s.m.Task(rawTID); !ok {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		taskID = tid
	}
	var parentArtifactID int64
	rawParent := strings.TrimSpace(r.URL.Query().Get("parent_artifact_id"))
	if rawParent == "" && r.MultipartForm != nil {
		rawParent = strings.TrimSpace(r.FormValue("parent_artifact_id"))
	}
	if rawParent != "" {
		pid, err := strconv.ParseInt(rawParent, 10, 64)
		if err != nil || pid <= 0 {
			writeErr(w, http.StatusBadRequest, "invalid parent_artifact_id")
			return
		}
		parentArtifactID = pid
		// Reject a missing or cross-task parent before creating a blob. The
		// transactional link checks the parent again under lock.
		if taskID == 0 {
			writeErr(w, http.StatusBadRequest, db.ErrREArtifactParent.Error())
			return
		}
		if _, _, err := pg.GetTaskArtifact(taskID, pid); err != nil {
			if errors.Is(err, db.ErrREArtifactNotFound) {
				writeErr(w, http.StatusBadRequest, db.ErrREArtifactParent.Error())
			} else {
				writeErr(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
	}

	inspected, err := re.InspectBytes(raw, filename)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "static inspection failed: "+err.Error())
		return
	}
	if _, _, err := blobs.Put(bytes.NewReader(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "blob store write failed: "+err.Error())
		return
	}
	var companyID *int64
	if rawCID := strings.TrimSpace(r.URL.Query().Get("company_id")); rawCID != "" {
		if cid, err := strconv.ParseInt(rawCID, 10, 64); err == nil && cid > 0 {
			companyID = &cid
		}
	}
	role := strings.TrimSpace(r.URL.Query().Get("role"))
	if role == "" && r.MultipartForm != nil {
		role = strings.TrimSpace(r.FormValue("role"))
	}
	provenance := strings.TrimSpace(r.URL.Query().Get("provenance"))
	if provenance == "" && r.MultipartForm != nil {
		provenance = strings.TrimSpace(r.FormValue("provenance"))
	}
	if provenance == "" {
		provenance = "operator_upload"
	}
	saved, err := pg.UpsertREArtifactWithParent(inspected, taskID, role, provenance, companyID, parentArtifactID)
	if errors.Is(err, db.ErrREArtifactParent) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) reListTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	list, err := pg.ListTaskArtifacts(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []re.Artifact{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifacts": list})
}

func (s *Server) reGetTaskTopology(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	q := r.URL.Query()
	var reqArtifactID int64
	if rawAID := strings.TrimSpace(q.Get("artifact_id")); rawAID != "" {
		if parsed, err := strconv.ParseInt(rawAID, 10, 64); err == nil && parsed > 0 {
			reqArtifactID = parsed
		}
	}

	var focusVA *uint64
	if rawFocus := strings.TrimSpace(q.Get("focus_va")); rawFocus != "" {
		if _, v, err := re.ParseAddressString(rawFocus); err == nil {
			focusVA = &v
		} else {
			lookupAID := reqArtifactID
			if lookupAID == 0 {
				lookupAID = pg.PickDefaultTopologyArtifactID(taskID)
			}
			if lookupAID > 0 {
				// Also support focusing by function/symbol name (e.g. "main" or "sub_6AF5A3")
				if syms, sErr := pg.ListRESymbols(taskID, lookupAID, "function", rawFocus, 5); sErr == nil {
					for _, sym := range syms {
						if sym.VA != nil && (strings.EqualFold(sym.Name, rawFocus) || strings.EqualFold(sym.DemangledName, rawFocus)) {
							v := *sym.VA
							focusVA = &v
							break
						}
					}
					if focusVA == nil && len(syms) > 0 && syms[0].VA != nil {
						v := *syms[0].VA
						focusVA = &v
					}
				}
			}
		}
	}

	var blobReader func(string) ([]byte, error)
	if s.m.REBlobs() != nil {
		blobReader = s.m.REBlobs().ReadVerified
	}
	statsOnly := q.Get("view") == "stats"
	build := func() (*re.BinaryTopology, error) {
		return pg.BuildRETaskTopology(taskID, reqArtifactID, focusVA, blobReader)
	}
	var topo *re.BinaryTopology
	var err error
	if reqArtifactID == 0 && focusVA == nil {
		topo, err = s.topologyStats.load(taskID, pg.InventoryRevision(taskID), statsOnly && q.Get("refresh") != "1", build)
	} else {
		topo, err = build()
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if statsOnly {
		writeJSON(w, http.StatusOK, map[string]any{"stats": topo.Stats})
		return
	}
	writeJSON(w, http.StatusOK, topo)
}

func (s *Server) reAttachTaskArtifact(w http.ResponseWriter, r *http.Request) {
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
	var req struct {
		Role             string `json:"role"`
		Provenance       string `json:"provenance"`
		ParentArtifactID int64  `json:"parent_artifact_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := pg.AttachTaskArtifactWithParent(taskID, aid, req.Role, req.Provenance, req.ParentArtifactID); err != nil {
		if errors.Is(err, db.ErrREArtifactParent) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) reGetTaskArtifact(w http.ResponseWriter, r *http.Request) {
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
	records, _ := pg.ListREAnalysisRecords(taskID, aid)
	if records == nil {
		records = []re.AnalysisRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"artifact":         art,
		"address_map":      am,
		"analysis_records": records,
	})
}

func (s *Server) reSearchArtifactStrings(w http.ResponseWriter, r *http.Request) {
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
	raw, err := s.m.REBlobs().ReadVerified(art.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	q := r.URL.Query()
	strs, truncated, err := re.SearchStrings(raw, am, re.StringSearchOptions{
		Query:    q.Get("q"),
		IsRegex:  q.Get("regex") == "1" || q.Get("regex") == "true",
		UTF16LE:  q.Get("utf16le") == "1" || q.Get("utf16le") == "true",
		MinLen:   atoiDefault(q.Get("min_len"), 4),
		MaxItems: atoiDefault(q.Get("limit"), 200),
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strs == nil {
		strs = []re.ExtractedString{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"strings": strs, "truncated": truncated})
}

func (s *Server) reReadArtifactBytes(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	rawKind := strings.ToLower(strings.TrimSpace(q.Get("kind")))
	rawAddr := strings.TrimSpace(q.Get("address"))
	// Support intuitive shorthand query aliases (?va=0x..., ?rva=0x..., ?offset=0x..., ?len=256)
	if rawAddr == "" {
		switch {
		case strings.TrimSpace(q.Get("va")) != "":
			rawAddr = strings.TrimSpace(q.Get("va"))
			if rawKind == "" {
				rawKind = "va"
			}
		case strings.TrimSpace(q.Get("rva")) != "":
			rawAddr = strings.TrimSpace(q.Get("rva"))
			if rawKind == "" {
				rawKind = "rva"
			}
		case strings.TrimSpace(q.Get("file_offset")) != "":
			rawAddr = strings.TrimSpace(q.Get("file_offset"))
			if rawKind == "" {
				rawKind = "file_offset"
			}
		case strings.TrimSpace(q.Get("offset")) != "":
			rawAddr = strings.TrimSpace(q.Get("offset"))
			if rawKind == "" {
				rawKind = "file_offset"
			}
		}
	}
	kind := re.AddressKind(nzStrDefault(rawKind, "file_offset"))
	_, addr, err := re.ParseAddressString(nzStrDefault(rawAddr, "0x0"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	reqLen := atoiDefault(nzStrDefault(strings.TrimSpace(q.Get("length")), strings.TrimSpace(q.Get("len"))), 128)
	if reqLen <= 0 {
		reqLen = 64
	}
	if reqLen > 4096 {
		reqLen = 4096
	}
	var (
		coords   re.TranslatedCoords
		fileOff  uint64
		readData []byte
		diskRead int64
	)
	if am != nil {
		coords, err = am.Translate(kind, addr, uint64(reqLen))
		if err != nil {
			if kind != re.AddrFileOffset || addr >= uint64(art.Size) {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			reqLen = min(reqLen, int(art.Size-int64(addr)))
			coords, err = am.Translate(kind, addr, uint64(reqLen))
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		if coords.FileOffset == nil {
			writeErr(w, http.StatusBadRequest, "resolved location has no backing file offset")
			return
		}
		fileOff = *coords.FileOffset
	} else {
		if kind != re.AddrFileOffset {
			writeErr(w, http.StatusBadRequest, "only file_offset is available when the artifact has no virtual address map")
			return
		}
		fileOff = addr
		fo := fileOff
		coords.FileOffset = &fo
	}
	readData, _, diskRead, err = s.m.REBlobs().ReadRange(art.SHA256, int64(fileOff), reqLen)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	baseAddr := fileOff
	if coords.VA != nil {
		baseAddr = *coords.VA
	}
	view := &re.ByteSliceView{
		Coordinates: coords,
		Length:      len(readData),
		Hex:         hex.EncodeToString(readData),
		HexDump:     re.FormatHexDump(readData, baseAddr),
	}
	w.Header().Set("X-Artex-Blob-Bytes-Read", strconv.FormatInt(diskRead, 10))
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) reListArtifactSymbols(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	var exactVA *uint64
	if rawVA := strings.TrimSpace(q.Get("va")); rawVA != "" {
		if _, v, pErr := re.ParseAddressString(rawVA); pErr == nil {
			exactVA = &v
		}
	}
	var rawBlob []byte
	if s.m.REBlobs() != nil {
		if art, _, aErr := pg.GetTaskArtifact(taskID, aid); aErr == nil && re.GetCachedBinaryAttribution(art.SHA256) == nil {
			rawBlob, _ = s.m.REBlobs().ReadVerified(art.SHA256)
		}
	}
	limit := atoiDefault(q.Get("limit"), 300)
	if limit <= 0 {
		limit = 300
	} else if limit > 5000 {
		limit = 5000
	}
	offset := atoiDefault(q.Get("offset"), 0)
	if offset < 0 {
		offset = 0
	}
	syms, counts, err := pg.ListRESymbolsCatalog(taskID, aid, re.SymbolListOptions{
		Kind:     q.Get("kind"),
		Category: q.Get("category"),
		Query:    q.Get("q"),
		Sort:     q.Get("sort"),
		ExactVA:  exactVA,
		Offset:   offset,
		Limit:    limit,
	}, rawBlob)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if syms == nil {
		syms = []re.Symbol{}
	}
	totalMatched := counts.Filtered
	if totalMatched == 0 && len(syms) > 0 {
		totalMatched = len(syms)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"symbols":  syms,
		"counts":   counts,
		"total":    totalMatched,
		"offset":   offset,
		"limit":    limit,
		"has_more": offset+len(syms) < totalMatched,
	})
}

func (s *Server) reGetArtifactSymbol(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok1 := pathInt(r, "aid")
	sidRaw := strings.TrimSpace(r.PathValue("sid"))
	sid, sErr := strconv.ParseInt(sidRaw, 10, 64)
	if !ok1 || sErr != nil {
		writeErr(w, http.StatusBadRequest, "invalid artifact or symbol id")
		return
	}

	art, am, aErr := pg.GetTaskArtifact(taskID, aid)
	if aErr != nil {
		if errors.Is(aErr, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, aErr.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, aErr.Error())
		return
	}

	// Synthetic dynamic import rows (-999_999_999 .. -100_000) synthesized from art.Metadata.Imports.
	// Values <= -1_000_000_001 are task-scoped overlay-only symbol IDs handled by pg.GetRESymbol.
	if sid <= -100000 && sid > -db.TaskOverlaySymbolIDOffset {
		impIdx := int(-sid - 100000)
		if impIdx >= 0 && impIdx < len(art.Metadata.Imports) {
			imp := art.Metadata.Imports[impIdx]
			lib := imp.Library
			if lib == "" {
				lib = "dynamic-import"
			}
			sym := &re.Symbol{
				ID:            sid,
				ArtifactID:    aid,
				Kind:          "import",
				OriginClass:   "dynamic_api",
				AnalysisState: "decompiled",
				Name:          imp.Name,
				RVA:           imp.IAT_RVA,
				Source:        lib,
				Signature:     "extern " + imp.Name + "(); // imported from " + lib,
				Pseudocode:    "// Dynamic external symbol imported at runtime from " + lib + "\nextern __int64 " + imp.Name + "(...);",
			}
			if s.m.REBlobs() != nil && re.GetCachedBinaryAttribution(art.SHA256) == nil {
				if raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256); rErr == nil {
					_, _ = pg.ComputeREBinaryAttribution(taskID, aid, raw, am)
				}
			}
			pg.EnrichRESymbol(taskID, art, sym)
			writeJSON(w, http.StatusOK, sym)
			return
		}
		writeErr(w, http.StatusNotFound, "import symbol not found")
		return
	}

	var (
		sym *re.Symbol
		err error
	)
	if sid == 0 {
		q := r.URL.Query()
		if rawVA := strings.TrimSpace(q.Get("va")); rawVA != "" {
			if _, parsedVA, pErr := re.ParseAddressString(rawVA); pErr == nil {
				sym, err = pg.GetRESymbolByVA(taskID, aid, parsedVA)
			} else {
				err = db.ErrRESymbolNotFound
			}
		} else if rawName := strings.TrimSpace(q.Get("name")); rawName != "" {
			qLow := strings.ToLower(rawName)
			// Search through ListRESymbolsCatalog first so task-scoped re_idb_ops renames
			// (e.g. short method "detectXposedFramework" -> "com.apex.make.setup.AntiAnalysisChecks.detectXposedFramework")
			// resolve cleanly just like native symbols.
			if catSyms, _, cErr := pg.ListRESymbolsCatalog(taskID, aid, re.SymbolListOptions{Query: rawName, Limit: 50}); cErr == nil && len(catSyms) > 0 {
				var bestID int64
				bestScore := -1
				for i := range catSyms {
					cs := catSyms[i]
					rnLow := strings.ToLower(strings.TrimSpace(cs.RenamedTo))
					nLow := strings.ToLower(strings.TrimSpace(cs.Name))
					dLow := strings.ToLower(strings.TrimSpace(cs.DemangledName))
					score := 0
					switch {
					case rnLow == qLow || nLow == qLow || dLow == qLow:
						score = 100
					case strings.HasSuffix(rnLow, "."+qLow):
						score = 80
					case strings.HasSuffix(nLow, "."+qLow):
						score = 70
					case rnLow != "" && strings.Contains(rnLow, qLow):
						score = 40
					case strings.Contains(nLow, qLow):
						score = 30
					}
					if score > bestScore {
						bestScore = score
						bestID = cs.ID
					}
				}
				if bestID != 0 {
					sym, err = pg.GetRESymbol(taskID, aid, bestID)
				}
			}
			if sym == nil && err == nil {
				if list, lErr := pg.ListRESymbols(taskID, aid, "", rawName, 10); lErr == nil {
					for i := range list {
						if strings.EqualFold(list[i].Name, rawName) || strings.EqualFold(list[i].DemangledName, rawName) {
							sym, err = pg.GetRESymbol(taskID, aid, list[i].ID)
							break
						}
					}
					if sym == nil && len(list) > 0 {
						sym, err = pg.GetRESymbol(taskID, aid, list[0].ID)
					}
				}
			}
			if sym == nil && err == nil {
				err = db.ErrRESymbolNotFound
			}
		} else {
			err = db.ErrRESymbolNotFound
		}
	} else {
		sym, err = pg.GetRESymbol(taskID, aid, sid)
	}

	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) || errors.Is(err, db.ErrRESymbolNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	if re.IsManagedSource(sym.Source) {
		// Managed (.NET dnSpy/ILSpy or Android/Java JADX): strip any leaked absolute host paths
		// and apply instant task-scoped source overlay without invoking native IDA/objdump.
		sym.Pseudocode = re.SanitizeJADXLocalPaths(sym.Pseudocode)
		if activeOps, lErr := pg.ListActiveREIDBOpsAsc(taskID, aid); lErr == nil && len(activeOps) > 0 {
			re.ApplyManagedSourceOverlay(sym, activeOps)
		}
		pg.EnrichRESymbol(taskID, art, sym)
		writeJSON(w, http.StatusOK, sym)
		return
	}

	// The viewer can paint the listing before launching a cold IDA process.
	// The default response stays synchronous for API clients and explicit reloads.
	var pending bool
	sym, pending = s.hydrateSymbolBodies(r.Context(), pg, taskID, aid, art, am, sym, r.URL.Query().Get("view") == "preview", true)
	if s.m.REBlobs() != nil && re.GetCachedBinaryAttribution(art.SHA256) == nil {
		if raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256); rErr == nil {
			_, _ = pg.ComputeREBinaryAttribution(taskID, aid, raw, am)
		}
	}
	pg.EnrichRESymbol(taskID, art, sym)
	if sym.Disasm != "" {
		sym.Disasm = re.FormatIDADisasmListing(sym)
	}
	if err := pg.ApplyNativeDisplayOps(taskID, aid, sym); err != nil {
		writeErr(w, http.StatusInternalServerError, "unable to load pending annotations")
		return
	}
	if pending {
		writeJSON(w, http.StatusOK, struct {
			*re.Symbol
			Pending bool `json:"decompile_pending"`
		}{sym, true})
		return
	}
	writeJSON(w, http.StatusOK, sym)
}

// hydrateSymbolBodies fills missing pseudocode and/or disassembly on a native symbol
// without overwriting already-present fields (preserving multi-provider provenance such
// as Kuna pseudocode paired with IDA or llvm-objdump disassembly).
// When previewOnly is true, expensive IDA .i64 hydration is deferred and pending=true
// is returned so the viewer can paint immediately using fast preview disassembly.
func (s *Server) hydrateSymbolBodies(
	ctx context.Context,
	pg *db.DB,
	taskID, aid int64,
	art *re.Artifact,
	am *re.AddressMap,
	sym *re.Symbol,
	previewOnly bool,
	wantPseudoIfEmpty bool,
) (*re.Symbol, bool) {
	if sym == nil || s.m.REBlobs() == nil || sym.VA == nil {
		return sym, false
	}
	blobPath, bErr := s.m.REBlobs().BlobPath(art.SHA256)
	if bErr != nil {
		return sym, false
	}

	hasActiveOps, _ := pg.HasActiveREIDBOps(taskID, aid)
	hasTaskOv, _ := pg.HasTaskSymbolOverride(taskID, aid, *sym.VA)
	useTaskOverride := hasActiveOps || hasTaskOv || sym.ID <= 0

	needPseudo := wantPseudoIfEmpty && strings.TrimSpace(sym.Pseudocode) == ""
	needDisasm := strings.TrimSpace(sym.Disasm) == ""

	// 1. Lazy Hex-Rays pseudocode + IDA disasm hydration from task-private (or baseline) .i64.
	// Also runs when Pseudocode is already present (e.g., IDA >600-function bulk export or Kuna)
	// but Disasm is missing, without overwriting the existing Pseudocode or its provenance.
	hydratedDB := false
	canHydrate := sym.Kind == "function" && (needPseudo || needDisasm) && re.HasCachedIDADatabaseForTask(blobPath, taskID)
	pending := canHydrate && sym.ID > 0 && previewOnly
	if canHydrate && !pending {
		if bundle, hErr := re.HydrateIDASymbolForTask(ctx, blobPath, taskID, am, *sym.VA); hErr == nil && len(bundle.Symbols) > 0 {
			hyd := bundle.Symbols[0]
			var hydPseudo, hydDisasm, hydSig string
			var hydAttrs map[string]any
			if needPseudo && hyd.Pseudocode != "" {
				hydPseudo = hyd.Pseudocode
				hydAttrs = hyd.Attrs
			}
			if needDisasm && hyd.Disasm != "" {
				hydDisasm = hyd.Disasm
			}
			if strings.TrimSpace(sym.Signature) == "" && hyd.Signature != "" {
				hydSig = hyd.Signature
			}
			if hydPseudo != "" || hydDisasm != "" {
				if useTaskOverride {
					vaCopy := *sym.VA
					_, _ = pg.UpsertRESymbolOverrideForTask(taskID, aid, re.Symbol{
						VA:         &vaCopy,
						Pseudocode: hydPseudo,
						Disasm:     hydDisasm,
						Signature:  hydSig,
						Source:     hyd.Source,
						Attrs:      hydAttrs,
					})
					hasTaskOv = true
				} else {
					_ = pg.HydrateRESymbol(aid, sym.ID, hydPseudo, hydDisasm, hydSig, hyd.Source)
				}
				hydratedDB = true
				if hydPseudo != "" {
					sym.Pseudocode = hydPseudo
				}
				if hydDisasm != "" {
					sym.Disasm = hydDisasm
				}
				if hydSig != "" {
					sym.Signature = hydSig
				}
			}
		}
	}

	// 2. Preview short, file-backed functions without starting a second process.
	// This display-only listing is never used for a database update.
	if pending && sym.Disasm == "" && art.Size <= 32<<20 && (art.Arch == "x86_64" || art.Arch == "x86") {
		if raw, err := s.m.REBlobs().ReadVerified(art.SHA256); err == nil {
			sym.Disasm = previewListing(raw, am, *sym.VA, sym.Size, art.Bits)
		}
	}

	// 3. Fallback for other architectures, incomplete mappings, or hosts with llvm-objdump.
	if sym.Disasm == "" && (sym.Kind == "function" || sym.Kind == "export" || sym.Kind == "symbol") {
		if asmText, dErr := re.DisassembleFunctionSlice(ctx, blobPath, *sym.VA, sym.Size); dErr == nil && asmText != "" {
			// A temporary LLVM preview must never replace IDA's listing in storage.
			if !pending {
				if sym.ID > 0 && !useTaskOverride {
					_ = pg.HydrateRESymbol(aid, sym.ID, "", asmText, "", "llvm-objdump")
				} else {
					vaCopy := *sym.VA
					_, _ = pg.UpsertRESymbolOverrideForTask(taskID, aid, re.Symbol{VA: &vaCopy, Disasm: asmText, Source: "llvm-objdump"})
					hasTaskOv = true
				}
				hydratedDB = true
			}
			sym.Disasm = asmText
		}
	}

	// 4. Pure-Go display-only fallback when neither IDA .i64 nor llvm-objdump produced disassembly
	// (e.g., Windows hosts without LLVM tools) so ASM and CFG views still work out of the box.
	if sym.Disasm == "" && !pending && art.Size <= 32<<20 && (art.Arch == "x86_64" || art.Arch == "x86") {
		if raw, err := s.m.REBlobs().ReadVerified(art.SHA256); err == nil {
			if preview := previewListing(raw, am, *sym.VA, sym.Size, art.Bits); preview != "" {
				sym.Disasm = preview
			}
		}
	}

	// 5. Backfill exact opcode hex bytes onto legacy byte-less IDA disassembly lines (~50us pure Go).
	if sym.Disasm != "" && am != nil && !pending {
		if raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256); rErr == nil {
			if enriched, changed := re.EnsureDisasmHasBytes(raw, am, sym.Disasm, *sym.VA+sym.Size); changed {
				sym.Disasm = enriched
				if hasTaskOv || useTaskOverride || sym.ID <= 0 {
					vaCopy := *sym.VA
					_, _ = pg.UpsertRESymbolOverrideForTask(taskID, aid, re.Symbol{VA: &vaCopy, Disasm: enriched})
				} else {
					_, _ = pg.Exec(`UPDATE re_symbols SET disasm = $1 WHERE artifact_id = $2 AND id = $3`, enriched, aid, sym.ID)
				}
				hydratedDB = true
			}
		}
	}

	// Reload persisted provenance (Source, Confidence, Attrs) so API metadata matches PG 1:1.
	if hydratedDB && !pending {
		var refreshed *re.Symbol
		var rErr error
		if sym.ID != 0 {
			refreshed, rErr = pg.GetRESymbol(taskID, aid, sym.ID)
		} else if sym.VA != nil {
			refreshed, rErr = pg.GetRESymbolByVA(taskID, aid, *sym.VA)
		}
		if rErr == nil && refreshed != nil {
			sym = refreshed
		}
	}
	return sym, pending
}

func (s *Server) reListArtifactXrefs(w http.ResponseWriter, r *http.Request) {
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
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 200)
	var vaPtr *uint64
	if rawVA := strings.TrimSpace(q.Get("va")); rawVA != "" {
		_, v, err := re.ParseAddressString(rawVA)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid va: "+err.Error())
			return
		}
		vaPtr = &v
	}
	xrefs, err := pg.ListREXrefs(taskID, aid, vaPtr, q.Get("symbol"), limit)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if vaPtr != nil && len(xrefs) < limit && s.m.REBlobs() != nil {
		if art, am, aErr := pg.GetTaskArtifact(taskID, aid); aErr == nil {
			if raw, rErr := s.m.REBlobs().ReadVerified(art.SHA256); rErr == nil {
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
						sx.ArtifactID = aid
						xrefs = append(xrefs, sx)
						if len(xrefs) >= limit {
							break
						}
					}
				}
			}
		}
	}
	if xrefs == nil {
		xrefs = []re.Xref{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"xrefs": xrefs})
}

func (s *Server) reImportArtifactAnalysis(w http.ResponseWriter, r *http.Request) {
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
	_, am, err := pg.GetTaskArtifact(taskID, aid)
	if err != nil {
		if errors.Is(err, db.ErrREArtifactNotFound) {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	bundle, err := re.ParseAnalysisImport(r.URL.Query().Get("provider"), raw, am)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var rec *re.AnalysisRecord
	if rawShared := strings.TrimSpace(r.URL.Query().Get("shared")); rawShared == "1" || strings.EqualFold(rawShared, "true") {
		rec, err = pg.InsertREAnalysisBundle(taskID, aid, "operator", bundle)
	} else {
		rec, err = pg.InsertRETaskAnalysisBundle(taskID, aid, "operator", bundle)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rec != nil {
		var checkVAs []uint64
		for _, sym := range bundle.Symbols {
			kind := strings.ToLower(strings.TrimSpace(sym.Kind))
			if kind != "" && kind != "function" {
				continue
			}
			if sym.VA != nil && strings.TrimSpace(sym.Disasm) == "" && strings.TrimSpace(sym.Pseudocode) == "" {
				checkVAs = append(checkVAs, *sym.VA)
			}
		}
		var existingCodeVAs map[uint64]bool
		if len(checkVAs) > 0 {
			existingCodeVAs, _ = pg.ExistingCodeSymbolVAs(taskID, aid, checkVAs)
		}
		rec.Warnings = buildAnalysisImportWarningsWithExisting(bundle, existingCodeVAs)
	}
	writeJSON(w, http.StatusCreated, rec)
}

func buildAnalysisImportWarnings(bundle *re.ImportedAnalysisBundle) []string {
	return buildAnalysisImportWarningsWithExisting(bundle, nil)
}

func buildAnalysisImportWarningsWithExisting(bundle *re.ImportedAnalysisBundle, existingCodeVAs map[uint64]bool) []string {
	if bundle == nil {
		return nil
	}
	var fnCount, zeroSizeCount, noCodeCount int
	for _, sym := range bundle.Symbols {
		kind := strings.ToLower(strings.TrimSpace(sym.Kind))
		if kind != "" && kind != "function" {
			continue
		}
		fnCount++
		if sym.Size == 0 {
			zeroSizeCount++
		}
		hasInlineCode := strings.TrimSpace(sym.Disasm) != "" || strings.TrimSpace(sym.Pseudocode) != ""
		hasExistingCode := sym.VA != nil && existingCodeVAs != nil && existingCodeVAs[*sym.VA]
		if !hasInlineCode && !hasExistingCode {
			noCodeCount++
		}
	}
	if fnCount == 0 {
		return nil
	}
	var warnings []string
	if len(bundle.Xrefs) == 0 {
		warnings = append(warnings, fmt.Sprintf(
			"imported %d function symbol(s) with 0 xrefs: Call Map will render disconnected function cards until caller->callee xrefs[] are included or an integrated static analyzer (ida/ghidra/rizin/jadx/llvm-objdump) is run on the unpacked artifact",
			fnCount,
		))
	}
	if zeroSizeCount == fnCount {
		warnings = append(warnings, fmt.Sprintf(
			"all %d imported function symbol(s) have size=0: include function byte sizes when available for accurate function bounds and attribution",
			fnCount,
		))
	}
	if noCodeCount == fnCount {
		warnings = append(warnings, fmt.Sprintf(
			"imported %d function symbol(s) without disasm or pseudocode: Functions & annotations code view will stay empty unless disasm/pseudocode is supplied or an analyzer pass is run on an unpacked child artifact",
			fnCount,
		))
	}
	return warnings
}

func (s *Server) reRunStaticProvider(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	blobs := s.m.REBlobs()
	if blobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, ok := pathInt(r, "aid")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid artifact id")
		return
	}
	var req struct {
		Provider        string   `json:"provider"`
		StartAddress    string   `json:"start_address"`
		StopAddress     string   `json:"stop_address"`
		TargetAddresses string   `json:"target_addresses"`
		TypeFilter      string   `json:"type_filter"`
		Deobfuscate     string   `json:"deobfuscate"`
		Assertions      []string `json:"assertions"`
		IntentID        int64    `json:"intent_id"`
		Worker          string   `json:"worker"`
		Async           bool     `json:"async"`
		WaitSeconds     int      `json:"wait_seconds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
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
	blobPath, err := blobs.BlobPath(art.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if agent.IsBinaryDisassemblerProvider(req.Provider) {
		if isArch, archKind := agent.IsCompressedArchiveArtifact(art.Filename, art.Format, blobPath); isArch {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf(
				"refused to run binary disassembler/decompiler %q directly on compressed archive artifact #%d (%s, container=%s); inspect extracted child artifacts, existing symbols/annotations/flow, or unpack first (use provider=\"die\" for container identification)",
				req.Provider, aid, art.Filename, archKind,
			))
			return
		}
	}

	waitDur := analyzeJobDefaultWait
	if req.Async {
		waitDur = 0
	} else if req.WaitSeconds > 0 {
		waitDur = time.Duration(req.WaitSeconds) * time.Second
		if waitDur > analyzeJobMaxWait {
			waitDur = analyzeJobMaxWait
		}
	}

	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}

	jobSpec := reAnalyzeJobSpec{
		StartAddress:    req.StartAddress,
		StopAddress:     req.StopAddress,
		TargetAddresses: req.TargetAddresses,
		TypeFilter:      req.TypeFilter,
		Deobfuscate:     req.Deobfuscate,
		Assertions:      req.Assertions,
	}
	job, alreadyRunning, paramMismatch := s.reAnalyzeJobs().startOrJoin(
		taskID, aid, req.Provider, jobSpec, analyzeJobHardTimeout,
		func(runCtx context.Context) analyzeRunOutcome {
			bundle, rErr := re.RunStaticProvider(runCtx, req.Provider, blobPath, am, re.StaticRunOptions{
				StartAddress:    req.StartAddress,
				StopAddress:     req.StopAddress,
				TargetAddresses: req.TargetAddresses,
				TypeFilter:      req.TypeFilter,
				Deobfuscate:     req.Deobfuscate,
				Assertions:      req.Assertions,
			})
			if rErr != nil {
				return analyzeRunOutcome{Err: rErr, HTTPStatus: http.StatusBadRequest}
			}
			if err := beginAnalyzeCommit(runCtx); err != nil {
				return analyzeRunOutcome{Err: err, HTTPStatus: http.StatusConflict}
			}
			rec, iErr := pg.InsertREAnalysisBundle(taskID, aid, "operator", bundle)
			if iErr != nil {
				return analyzeRunOutcome{Err: iErr, HTTPStatus: http.StatusInternalServerError}
			}
			extracted := make([]*re.Artifact, 0, len(bundle.Extracted))
			for _, ex := range bundle.Extracted {
				if len(ex.Data) == 0 {
					continue
				}
				if _, _, pErr := blobs.Put(bytes.NewReader(ex.Data)); pErr != nil {
					continue
				}
				if insp, iErr := re.InspectBytes(ex.Data, ex.Filename); iErr == nil {
					if saved, sErr := pg.UpsertREArtifactWithParent(insp, taskID, "unpacked", bundle.Provider+"_unpack", nil, aid); sErr == nil {
						extracted = append(extracted, saved)
					}
				}
			}
			var nodeRef *int64
			if req.IntentID > 0 {
				v := req.IntentID
				nodeRef = &v
				if t != nil && t.Store != nil {
					_ = t.Store.TouchIntentHeartbeat(req.IntentID)
				}
			}
			actSummary := fmt.Sprintf("re_analyze(%s, artifact=%d): %d symbols, %d xrefs", bundle.Provider, aid, len(bundle.Symbols), len(bundle.Xrefs))
			actDetail := actSummary
			if len(rec.Summary) > 0 {
				if sb, jErr := json.Marshal(rec.Summary); jErr == nil {
					actDetail = actSummary + "\n" + string(sb)
				}
			}
			act := s.emitTaskActivity(t, db.Activity{
				NodeID:    nodeRef,
				Worker:    worker,
				Kind:      "tool_result",
				Tool:      "re_analyze_" + bundle.Provider,
				ToolUseID: newServerToolUseID("re_analyze"),
				Summary:   actSummary,
				Detail:    actDetail,
				Metadata:  stampExecutionOrigin(nil, re.ExecOriginBackend),
			})
			return analyzeRunOutcome{
				HTTPStatus: http.StatusCreated,
				Payload: map[string]any{
					"activity_id":         act.ID,
					"analysis_record":     rec,
					"symbols_imported":    len(bundle.Symbols),
					"xrefs_imported":      len(bundle.Xrefs),
					"extracted_artifacts": extracted,
					"sharing_notice":      bundle.SharingNotice,
				},
			}
		},
	)

	writeAccepted := func(joined bool) {
		snap := job.snapshot()
		msg := fmt.Sprintf(
			"Static analysis %s on artifact #%d is running in the background as job %s (NOT cancelled on HTTP timeout). Poll GET %s until status=='completed' (or POST %s to stop).",
			snap.Provider, aid, snap.JobID, snap.PollURL, snap.CancelURL,
		)
		if joined {
			msg = fmt.Sprintf(
				"A %s analysis job (%s) is already running for artifact #%d (elapsed %.1fs); joined existing job instead of launching a duplicate worker. Poll GET %s.",
				snap.Provider, snap.JobID, aid, snap.ElapsedSeconds, snap.PollURL,
			)
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"job_id":          snap.JobID,
			"status":          snap.Status,
			"already_running": joined,
			"provider":        snap.Provider,
			"artifact_id":     snap.ArtifactID,
			"elapsed_seconds": snap.ElapsedSeconds,
			"poll_url":        snap.PollURL,
			"cancel_url":      snap.CancelURL,
			"job":             snap,
			"next_action":     msg,
		})
	}

	if alreadyRunning {
		if snap := job.snapshot(); snap.Status == "cancelled" {
			writeJSON(w, http.StatusConflict, map[string]any{
				"code": "analysis_cancelling", "error": "The cancelled analysis is still stopping. Retry after cleanup.",
				"job_id": snap.JobID, "job": snap,
			})
			return
		}
	}
	if alreadyRunning && paramMismatch {
		snap := job.snapshot()
		msg := fmt.Sprintf(
			"A %s analysis job (%s) is already running for artifact #%d with different parameters (active target_addresses=%q deobfuscate=%q; requested target_addresses=%q deobfuscate=%q). Wait for GET %s to finish or POST %s before launching a different scope.",
			snap.Provider, snap.JobID, aid, snap.TargetAddresses, snap.Deobfuscate,
			jobSpec.normalized().TargetAddresses, jobSpec.normalized().Deobfuscate,
			snap.PollURL, snap.CancelURL,
		)
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":              msg,
			"parameter_mismatch": true,
			"already_running":    true,
			"job_id":             snap.JobID,
			"status":             snap.Status,
			"provider":           snap.Provider,
			"artifact_id":        snap.ArtifactID,
			"elapsed_seconds":    snap.ElapsedSeconds,
			"poll_url":           snap.PollURL,
			"cancel_url":         snap.CancelURL,
			"active_job":         snap,
			"requested":          jobSpec.normalized(),
			"next_action":        msg,
		})
		return
	}

	if alreadyRunning || waitDur == 0 {
		writeAccepted(alreadyRunning)
		return
	}

	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-job.done:
		job.mu.RLock()
		status := job.status
		errMsg := job.errMsg
		httpSt := job.httpStatus
		res := job.result
		job.mu.RUnlock()
		if status == "completed" {
			writeJSON(w, http.StatusCreated, res)
			return
		}
		if httpSt <= 0 {
			httpSt = http.StatusBadRequest
		}
		writeErr(w, httpSt, errMsg)
		return
	case <-timer.C:
		writeAccepted(false)
		return
	case <-r.Context().Done():
		// Client disconnected — intentionally keep the detached background analysis alive so
		// the next retry joins via already_running=true without losing IDA/Ghidra progress.
		return
	}
}

// reExtractArtifactArchive unpacks an authorized compressed archive artifact
// (.rar/.zip/.7z/.tar/.gz, optionally password-protected) into the task's
// read-only artifact store without executing anything, recording a
// backend_executed activity for External Brain / MCP provenance.
// POST /api/tasks/{id}/re/artifacts/{aid}/extract
func (s *Server) reExtractArtifactArchive(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid artifact_id")
		return
	}
	blobs := s.m.REBlobs()
	if blobs == nil {
		writeErr(w, http.StatusServiceUnavailable, "artifact blob store unavailable")
		return
	}
	var req struct {
		Password string `json:"password"`
		Role     string `json:"role"`
		IntentID int64  `json:"intent_id"`
		Worker   string `json:"worker"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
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
	blobPath, err := blobs.BlobPath(art.SHA256)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	items, err := re.ExtractArchiveOrFile(r.Context(), blobPath, req.Password)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = "extracted"
	}
	extracted := make([]*re.Artifact, 0, len(items))
	names := make([]string, 0, len(items))
	for _, ex := range items {
		if len(ex.Data) == 0 {
			continue
		}
		if _, _, pErr := blobs.Put(bytes.NewReader(ex.Data)); pErr != nil {
			continue
		}
		insp, iErr := re.InspectBytes(ex.Data, ex.Filename)
		if iErr != nil {
			continue
		}
		saved, sErr := pg.UpsertREArtifactWithParent(insp, taskID, role, "archive_extract", nil, aid)
		if sErr != nil || saved == nil {
			continue
		}
		extracted = append(extracted, saved)
		names = append(names, fmt.Sprintf("#%d:%s(%dB)", saved.ID, saved.Filename, saved.Size))
	}
	worker := strings.TrimSpace(req.Worker)
	if worker == "" {
		worker = "external-brain"
	}
	var nodeRef *int64
	if req.IntentID > 0 {
		v := req.IntentID
		nodeRef = &v
		if t != nil && t.Store != nil {
			_ = t.Store.TouchIntentHeartbeat(req.IntentID)
		}
	}
	actSummary := fmt.Sprintf("re_extract_archive(artifact=%d): %d extracted", aid, len(extracted))
	actDetail := actSummary
	if len(names) > 0 {
		actDetail = actSummary + " -> " + strings.Join(names, ", ")
	}
	act := s.emitTaskActivity(t, db.Activity{
		NodeID:    nodeRef,
		Worker:    worker,
		Kind:      "tool_result",
		Tool:      "re_extract_archive",
		ToolUseID: newServerToolUseID("re_extract"),
		Summary:   actSummary,
		Detail:    actDetail,
		Metadata:  stampExecutionOrigin(nil, re.ExecOriginBackend),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"activity_id":         act.ID,
		"parent_artifact_id":  aid,
		"extracted_count":     len(extracted),
		"extracted_artifacts": extracted,
	})
}

func (s *Server) reListTaskAnnotations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var aid int64
	if raw := strings.TrimSpace(r.URL.Query().Get("artifact_id")); raw != "" {
		aid, _ = strconv.ParseInt(raw, 10, 64)
	}
	list, err := pg.ListREAnnotations(taskID, aid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []re.Annotation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"annotations": list})
}

// flexAddrString unmarshals a virtual address / RVA / file offset from either
// a JSON string ("0x140002FA0", "5368721312") or a JSON unsigned integer
// (5368721312 -> "0x140002fa0") so callers never hit string-vs-uint64 mismatches
// across RE HTTP endpoints.
type flexAddrString string

func (f *flexAddrString) UnmarshalJSON(b []byte) error {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		*f = flexAddrString(strings.TrimSpace(s))
		return nil
	}
	u, err := strconv.ParseUint(string(trimmed), 10, 64)
	if err != nil {
		return fmt.Errorf("address must be a hex/decimal string or uint64 integer, got %s", string(trimmed))
	}
	*f = flexAddrString(fmt.Sprintf("0x%x", u))
	return nil
}

func (s *Server) reCreateTaskAnnotation(w http.ResponseWriter, r *http.Request) {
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
		ArtifactID   int64          `json:"artifact_id"`
		SymbolID     *int64         `json:"symbol_id"`
		VA           flexAddrString `json:"va"`
		RVA          flexAddrString `json:"rva"`
		FileOffset   flexAddrString `json:"file_offset"`
		RenamedTo    string         `json:"renamed_to"`
		Label        string         `json:"label"`
		Comment      string         `json:"comment"`
		Body         string         `json:"body"` // optional alias for comment
		Note         string         `json:"note"` // optional alias for comment
		Status       string         `json:"status"`
		EvidenceRef  string         `json:"evidence_ref"`
		EvidenceRefs []string       `json:"evidence_refs"` // optional array alias
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	comment := strings.TrimSpace(req.Comment)
	if comment == "" {
		comment = strings.TrimSpace(req.Body)
	}
	if comment == "" {
		comment = strings.TrimSpace(req.Note)
	}
	evRef := strings.TrimSpace(req.EvidenceRef)
	if evRef == "" && len(req.EvidenceRefs) > 0 {
		var parts []string
		for _, p := range req.EvidenceRefs {
			if s := strings.TrimSpace(p); s != "" {
				parts = append(parts, s)
			}
		}
		evRef = strings.Join(parts, ", ")
	}
	ann := re.Annotation{
		TaskID:      taskID,
		ArtifactID:  req.ArtifactID,
		SymbolID:    req.SymbolID,
		RenamedTo:   req.RenamedTo,
		Label:       req.Label,
		Comment:     comment,
		Status:      req.Status,
		EvidenceRef: evRef,
		Author:      "operator",
	}
	if vaStr := strings.TrimSpace(string(req.VA)); vaStr != "" {
		_, v, err := re.ParseAddressString(vaStr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid va: "+err.Error())
			return
		}
		ann.VA = &v
	}
	if rvaStr := strings.TrimSpace(string(req.RVA)); rvaStr != "" {
		_, v, err := re.ParseAddressString(rvaStr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid rva: "+err.Error())
			return
		}
		ann.RVA = &v
	}
	if offStr := strings.TrimSpace(string(req.FileOffset)); offStr != "" {
		_, v, err := re.ParseAddressString(offStr)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid file_offset: "+err.Error())
			return
		}
		ann.FileOffset = &v
	}
	saved, err := pg.CreateREAnnotation(ann)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func (s *Server) reDeleteTaskAnnotation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	annID, ok := pathInt(r, "annID")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid annotation id")
		return
	}
	deleted, err := pg.DeleteREAnnotation(taskID, annID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "annotation not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) reListFindingArtifacts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	bindings, err := pg.ListFindingArtifactBindings(fid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if bindings == nil {
		bindings = []re.FindingArtifactBinding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": bindings})
}

func (s *Server) reBindFindingArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	fid, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req struct {
		TaskID     int64          `json:"task_id"`
		ArtifactID int64          `json:"artifact_id"`
		Role       string         `json:"role"`
		SymbolName string         `json:"symbol_name"`
		VA         flexAddrString `json:"va"`
		RVA        flexAddrString `json:"rva"`
		FileOffset flexAddrString `json:"file_offset"`
		ByteLen    int            `json:"byte_len"`
		Excerpt    string         `json:"excerpt"`
		Provider   string         `json:"provider"`
		Note       string         `json:"note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	b := re.FindingArtifactBinding{
		FindingID:  fid,
		ArtifactID: req.ArtifactID,
		Role:       req.Role,
		SymbolName: req.SymbolName,
		ByteLen:    req.ByteLen,
		Excerpt:    req.Excerpt,
		Provider:   req.Provider,
		Note:       req.Note,
	}
	if vaStr := strings.TrimSpace(string(req.VA)); vaStr != "" {
		if _, v, err := re.ParseAddressString(vaStr); err == nil {
			b.VA = &v
		}
	}
	if rvaStr := strings.TrimSpace(string(req.RVA)); rvaStr != "" {
		if _, v, err := re.ParseAddressString(rvaStr); err == nil {
			b.RVA = &v
		}
	}
	if offStr := strings.TrimSpace(string(req.FileOffset)); offStr != "" {
		if _, v, err := re.ParseAddressString(offStr); err == nil {
			b.FileOffset = &v
		}
	}
	saved, err := pg.BindFindingArtifact(req.TaskID, b)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, saved)
}

func nzStrDefault(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return strings.TrimSpace(s)
}
