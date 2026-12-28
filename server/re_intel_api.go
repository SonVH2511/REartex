package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func (s *Server) reListIntelSources(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	sources, err := pg.ListREIntelSources(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

func (s *Server) reUpsertIntelSource(w http.ResponseWriter, r *http.Request) {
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
		ID             int64  `json:"id"`
		Title          string `json:"title"`
		Publisher      string `json:"publisher"`
		URL            string `json:"url"`
		SourceType     string `json:"source_type"`
		PublishedAt    string `json:"published_at"`
		UpdatedAtSrc   string `json:"updated_at_src"`
		AccessedAt     string `json:"accessed_at"`
		OriginType     string `json:"origin_type"`
		CitedSourceID  *int64 `json:"cited_source_id"`
		CitedSourceRef string `json:"cited_source_ref"`
		AccessStatus   string `json:"access_status"`
		ScopeNote      string `json:"scope_note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	saved, err := pg.UpsertREIntelSource(re.IntelSource{
		ID:             req.ID,
		TaskID:         taskID,
		Title:          req.Title,
		Publisher:      req.Publisher,
		URL:            req.URL,
		SourceType:     req.SourceType,
		PublishedAt:    req.PublishedAt,
		UpdatedAtSrc:   req.UpdatedAtSrc,
		AccessedAt:     req.AccessedAt,
		OriginType:     req.OriginType,
		CitedSourceID:  req.CitedSourceID,
		CitedSourceRef: req.CitedSourceRef,
		AccessStatus:   req.AccessStatus,
		ScopeNote:      req.ScopeNote,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"source":       saved,
		"evidence_ref": fmt.Sprintf("src:%d", saved.ID),
	})
}

func (s *Server) reDeleteIntelSource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil || sid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid source id")
		return
	}
	force := r.URL.Query().Get("force") == "1" || strings.EqualFold(r.URL.Query().Get("force"), "true")
	impact, err := pg.DeleteREIntelSourceWithImpact(taskID, sid, force)
	if errors.Is(err, db.ErrIntelSourceInUse) {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":                  fmt.Sprintf("Source src:%d is referenced by %d source(s) and %d claim(s). Deleting it will break their citation links.", sid, len(impact.SourceIDs), len(impact.ClaimIDs)),
			"code":                   "intel_source_in_use",
			"source_id":              sid,
			"referencing_claim_ids":  impact.ClaimIDs,
			"referencing_source_ids": impact.SourceIDs,
		})
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "impact": impact})
}

func (s *Server) reGetIntelSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	summary, err := pg.GetREIntelSummary(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) reListIntelClaims(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	claims, err := pg.ListREIntelClaims(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sources, err := pg.ListREIntelSources(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	srcMap := make(map[int64]re.IntelSource, len(sources))
	for _, src := range sources {
		srcMap[src.ID] = src
	}
	for i := range claims {
		prov := re.AnalyzeSupportingObservations(claims[i], srcMap)
		cnt := prov.IndependentCount
		claims[i].IndependentObservationCount = &cnt
		claims[i].UnresolvedSupportingLinks = prov.UnresolvedSupportingLinks
		claims[i].ProvenanceLimits = prov.ProvenanceLimits
	}
	writeJSON(w, http.StatusOK, map[string]any{"claims": claims})
}

func (s *Server) reUpsertIntelClaim(w http.ResponseWriter, r *http.Request) {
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
		ID              int64                  `json:"id"`
		Statement       string                 `json:"statement"`
		Subject         string                 `json:"subject"`
		Timeframe       string                 `json:"timeframe"`
		Scope           string                 `json:"scope"`
		Confidence      string                 `json:"confidence"`
		Rationale       string                 `json:"rationale"`
		RevisionTrigger string                 `json:"revision_trigger"`
		Category        string                 `json:"category"`
		EvidenceLinks   []re.IntelEvidenceLink `json:"evidence_links"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	saved, err := pg.UpsertREIntelClaim(re.IntelClaim{
		ID:              req.ID,
		TaskID:          taskID,
		Statement:       req.Statement,
		Subject:         req.Subject,
		Timeframe:       req.Timeframe,
		Scope:           req.Scope,
		Confidence:      req.Confidence,
		Rationale:       req.Rationale,
		RevisionTrigger: req.RevisionTrigger,
		Category:        req.Category,
		EvidenceLinks:   req.EvidenceLinks,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sources, _ := pg.ListREIntelSources(taskID)
	srcMap := make(map[int64]re.IntelSource, len(sources))
	for _, src := range sources {
		srcMap[src.ID] = src
	}
	prov := re.AnalyzeSupportingObservations(*saved, srcMap)
	writeJSON(w, http.StatusOK, map[string]any{
		"claim":                         saved,
		"evidence_ref":                  fmt.Sprintf("claim:%d", saved.ID),
		"independent_observation_count": prov.IndependentCount,
		"unresolved_supporting_links":   prov.UnresolvedSupportingLinks,
		"provenance_limits":             prov.ProvenanceLimits,
	})
}

func (s *Server) reDeleteIntelClaim(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	cid, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || cid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid claim id")
		return
	}
	if err := pg.DeleteREIntelClaim(taskID, cid); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) reListTILookups(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	lookups, err := pg.ListRETILookups(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ti_lookups": lookups})
}

func (s *Server) reDeleteTILookup(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, _, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	lid, err := strconv.ParseInt(r.PathValue("lid"), 10, 64)
	if err != nil || lid <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid lookup id")
		return
	}
	if err := pg.DeleteRETILookup(taskID, lid); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) buildCitationRenderContext(taskID int64, t *Task, pg *db.DB, lang string) re.CitationRenderContext {
	ctx := re.CitationRenderContext{
		FactsByID:    map[int64]string{},
		FindingsByID: map[int64]string{},
		KnownRefs:    map[string]bool{},
		Language:     lang,
	}
	if srcs, err := pg.ListREIntelSources(taskID); err == nil {
		ctx.Sources = srcs
		for _, src := range srcs {
			ctx.KnownRefs[fmt.Sprintf("src:%d", src.ID)] = true
		}
	}
	if cls, err := pg.ListREIntelClaims(taskID); err == nil {
		ctx.Claims = cls
		for _, cl := range cls {
			ctx.KnownRefs[fmt.Sprintf("claim:%d", cl.ID)] = true
		}
	}
	if t != nil && t.Store != nil {
		if facts, _, err := t.Store.ListActiveByKindPage(db.KindFact, reportFactsLimit); err == nil {
			for _, fn := range facts {
				fc := re.ClassifyFactPayload(fn.Payload)
				ctx.FactsByID[fn.ID] = fc.Summary
				ctx.KnownRefs[fmt.Sprintf("fact:%d", fn.ID)] = true
				if fc.ProvenanceActivityID > 0 {
					ctx.KnownRefs[fmt.Sprintf("activity:%d", fc.ProvenanceActivityID)] = true
				}
			}
		}
		if findings, _, err := t.Store.ListActiveByKindPage(db.KindFinding, reportFindingsLimit); err == nil {
			for _, fn := range findings {
				var fv struct {
					Name    string `json:"name"`
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(fn.Payload, &fv)
				label := strings.TrimSpace(fv.Name)
				if label == "" {
					label = strings.TrimSpace(fv.Summary)
				}
				ctx.FindingsByID[fn.ID] = label
				ctx.KnownRefs[fmt.Sprintf("finding:%d", fn.ID)] = true
			}
		}
	}
	// Also map standalone findings.id -> summary so finding:<finding_id> resolves identically.
	if rows, err := pg.Query(`SELECT id, COALESCE(name,''), COALESCE(summary,'') FROM findings WHERE task_id=$1`, taskID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var fid int64
			var nm, sum string
			if rows.Scan(&fid, &nm, &sum) == nil {
				label := strings.TrimSpace(nm)
				if label == "" {
					label = strings.TrimSpace(sum)
				}
				ctx.FindingsByID[fid] = label
				ctx.KnownRefs[fmt.Sprintf("finding:%d", fid)] = true
			}
		}
	}
	if pocs, err := pg.ListREPoCMedia(taskID); err == nil {
		for _, p := range pocs {
			ctx.KnownRefs[fmt.Sprintf("poc:%d", p.ID)] = true
		}
	}
	if anns, err := pg.ListREAnnotations(taskID, 0); err == nil {
		for _, a := range anns {
			ctx.KnownRefs[fmt.Sprintf("annotation:%d", a.ID)] = true
		}
	}
	if rows, err := pg.Query(`SELECT a.id FROM activity a JOIN tasks tk ON tk.exploration_id = a.exploration_id WHERE tk.id=$1`, taskID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var aid int64
			if rows.Scan(&aid) == nil {
				ctx.KnownRefs[fmt.Sprintf("activity:%d", aid)] = true
			}
		}
	}
	return ctx
}

// reRenderReportCitations converts raw internal tracking tokens (fact:N, finding:N,
// src:N, claim:N) in caller-supplied or saved client-report Markdown into readable
// [1], [2] citations paired with a traceable mapping table and returns the post-render audit.
func (s *Server) reRenderReportCitations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Markdown string `json:"markdown"`
		Language string `json:"language"`
		Style    string `json:"style"` // audit (default, 5-col trace table) | client (clean source+URL table, strips internal refs)
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req)
	md := req.Markdown
	lang := strings.TrimSpace(req.Language)
	if strings.TrimSpace(md) == "" {
		rep, err := pg.GetREClientReport(taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rep == nil || strings.TrimSpace(rep.Markdown) == "" {
			writeErr(w, http.StatusBadRequest, "markdown is required (or save a client report first)")
			return
		}
		md = rep.Markdown
		if lang == "" {
			lang = rep.Language
		}
	}
	if lang == "" {
		lang = "vi"
	}
	ctx := s.buildCitationRenderContext(taskID, t, pg, lang)
	ctx.Style = re.NormalizeCitationStyle(req.Style)
	rendered, mapping := re.RenderReadableCitations(md, ctx)
	audit := re.ValidateReportCitations(rendered, ctx)
	audit.Mapping = mapping
	writeJSON(w, http.StatusOK, map[string]any{
		"markdown": rendered,
		"mapping":  mapping,
		"audit":    audit,
	})
}

// reValidateReportCitations validates citation link integrity after editing.
func (s *Server) reValidateReportCitations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID, t, ok := s.resolveLiveTaskID(r)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	var req struct {
		Markdown string `json:"markdown"`
		Language string `json:"language"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req)
	md := req.Markdown
	lang := strings.TrimSpace(req.Language)
	if strings.TrimSpace(md) == "" {
		rep, err := pg.GetREClientReport(taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if rep == nil || strings.TrimSpace(rep.Markdown) == "" {
			writeErr(w, http.StatusBadRequest, "markdown is required (or save a client report first)")
			return
		}
		md = rep.Markdown
		if lang == "" {
			lang = rep.Language
		}
	}
	if lang == "" {
		lang = "vi"
	}
	ctx := s.buildCitationRenderContext(taskID, t, pg, lang)
	audit := re.ValidateReportCitations(md, ctx)
	writeJSON(w, http.StatusOK, map[string]any{"audit": audit})
}

// shouldEnforceCitationsExport decides whether citation validation and post-export
// verification must fail closed (HTTP 422) on broken citations:
//   - Final exports (mode != draft) ALWAYS enforce citation validation and post-export
//     verification — query flags such as strict_citations=0 cannot bypass enforcement.
//   - Draft exports (mode == draft) allow warnings by default so WIP drafts remain exportable,
//     unless strict_citations=1/true/yes is passed explicitly.
func shouldEnforceCitationsExport(r *http.Request, isDraft bool) bool {
	if !isDraft {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("strict_citations")))
	switch v {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// extractZipReportMarkdown reads report.md back out of a generated ZIP bundle so
// post-export citation verification inspects the actual archived file bytes.
func extractZipReportMarkdown(zipBytes []byte) (string, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return "", err
	}
	for _, f := range zr.File {
		if f.Name != "report.md" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", err
		}
		defer rc.Close()
		raw, err := io.ReadAll(rc)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	return "", fmt.Errorf("report.md not found in exported zip")
}

// extractDocxPlainText extracts structured text from word/document.xml inside a
// DOCX archive, preserving paragraph newlines, table rows ("| c1 | c2 | ... |"),
// fenced code blocks (shaded F5F7F6 paragraphs), and non-table inline code spans
// (Consolas runs wrapped in backticks) so post-export citation checks inspect body
// prose and reference rows separately without miscounting code subscripts like argv[1].
func extractDocxPlainText(docxBytes []byte) string {
	zr, err := zip.NewReader(bytes.NewReader(docxBytes), int64(len(docxBytes)))
	if err != nil {
		return ""
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return ""
		}
		defer rc.Close()
		var out strings.Builder
		dec := xml.NewDecoder(rc)

		tableDepth := 0
		var rowCells []string
		inCell := false
		var cellBuf strings.Builder

		inPara := false
		paraIsCodeBlock := false
		var paraBuf strings.Builder

		inRun := false
		runIsMono := false
		var runBuf strings.Builder
		inText := false

		flushRun := func() {
			if runBuf.Len() == 0 {
				return
			}
			txt := runBuf.String()
			runBuf.Reset()
			if tableDepth == 0 && !paraIsCodeBlock && runIsMono && !strings.Contains(txt, "\n") && !strings.Contains(txt, "`") {
				paraBuf.WriteByte('`')
				paraBuf.WriteString(txt)
				paraBuf.WriteByte('`')
			} else {
				paraBuf.WriteString(txt)
			}
		}

		for {
			tok, err := dec.Token()
			if err != nil {
				break
			}
			switch t := tok.(type) {
			case xml.StartElement:
				switch t.Name.Local {
				case "tbl":
					tableDepth++
				case "tr":
					if tableDepth > 0 {
						rowCells = rowCells[:0]
					}
				case "tc":
					if tableDepth > 0 {
						inCell = true
						cellBuf.Reset()
					}
				case "p":
					inPara = true
					paraIsCodeBlock = false
					paraBuf.Reset()
				case "shd":
					if inPara && !inRun && tableDepth == 0 {
						for _, a := range t.Attr {
							if a.Name.Local == "fill" && strings.EqualFold(strings.TrimSpace(a.Value), "F5F7F6") {
								paraIsCodeBlock = true
							}
						}
					}
				case "r":
					inRun = true
					runIsMono = false
					runBuf.Reset()
				case "rFonts":
					if inRun {
						for _, a := range t.Attr {
							if a.Name.Local == "ascii" && strings.EqualFold(strings.TrimSpace(a.Value), "Consolas") {
								runIsMono = true
							}
						}
					}
				case "t":
					if inRun {
						inText = true
					}
				case "br":
					if inRun {
						runBuf.WriteByte('\n')
					}
				case "tab":
					if inRun {
						runBuf.WriteByte('\t')
					}
				}
			case xml.CharData:
				if inText {
					runBuf.Write(t)
				}
			case xml.EndElement:
				switch t.Name.Local {
				case "t":
					inText = false
				case "r":
					flushRun()
					inRun = false
					runIsMono = false
				case "p":
					txt := paraBuf.String()
					paraBuf.Reset()
					inPara = false
					if inCell {
						if cellBuf.Len() > 0 && strings.TrimSpace(txt) != "" {
							cellBuf.WriteByte(' ')
						}
						cellBuf.WriteString(strings.TrimSpace(txt))
					} else if paraIsCodeBlock {
						out.WriteString("```\n")
						out.WriteString(txt)
						out.WriteString("\n```\n")
					} else {
						out.WriteString(txt)
						out.WriteByte('\n')
					}
					paraIsCodeBlock = false
				case "tc":
					if inCell {
						rowCells = append(rowCells, strings.TrimSpace(cellBuf.String()))
						cellBuf.Reset()
						inCell = false
					}
				case "tr":
					if tableDepth > 0 && len(rowCells) > 0 {
						out.WriteString("| ")
						out.WriteString(strings.Join(rowCells, " | "))
						out.WriteString(" |\n")
						rowCells = rowCells[:0]
					}
				case "tbl":
					if tableDepth > 0 {
						tableDepth--
					}
				}
			}
		}
		return out.String()
	}
	return ""
}
