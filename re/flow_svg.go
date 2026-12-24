package re

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	"image/png"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// FlowSVGRenderVersion stamps rendered SVG output so cached DB SVGs from older
// renderer builds automatically refresh without manual re-save.
const FlowSVGRenderVersion = "reartex-flow-svg:v4"

// FlowSVGClientRenderVersion stamps client-facing SVGs rendered without internal evidence badges.
const FlowSVGClientRenderVersion = FlowSVGRenderVersion + ":client"

// FlowSVGCustomMarker stamps bespoke agent- or analyst-authored vector SVGs so
// the server never overwrites custom artwork with the structured box renderer.
const FlowSVGCustomMarker = "reartex-flow-svg:custom"

// FlowSVGCustomRasterMarker stamps self-contained SVG containers wrapping a custom
// PNG diagram uploaded by an agent or analyst.
const FlowSVGCustomRasterMarker = "reartex-flow-svg:custom-raster"

// FlowRenderOptions controls optional visual presentation settings when rendering a FlowGraph.
type FlowRenderOptions struct {
	HideEvidenceBadges bool
}

// IsCustomFlowSVG reports whether svg is bespoke agent/analyst-supplied artwork
// (either custom vector SVG or a wrapped custom raster PNG).
func IsCustomFlowSVG(svg string) bool {
	return strings.Contains(svg, "<!-- "+FlowSVGCustomMarker+" -->") ||
		strings.Contains(svg, "<!-- "+FlowSVGCustomRasterMarker+" -->")
}

// CustomFlowDiagramFormat returns "png" for wrapped custom raster diagrams,
// "svg" for custom vector SVGs, or "" for auto-rendered graphs.
func CustomFlowDiagramFormat(svg string) string {
	if strings.Contains(svg, "<!-- "+FlowSVGCustomRasterMarker+" -->") {
		return "png"
	}
	if strings.Contains(svg, "<!-- "+FlowSVGCustomMarker+" -->") {
		return "svg"
	}
	return ""
}

// IsCurrentFlowSVG reports whether svg was produced by the current renderer version.
func IsCurrentFlowSVG(svg string) bool {
	return IsCurrentFlowSVGWithOptions(svg, FlowRenderOptions{})
}

// IsCurrentFlowSVGWithOptions reports whether svg matches the current renderer version for opts.
// Custom agent/analyst-authored SVGs and wrapped custom PNGs are always treated as current.
func IsCurrentFlowSVGWithOptions(svg string, opts FlowRenderOptions) bool {
	if IsCustomFlowSVG(svg) {
		return true
	}
	ver := FlowSVGRenderVersion
	if opts.HideEvidenceBadges {
		ver = FlowSVGClientRenderVersion
	}
	return strings.Contains(svg, "<!-- "+ver+" -->")
}

var (
	reSVGEventHandler = regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
	reSVGExternalRef  = regexp.MustCompile(`(?i)(?:xlink:)?href\s*=\s*["']\s*https?://|url\(\s*['"]?\s*https?://`)
	reSVGRasterData   = regexp.MustCompile(`data:image/png;base64,([A-Za-z0-9+/=]+)`)
)

// SanitizeCustomFlowSVG validates a bespoke SVG flow diagram supplied by an agent
// or analyst (well-formed XML rooted at <svg>, zero scripting/event-handler/external-URI
// vectors) and stamps FlowSVGCustomMarker so REartex preserves it verbatim.
func SanitizeCustomFlowSVG(rawSVG string) (string, error) {
	s := strings.TrimSpace(strings.TrimPrefix(rawSVG, "\uFEFF"))
	if s == "" {
		return "", errors.New("empty SVG content")
	}
	if len(s) > 4<<20 {
		return "", errors.New("custom SVG exceeds 4 MiB limit")
	}
	low := strings.ToLower(s)
	if !strings.Contains(low, "<svg") || !strings.Contains(low, "</svg>") {
		return "", errors.New("invalid SVG: missing <svg>...</svg> root element")
	}
	for _, bad := range []string{"<script", "</script", "<foreignobject", "javascript:", "vbscript:"} {
		if strings.Contains(low, bad) {
			return "", fmt.Errorf("custom SVG rejected: forbidden active construct %q", bad)
		}
	}
	if reSVGEventHandler.MatchString(s) {
		return "", errors.New("custom SVG rejected: inline event handlers (on*=) are not allowed")
	}
	if reSVGExternalRef.MatchString(s) {
		return "", errors.New("custom SVG rejected: external http(s) references are not allowed; embed local vector geometry only")
	}
	// Verify XML well-formedness and ensure root element is <svg>.
	dec := xml.NewDecoder(strings.NewReader(s))
	rootSeen := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("custom SVG is not well-formed XML: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok && !rootSeen {
			rootSeen = true
			if !strings.EqualFold(se.Name.Local, "svg") {
				return "", fmt.Errorf("custom SVG root element must be <svg>, got <%s>", se.Name.Local)
			}
		}
	}
	if !rootSeen {
		return "", errors.New("custom SVG has no root <svg> element")
	}
	if !strings.Contains(s, "<!-- "+FlowSVGCustomMarker+" -->") {
		openIdx := strings.Index(low, "<svg")
		closeAngle := strings.Index(s[openIdx:], ">")
		if openIdx >= 0 && closeAngle >= 0 {
			insAt := openIdx + closeAngle + 1
			s = s[:insAt] + "\n<!-- " + FlowSVGCustomMarker + " -->" + s[insAt:]
		}
	}
	return s, nil
}

// WrapCustomFlowRasterPNG validates a PNG or JPEG flow diagram generated by an agent
// or analyst (re-encoding JPEG to lossless PNG) and wraps it in a self-contained SVG
// container stamped with FlowSVGCustomRasterMarker so DB storage, UI preview, archive
// export, and DOCX embedding all work uniformly without external files.
func WrapCustomFlowRasterPNG(imgBytes []byte) (string, int, int, error) {
	if len(imgBytes) == 0 {
		return "", 0, 0, errors.New("empty flow image")
	}
	if len(imgBytes) > 8<<20 {
		return "", 0, 0, errors.New("custom flow image exceeds 8 MiB limit")
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(imgBytes))
	if err != nil || (format != "png" && format != "jpeg") {
		return "", 0, 0, errors.New("flow image must be a valid PNG or JPEG")
	}
	if cfg.Width < 160 || cfg.Height < 90 || cfg.Width > 8192 || cfg.Height > 8192 {
		return "", 0, 0, fmt.Errorf("flow image dimensions %dx%d out of supported bounds (160x90..8192x8192)", cfg.Width, cfg.Height)
	}
	pngBytes := imgBytes
	if format != "png" {
		img, _, decErr := image.Decode(bytes.NewReader(imgBytes))
		if decErr != nil {
			return "", 0, 0, fmt.Errorf("decode flow JPEG: %w", decErr)
		}
		var buf bytes.Buffer
		if encErr := png.Encode(&buf, img); encErr != nil {
			return "", 0, 0, fmt.Errorf("re-encode flow PNG: %w", encErr)
		}
		pngBytes = buf.Bytes()
	}
	b64 := base64.StdEncoding.EncodeToString(pngBytes)
	svg := fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d"><!-- %s --><image href="data:image/png;base64,%s" width="%d" height="%d" preserveAspectRatio="xMidYMid meet"/></svg>`,
		cfg.Width, cfg.Height, cfg.Width, cfg.Height, FlowSVGCustomRasterMarker, b64, cfg.Width, cfg.Height,
	)
	return svg, cfg.Width, cfg.Height, nil
}

// ExtractCustomFlowRasterPNG extracts lossless PNG bytes from an SVG produced by
// WrapCustomFlowRasterPNG, bypassing Playwright rendering completely.
func ExtractCustomFlowRasterPNG(svg string) ([]byte, bool) {
	if !strings.Contains(svg, "<!-- "+FlowSVGCustomRasterMarker+" -->") {
		return nil, false
	}
	m := reSVGRasterData.FindStringSubmatch(svg)
	if len(m) < 2 {
		return nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(m[1])
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

// Canonical malware-report-flow style tokens (skills/malware-report-flow/assets/style-tokens.json).
const (
	flowColorCanvas    = "#F7F8F8"
	flowColorCard      = "#FFFFFF"
	flowColorText      = "#202124"
	flowColorBody      = "#202124"
	flowColorFrame     = "#76CEA2"
	flowColorArrow     = "#36C583"
	flowColorPale      = "#E9F6EF"
	flowColorAccent    = "#E33325"
	flowColorBlue      = "#2F96CF"
	flowColorSecondary = "#5F6670"
)

type svgRect struct {
	x, y, w, h float64
}

func (r svgRect) overlaps(o svgRect, pad float64) bool {
	return r.x-pad < o.x+o.w && r.x+r.w+pad > o.x && r.y-pad < o.y+o.h && r.y+r.h+pad > o.y
}

func xmlEsc(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func truncLabel(s string, maxChars int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxChars {
		return string(r)
	}
	if maxChars <= 1 {
		return string(r[:maxChars])
	}
	return string(r[:maxChars-1]) + "…"
}

// estimateTextWidth approximates rendered SVG text width in px for Segoe UI / Inter
// (proportional) or Consolas (monospace) with a small safety margin to prevent overflow.
func estimateTextWidth(s string, fontSize float64, bold bool, mono bool) float64 {
	if s == "" {
		return 0
	}
	if mono {
		return float64(len([]rune(s))) * fontSize * 0.61
	}
	w := 0.0
	for _, r := range s {
		switch {
		case r == ' ':
			w += 0.28
		case strings.ContainsRune("ilI1.,:;!|'\"()[]/`tfjr-", r):
			w += 0.35
		case strings.ContainsRune("MWmw@%QGDHNU—", r):
			w += 0.79
		case unicode.IsUpper(r):
			w += 0.66
		default:
			w += 0.54
		}
	}
	mult := 1.04
	if bold {
		mult = 1.09
	}
	return w * fontSize * mult
}

// truncToWidth trims s cleanly to fit inside maxW px, appending "…" if truncated.
func truncToWidth(s string, maxW, fontSize float64, bold, mono bool) string {
	s = strings.TrimSpace(s)
	if s == "" || maxW <= 0 {
		return ""
	}
	if estimateTextWidth(s, fontSize, bold, mono) <= maxW {
		return s
	}
	runes := []rune(s)
	ellW := estimateTextWidth("…", fontSize, bold, mono)
	if maxW <= ellW {
		return "…"
	}
	lo, hi := 0, len(runes)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		cand := strings.TrimRight(string(runes[:mid]), " -/,:")
		if estimateTextWidth(cand, fontSize, bold, mono)+ellW <= maxW {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	if lo <= 0 {
		return "…"
	}
	return strings.TrimRight(string(runes[:lo]), " -/,:") + "…"
}

// wrapTextToLines wraps s into at most maxLines lines so every line fits inside maxW px.
func wrapTextToLines(s string, maxW, fontSize float64, bold, mono bool, maxLines int) []string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if s == "" || maxLines <= 0 {
		return nil
	}
	if maxLines == 1 || estimateTextWidth(s, fontSize, bold, mono) <= maxW {
		return []string{truncToWidth(s, maxW, fontSize, bold, mono)}
	}

	words := strings.Fields(s)
	lines := make([]string, 0, maxLines)
	cur := ""
	idx := 0
	for idx < len(words) && len(lines) < maxLines {
		w := words[idx]
		if len(lines) == maxLines-1 {
			// Last line: absorb remaining text and truncate cleanly if needed.
			rem := strings.Join(words[idx:], " ")
			if cur != "" {
				rem = cur + " " + rem
			}
			lines = append(lines, truncToWidth(rem, maxW, fontSize, bold, mono))
			cur = ""
			idx = len(words)
			break
		}
		cand := w
		if cur != "" {
			cand = cur + " " + w
		}
		if estimateTextWidth(cand, fontSize, bold, mono) <= maxW {
			cur = cand
			idx++
			continue
		}
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
			continue
		}
		// Single word exceeds maxW on a non-last line: prefer breaking after _, -, /, . before mid-word split.
		runes := []rune(w)
		lo, hi := 1, len(runes)
		for lo < hi {
			mid := (lo + hi + 1) / 2
			if estimateTextWidth(string(runes[:mid]), fontSize, bold, mono) <= maxW {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		if lo >= len(runes) {
			lines = append(lines, w)
			idx++
		} else {
			splitAt := lo
			for k := lo; k >= max(2, lo/2); k-- {
				if strings.ContainsRune("_-/.:(>", runes[k-1]) {
					splitAt = k
					break
				}
			}
			lines = append(lines, string(runes[:splitAt]))
			words[idx] = string(runes[splitAt:])
		}
	}
	if cur != "" && len(lines) < maxLines {
		lines = append(lines, truncToWidth(cur, maxW, fontSize, bold, mono))
	}
	return lines
}

// buildRoundedPolylinePath builds an SVG path with smooth rounded corners along pts.
func buildRoundedPolylinePath(pts [][2]float64, radius float64) string {
	if len(pts) < 2 {
		return ""
	}
	// Deduplicate consecutive identical points
	clean := make([][2]float64, 0, len(pts))
	for _, p := range pts {
		if len(clean) == 0 || math.Hypot(p[0]-clean[len(clean)-1][0], p[1]-clean[len(clean)-1][1]) > 0.5 {
			clean = append(clean, p)
		}
	}
	if len(clean) < 2 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "M %.1f %.1f", clean[0][0], clean[0][1])
	if len(clean) == 2 {
		fmt.Fprintf(&b, " L %.1f %.1f", clean[1][0], clean[1][1])
		return b.String()
	}
	for i := 1; i < len(clean)-1; i++ {
		prev, cur, next := clean[i-1], clean[i], clean[i+1]
		d1 := math.Hypot(cur[0]-prev[0], cur[1]-prev[1])
		d2 := math.Hypot(next[0]-cur[0], next[1]-cur[1])
		r := math.Min(radius, math.Min(d1/2, d2/2))
		if r < 1.5 {
			fmt.Fprintf(&b, " L %.1f %.1f", cur[0], cur[1])
			continue
		}
		ux1, uy1 := (prev[0]-cur[0])/d1, (prev[1]-cur[1])/d1
		ux2, uy2 := (next[0]-cur[0])/d2, (next[1]-cur[1])/d2
		p1x, p1y := cur[0]+ux1*r, cur[1]+uy1*r
		p2x, p2y := cur[0]+ux2*r, cur[1]+uy2*r
		fmt.Fprintf(&b, " L %.1f %.1f Q %.1f %.1f %.1f %.1f", p1x, p1y, cur[0], cur[1], p2x, p2y)
	}
	last := clean[len(clean)-1]
	fmt.Fprintf(&b, " L %.1f %.1f", last[0], last[1])
	return b.String()
}

// RenderFlowGraphSVG renders a verified malware FlowGraph into a publication-ready
// 1920x1080 SVG strictly adhering to the malware-report-flow visual contract
// (white/mint/black palette with tiny red accents, English concise labels, no dark theme).
func RenderFlowGraphSVG(fg FlowGraph) string {
	return RenderFlowGraphSVGWithOptions(fg, FlowRenderOptions{})
}

// RenderFlowGraphSVGWithOptions renders fg into SVG with optional presentation controls
// (such as hiding internal evidence_refs badges on client-facing Report Flow diagrams).
func RenderFlowGraphSVGWithOptions(fg FlowGraph, opts FlowRenderOptions) string {
	title := strings.TrimSpace(fg.Title)
	if title == "" {
		title = "Infection Flow"
	}

	// Build unified card list: all stages + optional terminal Capabilities card if provided.
	type cardItem struct {
		id           string
		step         int
		title        string
		icon         string
		zone         string
		artifacts    []string
		action       string
		technique    string
		details      []string
		substeps     []string
		evidenceRefs []string
		status       string
		rowHint      int
		isCapCard    bool
		capabilities []FlowCapability
	}
	topo := InspectFlowGraphTopology(fg)
	cards := make([]cardItem, 0, len(fg.Stages)+1)
	maxStep := 0
	for _, st := range fg.Stages {
		if st.Step > maxStep {
			maxStep = st.Step
		}
		var evRefs []string
		if !opts.HideEvidenceBadges {
			evRefs = st.EvidenceRefs
		}
		cards = append(cards, cardItem{
			id:           st.ID,
			step:         st.Step,
			title:        st.Title,
			icon:         st.Icon,
			zone:         strings.TrimSpace(st.Zone),
			artifacts:    st.Artifacts,
			action:       st.Action,
			technique:    st.Technique,
			details:      st.Details,
			substeps:     st.Substeps,
			evidenceRefs: evRefs,
			status:       st.Status,
			rowHint:      st.Row,
		})
	}
	hasCapCard := len(fg.Capabilities) > 0
	capCardID := "__capabilities__"
	if hasCapCard {
		capZone := ""
		if len(topo.Zones) >= 2 && len(fg.Stages) > 0 {
			capZone = strings.TrimSpace(fg.Stages[len(fg.Stages)-1].Zone)
			if capZone == "" {
				capZone = topo.Zones[len(topo.Zones)-1]
			}
		}
		capStep := 0
		if maxStep > 0 {
			capStep = maxStep + 1
		}
		cards = append(cards, cardItem{
			id:           capCardID,
			step:         capStep,
			title:        "Capabilities",
			zone:         capZone,
			isCapCard:    true,
			capabilities: fg.Capabilities,
			status:       "confirmed",
		})
	}

	// Build edges (auto-chain terminal stage(s) -> capabilities card if user didn't wire it explicitly).
	edges := append([]FlowEdge(nil), fg.Edges...)
	if hasCapCard && len(fg.Stages) > 0 {
		alreadyLinked := false
		for _, e := range edges {
			if e.To == capCardID {
				alreadyLinked = true
				break
			}
		}
		if !alreadyLinked {
			edges = append(edges, FlowEdge{
				From:   fg.Stages[len(fg.Stages)-1].ID,
				To:     capCardID,
				Status: "confirmed",
			})
		}
	}
	if len(edges) == 0 && len(cards) > 1 {
		for i := 0; i < len(cards)-1; i++ {
			edges = append(edges, FlowEdge{From: cards[i].id, To: cards[i+1].id, Status: "confirmed"})
		}
	}

	// Compute topological DAG depths across all cards (including optional Capabilities card).
	cardAdj := make(map[string][]string, len(cards))
	cardInDeg := make(map[string]int, len(cards))
	cardExists := make(map[string]bool, len(cards))
	for _, c := range cards {
		cardExists[c.id] = true
	}
	for _, e := range edges {
		if cardExists[e.From] && cardExists[e.To] {
			cardAdj[e.From] = append(cardAdj[e.From], e.To)
			cardInDeg[e.To]++
		}
	}
	depthStages := make([]FlowStage, len(cards))
	for i, c := range cards {
		depthStages[i] = FlowStage{ID: c.id}
	}
	depthOf := computeFlowStageDepths(depthStages, cardAdj, cardInDeg)
	maxCardDepth := 0
	for _, d := range depthOf {
		if d > maxCardDepth {
			maxCardDepth = d
		}
	}

	hasHints := false
	maxHint := 0
	for _, c := range cards {
		if c.rowHint > 0 {
			hasHints = true
			if c.rowHint > maxHint {
				maxHint = c.rowHint
			}
		}
	}

	layoutNorm := strings.ToLower(strings.TrimSpace(fg.Layout))
	useSwimlanes := len(topo.Zones) >= 2 && len(topo.Zones) <= 4 && !hasHints
	useDAGColumns := !useSwimlanes && !hasHints && topo.HasBranching && maxCardDepth >= 1 && len(cards) <= 12 &&
		(maxCardDepth <= 4 || ((layoutNorm == "auto_branched" || layoutNorm == "branched" || layoutNorm == "main_chain_branch") && maxCardDepth <= 5))

	const (
		canvasW = 1920.0
		canvasH = 1080.0
	)
	type zoneBand struct {
		name string
		rect svgRect
	}
	var zoneBands []zoneBand
	rects := make(map[string]svgRect, len(cards))
	rowOf := make(map[string]int, len(cards))
	colOf := make(map[string]int, len(cards))
	var rows [][]int
	numRows := 1
	marginX := 64.0
	topY := 116.0
	gapY := 62.0
	bottomReserve := 52.0
	if strings.TrimSpace(fg.SummaryBar) != "" || strings.TrimSpace(fg.SourceNote) != "" {
		bottomReserve = 92.0
	}
	cardH := 220.0
	n := len(cards)

	if useSwimlanes {
		// Mode A: Horizontal Swimlane Bands grouped by Stage.Zone, ordered left-to-right by DAG depth.
		zoneList := append([]string(nil), topo.Zones...)
		hasUnzoned := false
		for _, c := range cards {
			if c.zone == "" {
				hasUnzoned = true
				break
			}
		}
		if hasUnzoned && len(zoneList) < 4 {
			zoneList = append(zoneList, "General")
		}
		zoneIdx := make(map[string]int, len(zoneList))
		for zi, zn := range zoneList {
			zoneIdx[zn] = zi
		}
		rows = make([][]int, len(zoneList))
		for idx, c := range cards {
			zn := c.zone
			if zn == "" {
				if hasUnzoned && len(zoneList) > len(topo.Zones) {
					zn = "General"
				} else {
					zn = zoneList[0]
				}
			}
			zi := zoneIdx[zn]
			rows[zi] = append(rows[zi], idx)
		}
		for zi := range rows {
			sort.SliceStable(rows[zi], func(a, b int) bool {
				da, db := depthOf[cards[rows[zi][a]].id], depthOf[cards[rows[zi][b]].id]
				if da != db {
					return da < db
				}
				return rows[zi][a] < rows[zi][b]
			})
			for ci, cardIdx := range rows[zi] {
				rowOf[cards[cardIdx].id] = zi
				colOf[cards[cardIdx].id] = ci
			}
		}
		numRows = max(len(rows), 1)
		laneGap := 22.0
		availH := canvasH - topY - bottomReserve
		laneH := (availH - float64(numRows-1)*laneGap) / float64(numRows)
		laneHeaderW := 184.0
		laneInnerPadX := 22.0
		laneInnerPadY := 16.0
		cardH = math.Max(136.0, math.Min(230.0, laneH-2*laneInnerPadY))
		gapY = laneGap + (laneH - cardH)
		laneLeft := marginX
		laneW := canvasW - 2*marginX
		contentLeft := laneLeft + laneHeaderW + laneInnerPadX
		contentW := laneLeft + laneW - laneInnerPadX - contentLeft

		for zi, rw := range rows {
			ly := topY + float64(zi)*(laneH+laneGap)
			zoneBands = append(zoneBands, zoneBand{
				name: zoneList[zi],
				rect: svgRect{x: laneLeft, y: ly, w: laneW, h: laneH},
			})
			cnt := len(rw)
			if cnt == 0 {
				continue
			}
			gx := 56.0
			if cnt <= 3 {
				// Leave enough room for two lines of readable connector text.
				gx = 122.0
			}
			usableW := contentW - float64(cnt-1)*gx
			cardW := math.Min(usableW/float64(cnt), 460.0)
			if cnt == 1 {
				cardW = math.Min(usableW, 560.0)
			}
			// Position cards inside the lane proportionally to their DAG depth when sparse,
			// reserving space for all remaining cards to the right so cards NEVER overlap.
			cy := ly + (laneH-cardH)/2
			if maxCardDepth > 0 && cnt < maxCardDepth+1 && cnt <= 3 {
				slotW := (contentW - cardW) / float64(maxCardDepth)
				prevRight := contentLeft - gx
				for i, cardIdx := range rw {
					cid := cards[cardIdx].id
					d := depthOf[cid]
					minX := contentLeft
					if i > 0 {
						minX = prevRight + gx
					}
					rem := cnt - i
					maxX := contentLeft + contentW - float64(rem)*cardW - float64(rem-1)*gx
					if maxX < minX {
						maxX = minX
					}
					x := contentLeft + float64(d)*slotW
					if x < minX {
						x = minX
					}
					if x > maxX {
						x = maxX
					}
					rects[cid] = svgRect{x: x, y: cy, w: cardW, h: cardH}
					prevRight = x + cardW
				}
			} else {
				curX := contentLeft
				wEach := usableW / float64(cnt)
				for _, cardIdx := range rw {
					cid := cards[cardIdx].id
					rects[cid] = svgRect{x: curX, y: cy, w: wEach, h: cardH}
					curX += wEach + gx
				}
			}
		}
	} else if useDAGColumns {
		// Mode B: True Branched DAG Column Layout (left-to-right columns by topological depth;
		// parallel fork branches stacked vertically within each column, converging into join nodes).
		numCols := maxCardDepth + 1
		cols := make([][]int, numCols)
		for idx, c := range cards {
			d := depthOf[c.id]
			if d < 0 {
				d = 0
			}
			if d >= numCols {
				d = numCols - 1
			}
			cols[d] = append(cols[d], idx)
		}
		maxColCards := 1
		for _, cl := range cols {
			if len(cl) > maxColCards {
				maxColCards = len(cl)
			}
		}
		colGapX := 92.0
		if numCols >= 5 {
			colGapX = 68.0
		}
		availW := canvasW - 2*marginX
		availH := canvasH - topY - bottomReserve
		colW := (availW - float64(numCols-1)*colGapX) / float64(numCols)
		gapY = 38.0
		if maxColCards >= 4 {
			gapY = 24.0
		}
		cardH = (availH - float64(maxColCards-1)*gapY) / float64(maxColCards)
		if cardH > 248 {
			cardH = 248
		}
		if cardH < 138 {
			cardH = 138
		}
		numRows = maxColCards
		for cIdx, cl := range cols {
			colX := marginX + float64(cIdx)*(colW+colGapX)
			colTotalH := float64(len(cl))*cardH + float64(max(len(cl)-1, 0))*gapY
			colStartY := topY + (availH-colTotalH)/2
			if colStartY < topY {
				colStartY = topY
			}
			for rIdx, cardIdx := range cl {
				cid := cards[cardIdx].id
				rowOf[cid] = rIdx
				colOf[cid] = cIdx
				rects[cid] = svgRect{
					x: colX,
					y: colStartY + float64(rIdx)*(cardH+gapY),
					w: colW,
					h: cardH,
				}
			}
		}
	} else {
		// Mode C: Classic Compact Multi-Row Grid (linear graphs, explicit Row hints, or deep >5-hop chains).
		if n > 0 {
			if hasHints && maxHint <= 4 {
				rows = make([][]int, maxHint)
				for idx, c := range cards {
					r := c.rowHint - 1
					if r < 0 || r >= maxHint {
						r = maxHint - 1
					}
					rows[r] = append(rows[r], idx)
				}
				compact := make([][]int, 0, len(rows))
				for _, rw := range rows {
					if len(rw) > 0 {
						compact = append(compact, rw)
					}
				}
				rows = compact
			} else {
				var rowSizes []int
				switch {
				case n <= 3:
					rowSizes = []int{n}
				case n == 4:
					rowSizes = []int{2, 2}
				case n == 5:
					rowSizes = []int{3, 2}
				case n == 6:
					rowSizes = []int{3, 3}
				case n == 7:
					rowSizes = []int{2, 3, 2}
				case n == 8:
					rowSizes = []int{2, 2, 2, 2}
				case n <= 12:
					r1 := (n + 2) / 3
					r2 := (n - r1 + 1) / 2
					r3 := n - r1 - r2
					rowSizes = []int{r1, r2, r3}
				default:
					r1 := (n + 3) / 4
					rem := n - r1
					r2 := (rem + 2) / 3
					rem -= r2
					r3 := (rem + 1) / 2
					r4 := rem - r3
					rowSizes = []int{r1, r2, r3, r4}
				}
				pos := 0
				for _, sz := range rowSizes {
					if sz <= 0 || pos >= n {
						continue
					}
					end := min(pos+sz, n)
					rw := make([]int, 0, end-pos)
					for k := pos; k < end; k++ {
						rw = append(rw, k)
					}
					rows = append(rows, rw)
					pos = end
				}
			}
		}

		for rIdx, rw := range rows {
			for cIdx, cardIdx := range rw {
				cid := cards[cardIdx].id
				rowOf[cid] = rIdx
				colOf[cid] = cIdx
			}
		}

		numRows = max(len(rows), 1)
		rowHasLabeledAdj := make([]bool, numRows)
		rowHasLongAdjLabel := make([]bool, numRows)
		bottomRowHasBypass := false
		topRowHasBypass := false
		hasMultiRowJump := false
		for _, e := range edges {
			rFrom, ok1 := rowOf[e.From]
			rTo, ok2 := rowOf[e.To]
			if !ok1 || !ok2 {
				continue
			}
			cFrom, cTo := colOf[e.From], colOf[e.To]
			if rFrom == rTo {
				dc := cTo - cFrom
				if dc < 0 {
					dc = -dc
				}
				if dc == 1 && strings.TrimSpace(e.Label) != "" {
					rowHasLabeledAdj[rFrom] = true
					if len([]rune(strings.TrimSpace(e.Label))) > 10 {
						rowHasLongAdjLabel[rFrom] = true
					}
				} else if dc > 1 {
					if rFrom == numRows-1 {
						bottomRowHasBypass = true
					} else if rFrom == 0 {
						topRowHasBypass = true
					}
				}
			} else if rTo-rFrom > 1 || rFrom-rTo > 1 {
				hasMultiRowJump = true
			}
		}

		if hasMultiRowJump {
			marginX = 82.0
		}
		if topRowHasBypass {
			topY = 148.0
		}
		if numRows >= 4 {
			gapY = 50.0
		}
		if bottomRowHasBypass {
			bottomReserve += 46.0
		}

		availW := canvasW - 2*marginX
		availH := canvasH - topY - bottomReserve
		cardH = (availH - float64(numRows-1)*gapY) / float64(numRows)
		if cardH > 260 {
			cardH = 260
		}
		if cardH < 152 {
			cardH = 152
		}
		totalGridH := float64(numRows)*cardH + float64(numRows-1)*gapY
		startY := topY + (availH-totalGridH)/2
		if startY < topY {
			startY = topY
		}

		for rIdx, rw := range rows {
			cnt := len(rw)
			y := startY + float64(rIdx)*(cardH+gapY)

			gx := 64.0
			switch {
			case cnt <= 2:
				gx = 84.0
				if rowHasLabeledAdj[rIdx] {
					gx = 112.0
				}
			case cnt == 3:
				gx = 68.0
				if rowHasLongAdjLabel[rIdx] {
					gx = 104.0
				} else if rowHasLabeledAdj[rIdx] {
					gx = 82.0
				}
			default:
				gx = 56.0
				if rowHasLongAdjLabel[rIdx] {
					gx = 92.0
				} else if rowHasLabeledAdj[rIdx] {
					gx = 76.0
				}
			}

			weights := make([]float64, cnt)
			totalWeight := 0.0
			for cIdx, cardIdx := range rw {
				w := 1.0
				if cards[cardIdx].isCapCard && cnt == 2 {
					w = 1.25
				} else if len(cards[cardIdx].details) >= 3 && cnt == 2 {
					w = 1.15
				}
				weights[cIdx] = w
				totalWeight += w
			}
			usableRowW := availW - float64(cnt-1)*gx
			curX := marginX
			for cIdx, cardIdx := range rw {
				w := usableRowW * (weights[cIdx] / totalWeight)
				cid := cards[cardIdx].id
				rects[cid] = svgRect{x: curX, y: y, w: w, h: cardH}
				curX += w + gx
			}
		}
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	renderVer := FlowSVGRenderVersion
	if opts.HideEvidenceBadges {
		renderVer = FlowSVGClientRenderVersion
	}
	fmt.Fprintf(&b, "<!-- %s -->\n", renderVer)
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1920 1080" width="1920" height="1080">`+"\n")
	b.WriteString(`<defs>
  <style>
    .title { font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-weight: 700; font-size: 42px; fill: #202124; }
    .card-title { font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-weight: 700; font-size: 25px; fill: #202124; }
    .card-title-sm { font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-weight: 700; font-size: 20.5px; fill: #202124; }
    .step-num { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 19px; fill: #FFFFFF; }
    .step-num-sm { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 17px; fill: #FFFFFF; }
    .art-label { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 18.5px; fill: #202124; }
    .art-label-sm { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 16.5px; fill: #202124; }
    .body-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 500; font-size: 18px; fill: #202124; }
    .body-txt-sm { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 500; font-size: 16px; fill: #202124; }
    .mono-txt { font-family: "Consolas", "Cascadia Mono", "Courier New", monospace; font-weight: 600; font-size: 15.5px; fill: #202124; }
    .mono-txt-sm { font-family: "Consolas", "Cascadia Mono", "Courier New", monospace; font-weight: 600; font-size: 14px; fill: #202124; }
    .edge-lbl { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 600; fill: #202124; }
    .cap-lbl { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 600; font-size: 15.5px; fill: #202124; }
    .pill-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 19px; fill: #202124; }
    .note-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 500; font-size: 14px; fill: #5F6670; }
    .zone-lbl { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 15px; fill: #1F5E43; letter-spacing: 0.4px; }
    .substep-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 600; font-size: 13.5px; fill: #202124; }
    .ref-badge { font-family: "Consolas", "Cascadia Mono", monospace; font-weight: 600; font-size: 11.5px; fill: #1F5E43; }
  </style>
  <marker id="arrow-mint" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
    <path d="M 1 1.5 L 10.5 6 L 1 10.5 z" fill="#36C583"/>
  </marker>
  <marker id="arrow-blue" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
    <path d="M 1 1.5 L 10.5 6 L 1 10.5 z" fill="#2F96CF"/>
  </marker>
  <marker id="arrow-red" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
    <path d="M 1 1.5 L 10.5 6 L 1 10.5 z" fill="#E33325"/>
  </marker>
`)
	// Emit strict per-card interior clip paths so no text can ever visually spill outside a card frame.
	for i, c := range cards {
		if rc, ok := rects[c.id]; ok {
			fmt.Fprintf(&b, `  <clipPath id="card-clip-%d"><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="22"/></clipPath>`+"\n",
				i, rc.x+2, rc.y+2, rc.w-4, rc.h-4)
		}
	}
	b.WriteString("</defs>\n")

	// 1. Clean white/off-white canvas
	fmt.Fprintf(&b, `<rect x="0" y="0" width="1920" height="1080" fill="%s"/>`+"\n", flowColorCanvas)

	// 2. Title header with red vertical accent bar
	hasInferred := false
	for _, e := range edges {
		if strings.EqualFold(strings.TrimSpace(e.Status), "inferred") {
			hasInferred = true
			break
		}
	}
	titleMaxW := 1770.0
	if hasInferred {
		titleMaxW = 1480.0
	}
	fmt.Fprintf(&b, `<rect x="56" y="38" width="10" height="44" rx="3" fill="%s"/>`+"\n", flowColorAccent)
	fmt.Fprintf(&b, `<text x="80" y="75" class="title">%s</text>`+"\n", xmlEsc(truncToWidth(title, titleMaxW, 42, true, false)))

	// 3. Legend if any inferred dashed edge exists
	if hasInferred {
		b.WriteString(`<g transform="translate(1590, 50)">`)
		fmt.Fprintf(&b, `<line x1="0" y1="10" x2="42" y2="10" stroke="%s" stroke-width="3" stroke-dasharray="7 5" marker-end="url(#arrow-mint)"/>`, flowColorArrow)
		b.WriteString(`<text x="54" y="15" class="note-txt">Inferred / Conditional Link</text></g>` + "\n")
	}

	// 3b. Horizontal swimlane bands when rendering a multi-zone Report Flow
	if len(zoneBands) > 0 {
		for zi, zb := range zoneBands {
			bandFill := "#FFFFFF"
			if zi%2 == 1 {
				bandFill = "#F1F8F4"
			}
			fmt.Fprintf(&b, `<g data-zone="%s">`+"\n", xmlEsc(zb.name))
			fmt.Fprintf(&b, `  <rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="20" fill="%s" stroke="#CBEAD8" stroke-width="1.8"/>`+"\n",
				zb.rect.x, zb.rect.y, zb.rect.w, zb.rect.h, bandFill)
			fmt.Fprintf(&b, `  <rect x="%.1f" y="%.1f" width="176" height="%.1f" rx="18" fill="%s"/>`+"\n",
				zb.rect.x+6, zb.rect.y+6, zb.rect.h-12, flowColorPale)
			zLines := wrapTextToLines(strings.ToUpper(zb.name), 152, 15.0, true, false, 3)
			zStartY := zb.rect.y + zb.rect.h/2 - float64(len(zLines)-1)*10.5 + 5
			for li, zl := range zLines {
				fmt.Fprintf(&b, `  <text x="%.1f" y="%.1f" text-anchor="middle" class="zone-lbl">%s</text>`+"\n",
					zb.rect.x+94, zStartY+float64(li)*21.0, xmlEsc(zl))
			}
			b.WriteString("</g>\n")
		}
	}

	// 4. Draw cards (use one unified typographic density across the diagram for visual consistency)
	minCardW := canvasW
	for _, rc := range rects {
		if rc.w < minCardW {
			minCardW = rc.w
		}
	}
	diagramCompact := minCardW < 430 || cardH < 195

	allCardRects := make([]svgRect, 0, len(cards))
	for i, c := range cards {
		rc, ok := rects[c.id]
		if !ok {
			continue
		}
		allCardRects = append(allCardRects, rc)
		strokeDash := ""
		if strings.EqualFold(strings.TrimSpace(c.status), "inferred") {
			strokeDash = ` stroke-dasharray="9 6"`
		}
		fmt.Fprintf(&b, `<g data-stage-id="%s" data-col="%d" data-row="%d" data-zone="%s">`+"\n",
			xmlEsc(c.id), colOf[c.id], rowOf[c.id], xmlEsc(c.zone))
		fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="22" fill="%s" stroke="%s" stroke-width="2.6"%s/>`+"\n",
			rc.x, rc.y, rc.w, rc.h, flowColorCard, flowColorFrame, strokeDash)

		fmt.Fprintf(&b, `<g clip-path="url(#card-clip-%d)">`+"\n", i)

		compact := diagramCompact
		titleClass := "card-title"
		titleFS := 25.0
		titleLineH := 28.0
		stepR := 19.0
		stepClass := "step-num"
		if compact {
			titleClass = "card-title-sm"
			titleFS = 20.5
			titleLineH = 24.0
			stepR = 16.0
			stepClass = "step-num-sm"
		}

		// Header: optional black circle step marker + bold wrapped title (strictly within rc.w)
		padLeft := 22.0
		padRight := 16.0
		titleX := rc.x + padLeft
		headerTop := rc.y + 16.0
		if c.step > 0 {
			cx := rc.x + padLeft + stepR
			cy := headerTop + stepR
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="%.1f" fill="%s"/>`+"\n", cx, cy, stepR, flowColorText)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="%s">%d</text>`+"\n", cx, cy+stepR*0.36, stepClass, c.step)
			titleX = cx + stepR + 12.0
		}
		titleMaxW := rc.x + rc.w - padRight - titleX
		maxTitleLines := 2
		if rc.h < 175 {
			maxTitleLines = 1
		}
		titleLines := wrapTextToLines(c.title, titleMaxW, titleFS, true, false, maxTitleLines)
		titleBaseY := headerTop + stepR + titleFS*0.34
		if len(titleLines) == 2 {
			titleBaseY = headerTop + titleFS*0.92
		}
		for li, tl := range titleLines {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="%s">%s</text>`+"\n",
				titleX, titleBaseY+float64(li)*titleLineH, titleClass, xmlEsc(tl))
		}
		headerBottom := math.Max(headerTop+2*stepR, titleBaseY+float64(max(len(titleLines)-1, 0))*titleLineH+6)

		if c.isCapCard {
			renderCapabilitiesStrip(&b, rc, headerBottom+10, c.capabilities)
			b.WriteString("</g>\n</g>\n")
			continue
		}

		// Card body: Left crisp vector icon + Right structured rows strictly inside rc.w & rc.h
		bodyTop := headerBottom + 10
		bodyBottom := rc.y + rc.h - 14
		if len(c.evidenceRefs) > 0 {
			bodyBottom = rc.y + rc.h - 40
		}
		bodyH := math.Max(bodyBottom-bodyTop, 40)

		iconScale := 0.94
		iconX := rc.x + 26
		contentX := rc.x + 116
		if compact || rc.w < 460 {
			iconScale = 0.66
			iconX = rc.x + 18
			contentX = rc.x + 78
		}
		iconDrawH := 74.0 * iconScale
		iconY := bodyTop + (bodyH-iconDrawH)/2
		if iconY < bodyTop {
			iconY = bodyTop
		}
		renderStageIconScaled(&b, c.icon, iconX, iconY, iconScale)

		contentMaxW := rc.x + rc.w - 16 - contentX
		if contentMaxW < 100 {
			contentMaxW = 100
		}

		artClass, artFS, artStepY := "art-label", 18.5, 26.0
		monoClass, monoFS, pillH, pillStepY := "mono-txt", 15.5, 28.0, 34.0
		bodyClass, bodyFS, bodyStepY := "body-txt", 18.0, 26.0
		if compact {
			artClass, artFS, artStepY = "art-label-sm", 16.5, 23.0
			monoClass, monoFS, pillH, pillStepY = "mono-txt-sm", 14.0, 24.0, 29.0
			bodyClass, bodyFS, bodyStepY = "body-txt-sm", 16.0, 22.5
		}

		// Center short stacks next to the icon, leaving long stacks the full body.
		maxDetails := 3
		if rc.h < 185 {
			maxDetails = 2
		}
		hasAction := strings.TrimSpace(c.action) != "" || strings.TrimSpace(c.technique) != ""
		stackH := 0.0
		if len(c.artifacts) > 0 {
			stackH += artStepY
		}
		if hasAction {
			stackH += pillStepY
		}
		if len(c.substeps) > 0 {
			stackH += bodyStepY
		}
		for _, det := range c.details[:min(maxDetails, len(c.details))] {
			stackH += float64(len(wrapTextToLines(det, contentMaxW-20, bodyFS, false, false, 6))) * bodyStepY
		}
		curY := bodyTop + artFS + math.Max(0, (bodyH-stackH)/2)
		if len(c.artifacts) > 0 && curY <= bodyBottom {
			artLine := strings.Join(c.artifacts, "  ·  ")
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="%s">%s</text>`+"\n",
				contentX, curY, artClass, xmlEsc(truncToWidth(artLine, contentMaxW, artFS, true, false)))
			curY += artStepY
		}
		if hasAction && curY <= bodyBottom {
			line := strings.TrimSpace(c.action)
			if strings.TrimSpace(c.technique) != "" {
				if line != "" {
					line += " — " + strings.TrimSpace(c.technique)
				} else {
					line = strings.TrimSpace(c.technique)
				}
			}
			tagText := truncToWidth(line, contentMaxW-16, monoFS, true, true)
			tagW := math.Min(estimateTextWidth(tagText, monoFS, true, true)+18, contentMaxW)
			rectY := curY - pillH*0.72
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="7" fill="%s"/>`+"\n",
				contentX-4, rectY, tagW, pillH, flowColorPale)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="%s">%s</text>`+"\n",
				contentX+5, curY, monoClass, xmlEsc(tagText))
			curY += pillStepY
		}
		// Spend spare height on wrapping, keeping room for later rows and the footer.
		detailEnd := bodyBottom
		if len(c.substeps) > 0 {
			detailEnd -= bodyStepY
		}
		for di, det := range c.details {
			if di >= maxDetails || curY > bodyBottom {
				break
			}
			if strings.TrimSpace(det) == "" {
				continue
			}
			// Tiny red checkmark accent matching lxbase_flow_reference.png
			fmt.Fprintf(&b, `<path d="M %.1f %.1f l 4 4 l 8 -9" fill="none" stroke="%s" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>`+"\n",
				contentX, curY-5.5, flowColorAccent)
			later := min(len(c.details), maxDetails) - di - 1
			lines := max(1, 1+int(math.Floor((detailEnd-curY)/bodyStepY))-later)
			for _, line := range wrapTextToLines(det, contentMaxW-20, bodyFS, false, false, lines) {
				fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="%s">%s</text>`+"\n",
					contentX+19, curY, bodyClass, xmlEsc(line))
				curY += bodyStepY
			}
		}

		// Optional inline mini-step chain inside card (Substeps: a -> b -> c)
		if len(c.substeps) > 0 && curY <= bodyBottom {
			chainText := strings.Join(c.substeps, "  ->  ")
			subTxt := truncToWidth(chainText, contentMaxW-16, 13.5, true, false)
			subW := math.Min(estimateTextWidth(subTxt, 13.5, true, false)+18, contentMaxW)
			subH := 23.0
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="6" fill="%s" stroke="#CBEAD8" stroke-width="1.2"/>`+"\n",
				contentX-4, curY-16, subW, subH, flowColorPale)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="substep-txt">%s</text>`+"\n",
				contentX+5, curY-1, xmlEsc(subTxt))
		}

		// Optional evidence-reference provenance badge pinned cleanly at bottom-right inside clipPath.
		if len(c.evidenceRefs) > 0 {
			badgeTxt := strings.Join(c.evidenceRefs, ", ")
			if len(c.evidenceRefs) > 2 || len(badgeTxt) > 24 {
				badgeTxt = fmt.Sprintf("%s +%d", c.evidenceRefs[0], len(c.evidenceRefs)-1)
			}
			badgeTxt = truncToWidth(badgeTxt, math.Min(rc.w*0.46, 180), 11.5, true, true)
			bw := estimateTextWidth(badgeTxt, 11.5, true, true) + 14
			bh := 20.0
			bx := rc.x + rc.w - bw - 14
			by := rc.y + rc.h - bh - 10
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="6" fill="%s" stroke="#9DD9B8" stroke-width="1.1"/>`+"\n",
				bx, by, bw, bh, flowColorPale)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="ref-badge">%s</text>`+"\n",
				bx+bw/2, by+14, xmlEsc(badgeTxt))
		}

		b.WriteString("</g>\n</g>\n")
	}

	// 5. Draw directional mint arrows between stages with obstacle-aware routing and collision-free labels.
	type edgeLabelSpec struct {
		lines      []string
		fontSize   float64
		className  string
		x, y       float64
		minX, maxX float64
		pillW      float64
		pillH      float64
		strictGap  bool
	}
	var pendingLabels []edgeLabelSpec

	// Group downward inter-row edges by channel and by source card to spread anchors & lane heights cleanly.
	interRowChannelEdges := map[int][]int{}
	downFromSrc := map[string][]int{}
	downToDst := map[string][]int{}
	sameRowBypassByRow := map[int][]int{}
	for idx, e := range edges {
		rFrom, ok1 := rowOf[e.From]
		rTo, ok2 := rowOf[e.To]
		if !ok1 || !ok2 {
			continue
		}
		cFrom, cTo := colOf[e.From], colOf[e.To]
		if rFrom == rTo {
			dc := cTo - cFrom
			if dc < 0 {
				dc = -dc
			}
			if dc > 1 {
				sameRowBypassByRow[rFrom] = append(sameRowBypassByRow[rFrom], idx)
			}
		} else if rTo > rFrom {
			interRowChannelEdges[rFrom] = append(interRowChannelEdges[rFrom], idx)
			downFromSrc[e.From] = append(downFromSrc[e.From], idx)
			downToDst[e.To] = append(downToDst[e.To], idx)
		}
	}
	// Sort fan-out edges per source left-to-right by destination X so lines never needlessly cross.
	for k, list := range downFromSrc {
		sort.SliceStable(list, func(a, b int) bool {
			da := rects[edges[list[a]].To]
			db := rects[edges[list[b]].To]
			return (da.x + da.w/2) < (db.x + db.w/2)
		})
		downFromSrc[k] = list
	}
	for k, list := range downToDst {
		sort.SliceStable(list, func(a, b int) bool {
			sa := rects[edges[list[a]].From]
			sb := rects[edges[list[b]].From]
			return (sa.x + sa.w/2) < (sb.x + sb.w/2)
		})
		downToDst[k] = list
	}

	indexIn := func(list []int, target int) int {
		for i, v := range list {
			if v == target {
				return i
			}
		}
		return 0
	}
	anchorOffset := func(idx, total int, span float64) float64 {
		if total <= 1 {
			return 0
		}
		frac := float64(idx)/float64(total-1) - 0.5
		return frac * span
	}

	// Helper to check if a vertical line at x between yTop..yBot pierces any card.
	verticalPiercesAnyCard := func(x, yTop, yBot float64, ignoreA, ignoreB string) bool {
		if yTop > yBot {
			yTop, yBot = yBot, yTop
		}
		for cid, rc := range rects {
			if cid == ignoreA || cid == ignoreB {
				continue
			}
			if x > rc.x-6 && x < rc.x+rc.w+6 && yBot > rc.y+4 && yTop < rc.y+rc.h-4 {
				return true
			}
		}
		return false
	}

	// Track fan-out / fan-in edges per column gap in Branched DAG mode so parallel elbows stagger cleanly.
	dagColGapEdges := map[int][]int{}
	if useDAGColumns {
		for idx, e := range edges {
			cFrom, ok1 := colOf[e.From]
			cTo, ok2 := colOf[e.To]
			if ok1 && ok2 && cTo == cFrom+1 {
				dagColGapEdges[cFrom] = append(dagColGapEdges[cFrom], idx)
			}
		}
	}

	for idx, e := range edges {
		src, ok1 := rects[e.From]
		dst, ok2 := rects[e.To]
		if !ok1 || !ok2 {
			continue
		}
		dash := ""
		strokeColor := flowColorArrow
		arrowMarker := "url(#arrow-mint)"
		if strings.EqualFold(strings.TrimSpace(e.Status), "inferred") {
			dash = ` stroke-dasharray="8 6"`
		}
		if strings.EqualFold(strings.TrimSpace(e.Kind), "decoy") {
			strokeColor = flowColorAccent
			arrowMarker = "url(#arrow-red)"
		} else if strings.EqualFold(strings.TrimSpace(e.Kind), "ipc") && dash != "" {
			strokeColor = flowColorBlue
			arrowMarker = "url(#arrow-blue)"
		}
		rFrom, rTo := rowOf[e.From], rowOf[e.To]
		cFrom, cTo := colOf[e.From], colOf[e.To]
		lbl := strings.TrimSpace(e.Label)

		var pts [][2]float64
		var lblSpec *edgeLabelSpec

		if useDAGColumns && cTo == cFrom+1 {
			// Branched DAG left-to-right orthogonal elbow (straight when aligned, crisp fork/join step when branching).
			x1 := src.x + src.w + 2
			y1 := src.y + src.h/2
			x2 := dst.x - 4
			y2 := dst.y + dst.h/2
			if math.Abs(y1-y2) < 8 {
				pts = [][2]float64{{x1, y1}, {x2, y2}}
			} else {
				gapEdges := dagColGapEdges[cFrom]
				gIdx := indexIn(gapEdges, idx)
				shift := anchorOffset(gIdx, len(gapEdges), math.Min((x2-x1)*0.42, 26))
				midX := (x1+x2)/2 + shift
				pts = [][2]float64{{x1, y1}, {midX, y1}, {midX, y2}, {x2, y2}}
			}
			if lbl != "" {
				gapSpan := math.Max(math.Abs(x2-x1)-8, 64)
				fs, cls := 12.5, "edge-lbl"
				txt := truncToWidth(lbl, math.Min(gapSpan+54, 175), fs, true, false)
				pillW := estimateTextWidth(txt, fs, true, false) + 14
				pillH := fs + 9
				lx := (x1 + x2) / 2
				ly := y2 - 14
				if math.Abs(y1-y2) < 8 {
					ly = y1 - pillH/2 - 7
				}
				lblSpec = &edgeLabelSpec{
					lines:     []string{txt},
					fontSize:  fs,
					className: cls,
					x:         lx,
					y:         ly,
					minX:      marginX + pillW/2,
					maxX:      canvasW - marginX - pillW/2,
					pillW:     pillW,
					pillH:     pillH,
				}
			}
		} else if useDAGColumns && cTo > cFrom+1 {
			// Forward multi-column skip in Branched DAG: route cleanly via top/bottom outer corridor.
			x1 := src.x + src.w*0.65
			x2 := dst.x + dst.w*0.35
			routeTop := (src.y + dst.y) < canvasH
			var y1, y2, busY float64
			if routeTop {
				y1 = src.y - 2
				y2 = dst.y - 4
				busY = topY - 18
			} else {
				y1 = src.y + src.h + 2
				y2 = dst.y + dst.h + 4
				busY = canvasH - bottomReserve + 18
			}
			pts = [][2]float64{{x1, y1}, {x1, busY}, {x2, busY}, {x2, y2}}
			if lbl != "" {
				fs, cls := 13.0, "edge-lbl"
				txt := truncToWidth(lbl, 220, fs, true, false)
				pillW := estimateTextWidth(txt, fs, true, false) + 16
				pillH := fs + 10
				lblSpec = &edgeLabelSpec{
					lines: []string{txt}, fontSize: fs, className: cls,
					x: (x1 + x2) / 2, y: busY, minX: marginX + pillW/2, maxX: canvasW - marginX - pillW/2,
					pillW: pillW, pillH: pillH,
				}
			}
		} else if rFrom == rTo && (cTo == cFrom+1 || cFrom == cTo+1) {
			// Adjacent same-row card-to-card horizontal arrow.
			var x1, x2 float64
			if cTo > cFrom {
				x1 = src.x + src.w + 2
				x2 = dst.x - 4
			} else {
				x1 = src.x - 2
				x2 = dst.x + dst.w + 4
			}
			y := src.y + src.h/2
			pts = [][2]float64{{x1, y}, {x2, y}}

			if lbl != "" {
				gapSpan := math.Abs(x2 - x1)
				availW := math.Max(gapSpan-6, 40)
				fs, cls := 15.0, "edge-lbl"
				var lines []string
				if estimateTextWidth(lbl, fs, true, false)+10 <= availW {
					lines = []string{lbl}
				} else {
					if availW < 85 {
						fs = 13
					}
					lines = wrapTextToLines(lbl, availW-10, fs, true, false, 2)
				}
				maxLW := 0.0
				for _, ln := range lines {
					if lw := estimateTextWidth(ln, fs, true, false); lw > maxLW {
						maxLW = lw
					}
				}
				pillW := math.Min(maxLW+10, availW)
				pillH := float64(len(lines))*(fs+3) + 6
				midX := (x1 + x2) / 2
				lblSpec = &edgeLabelSpec{
					lines:     lines,
					fontSize:  fs,
					className: cls,
					x:         midX,
					y:         y - pillH/2 - 7,
					minX:      math.Min(x1, x2) + pillW/2 + 2,
					maxX:      math.Max(x1, x2) - pillW/2 - 2,
					pillW:     pillW,
					pillH:     pillH,
					strictGap: true,
				}
			}
		} else if rFrom == rTo && math.Abs(float64(cTo-cFrom)) > 1 {
			// Non-adjacent same-row bypass edge: route cleanly AROUND intermediate cards via U-channel.
			bList := sameRowBypassByRow[rFrom]
			bIdx := indexIn(bList, idx)
			routeBelow := rFrom == numRows-1 || rFrom > 0
			x1 := src.x + src.w/2
			x2 := dst.x + dst.w/2
			if cTo > cFrom {
				x1 = src.x + src.w*0.68
				x2 = dst.x + dst.w*0.32
			} else {
				x1 = src.x + src.w*0.32
				x2 = dst.x + dst.w*0.68
			}
			var y1, y2, busY float64
			if routeBelow {
				y1 = src.y + src.h + 2
				y2 = dst.y + dst.h + 4
				busY = src.y + src.h + 24 + float64(bIdx)*22
			} else {
				y1 = src.y - 2
				y2 = dst.y - 4
				busY = src.y - 24 - float64(bIdx)*22
			}
			pts = [][2]float64{{x1, y1}, {x1, busY}, {x2, busY}, {x2, y2}}
			if lbl != "" {
				span := math.Max(math.Abs(x2-x1)-32, 140)
				fs, cls := 13.5, "edge-lbl"
				txt := truncToWidth(lbl, span-14, fs, true, false)
				pillW := estimateTextWidth(txt, fs, true, false) + 16
				pillH := fs + 10
				lblSpec = &edgeLabelSpec{
					lines:     []string{txt},
					fontSize:  fs,
					className: cls,
					x:         (x1 + x2) / 2,
					y:         busY,
					minX:      math.Min(x1, x2) + pillW/2 + 12,
					maxX:      math.Max(x1, x2) - pillW/2 - 12,
					pillW:     pillW,
					pillH:     pillH,
				}
			}
		} else if rTo > rFrom {
			// Downward inter-row edge.
			srcList := downFromSrc[e.From]
			dstList := downToDst[e.To]
			x1 := src.x + src.w/2 + anchorOffset(indexIn(srcList, idx), len(srcList), math.Min(src.w*0.36, 120))
			x2 := dst.x + dst.w/2 + anchorOffset(indexIn(dstList, idx), len(dstList), math.Min(dst.w*0.36, 120))
			y1 := src.y + src.h + 2
			y2 := dst.y - 4

			chList := interRowChannelEdges[rFrom]
			chPos := indexIn(chList, idx)
			chLaneShift := 0.0
			if len(chList) > 1 {
				chLaneShift = (float64(chPos)/float64(len(chList)-1) - 0.5) * math.Min(gapY*0.38, 22)
			}
			midY := src.y + src.h + gapY/2 + chLaneShift

			if rTo-rFrom > 1 && verticalPiercesAnyCard(x2, midY, y2, e.From, e.To) {
				// Multi-row jump avoiding intermediate row cards via nearest outer vertical margin.
				sideX := marginX * 0.48
				if (x1+x2)/2 > canvasW/2 {
					sideX = canvasW - marginX*0.48
				}
				dstGapY := dst.y - gapY/2
				pts = [][2]float64{{x1, y1}, {x1, midY}, {sideX, midY}, {sideX, dstGapY}, {x2, dstGapY}, {x2, y2}}
			} else {
				pts = [][2]float64{{x1, y1}, {x1, midY}, {x2, midY}, {x2, y2}}
			}

			if lbl != "" {
				segMinX, segMaxX := math.Min(x1, x2), math.Max(x1, x2)
				segSpan := segMaxX - segMinX
				fs, cls := 15.0, "edge-lbl"
				maxLblW := math.Max(math.Min(segSpan-24, 340), 180)
				txt := truncToWidth(lbl, maxLblW-14, fs, true, false)
				pillW := estimateTextWidth(txt, fs, true, false) + 16
				pillH := fs + 10
				prefX := (x1 + x2) / 2
				// Bias slightly toward destination when multiple edges share the same source.
				if len(srcList) > 1 {
					prefX = x1*0.35 + x2*0.65
				}
				loX := math.Max(marginX+pillW/2, segMinX+pillW/2+8)
				hiX := math.Min(canvasW-marginX-pillW/2, segMaxX-pillW/2-8)
				if loX > hiX {
					loX, hiX = prefX, prefX
				}
				lblSpec = &edgeLabelSpec{
					lines:     []string{txt},
					fontSize:  fs,
					className: cls,
					x:         math.Max(loX, math.Min(hiX, prefX)),
					y:         midY,
					minX:      loX,
					maxX:      hiX,
					pillW:     pillW,
					pillH:     pillH,
				}
			}
		} else {
			// Upward / backtrack edge routed via clean outer margin corridor so it never pierces cards.
			x1 := src.x + src.w/2
			y1 := src.y - 2
			x2 := dst.x + dst.w/2
			y2 := dst.y + dst.h + 4
			if rFrom-rTo == 1 && !verticalPiercesAnyCard(x2, y1-gapY/2, y2, e.From, e.To) {
				midY := (y1 + y2) / 2
				pts = [][2]float64{{x1, y1}, {x1, midY}, {x2, midY}, {x2, y2}}
			} else {
				sideX := canvasW - marginX*0.48
				if (x1+x2)/2 < canvasW/2 {
					sideX = marginX * 0.48
				}
				srcGapY := src.y - gapY/2
				dstGapY := dst.y + dst.h + gapY/2
				pts = [][2]float64{{x1, y1}, {x1, srcGapY}, {sideX, srcGapY}, {sideX, dstGapY}, {x2, dstGapY}, {x2, y2}}
			}
			if lbl != "" {
				fs, cls := 13.5, "edge-lbl"
				txt := truncToWidth(lbl, 220, fs, true, false)
				pillW := estimateTextWidth(txt, fs, true, false) + 16
				pillH := fs + 10
				midY := pts[1][1]
				lblSpec = &edgeLabelSpec{
					lines:     []string{txt},
					fontSize:  fs,
					className: cls,
					x:         (x1 + x2) / 2,
					y:         midY,
					minX:      marginX + pillW/2,
					maxX:      canvasW - marginX - pillW/2,
					pillW:     pillW,
					pillH:     pillH,
				}
			}
		}

		pathD := buildRoundedPolylinePath(pts, 10)
		fmt.Fprintf(&b, `<path d="%s" fill="none" stroke="%s" stroke-width="3.0" stroke-linejoin="round" stroke-linecap="round" marker-end="%s"%s/>`+"\n",
			pathD, strokeColor, arrowMarker, dash)
		if lblSpec != nil {
			pendingLabels = append(pendingLabels, *lblSpec)
		}
	}

	// Render all edge labels on top of paths with crisp opaque pills and anti-collision placement.
	placedLabels := make([]svgRect, 0, len(pendingLabels))
	for _, sp := range pendingLabels {
		bestX, bestY := sp.x, sp.y
		rectFor := func(cx, cy float64) svgRect {
			return svgRect{x: cx - sp.pillW/2, y: cy - sp.pillH/2, w: sp.pillW, h: sp.pillH}
		}
		collides := func(r svgRect) bool {
			for _, p := range placedLabels {
				if r.overlaps(p, 4) {
					return true
				}
			}
			if !sp.strictGap {
				for _, cr := range allCardRects {
					if r.overlaps(cr, 2) {
						return true
					}
				}
			}
			return false
		}
		if collides(rectFor(bestX, bestY)) && !sp.strictGap {
			// Probe shifted X along segment and slight Y offsets to avoid collisions.
			found := false
			for _, dy := range []float64{0, -14, 14, -22, 22} {
				for _, dx := range []float64{0, -60, 60, -120, 120, -180, 180} {
					cx := math.Max(sp.minX, math.Min(sp.maxX, sp.x+dx))
					cy := sp.y + dy
					if !collides(rectFor(cx, cy)) {
						bestX, bestY = cx, cy
						found = true
						break
					}
				}
				if found {
					break
				}
			}
		}
		rc := rectFor(bestX, bestY)
		placedLabels = append(placedLabels, rc)

		fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="7" fill="%s" stroke="#D5EAE0" stroke-width="1.2"/>`+"\n",
			rc.x, rc.y, rc.w, rc.h, flowColorCanvas)
		lineStep := sp.fontSize + 3
		firstY := rc.y + (rc.h-float64(len(sp.lines))*lineStep)/2 + sp.fontSize*0.85
		for li, ln := range sp.lines {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="%s" font-size="%.1f">%s</text>`+"\n",
				bestX, firstY+float64(li)*lineStep, sp.className, sp.fontSize, xmlEsc(ln))
		}
	}

	// 6. Optional bottom summary pill & source note
	if sb := strings.TrimSpace(fg.SummaryBar); sb != "" {
		pillText := truncToWidth(sb, 1480, 19, true, false)
		pillW := math.Min(estimateTextWidth(pillText, 19, true, false)+68, 1560)
		pillX := (canvasW - pillW) / 2
		fmt.Fprintf(&b, `<rect x="%.1f" y="1004" width="%.1f" height="44" rx="22" fill="%s"/>`+"\n", pillX, pillW, flowColorPale)
		fmt.Fprintf(&b, `<text x="960" y="1032" text-anchor="middle" class="pill-txt">%s</text>`+"\n", xmlEsc(pillText))
	}
	if sn := strings.TrimSpace(fg.SourceNote); sn != "" {
		fmt.Fprintf(&b, `<text x="1848" y="1069" text-anchor="end" class="note-txt">%s</text>`+"\n",
			xmlEsc(truncToWidth(sn, 1760, 14, false, false)))
	}

	b.WriteString("</svg>\n")
	return b.String()
}

func capabilityCaption(c FlowCapability) string {
	if label := strings.TrimSpace(c.Label); label != "" {
		return label
	}
	// Older reports can contain only a pictogram. Name it without inferring behavior.
	name := strings.TrimSpace(strings.NewReplacer("_", " ", "-", " ").Replace(c.Icon))
	if name == "" {
		return "Unlabeled"
	}
	rs := []rune(name)
	rs[0] = unicode.ToUpper(rs[0])
	return string(rs)
}

func renderCapabilitiesStrip(b *strings.Builder, rc svgRect, bodyTop float64, caps []FlowCapability) {
	if len(caps) == 0 {
		return
	}
	show := caps
	if len(show) > 6 {
		show = show[:6]
	}
	padX := 16.0
	innerW := rc.w - 2*padX
	slotW := innerW / float64(len(show))
	availH := rc.y + rc.h - 14 - bodyTop
	// Narrow slots make long captions unreadable. Put the caption beside its icon.
	if slotW < 108 && innerW >= 270 && availH >= 96 {
		rows := (len(show) + 1) / 2
		rowH := availH / float64(rows)
		colW := innerW / 2
		for i, item := range show {
			x := rc.x + padX + float64(i%2)*colW
			cy := bodyTop + (float64(i/2)+0.5)*rowH
			size := math.Min(rowH-4, 40)
			fmt.Fprintf(b, `<g transform="translate(%.1f %.1f) scale(%.4f)">`, x, cy-size/2, size/48)
			renderCapabilityIcon(b, item.Icon, 0, 0)
			b.WriteString("</g>\n")
			lines := wrapTextToLines(capabilityCaption(item), colW-size-14, 15.5, true, false, min(2, int(rowH/18)))
			for j, line := range lines {
				y := cy + 5 - 9*float64(len(lines)-1) + float64(j)*18
				fmt.Fprintf(b, `<text x="%.1f" y="%.1f" class="cap-lbl">%s</text>`+"\n", x+size+7, y, xmlEsc(line))
			}
		}
		return
	}
	iconY := bodyTop + math.Max((availH-86)/2, 4)
	lblY := iconY + 66
	if lblY > rc.y+rc.h-24 {
		iconY = bodyTop + 2
		lblY = rc.y + rc.h - 26
	}
	fontSize := 15.0
	if len(show) >= 5 {
		fontSize = 14.0
	}
	for i, capItem := range show {
		cx := rc.x + padX + float64(i)*slotW + slotW/2
		if i > 0 {
			sepX := rc.x + padX + float64(i)*slotW
			fmt.Fprintf(b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#E2E6E9" stroke-width="1.5"/>`+"\n",
				sepX, iconY+4, sepX, rc.y+rc.h-18)
		}
		renderCapabilityIcon(b, capItem.Icon, cx-24, iconY)
		lines := wrapTextToLines(capabilityCaption(capItem), slotW-10, fontSize, true, false, 2)
		for li, ln := range lines {
			fmt.Fprintf(b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="cap-lbl" style="font-size:%.1fpx">%s</text>`+"\n",
				cx, lblY+float64(li)*(fontSize+2.5), fontSize, xmlEsc(ln))
		}
	}
}

// renderStageIcon draws crisp flat monochrome line pictograms (74x74) with tiny red/blue/mint accents.
func renderStageIcon(b *strings.Builder, kind string, x, y float64) {
	renderStageIconScaled(b, kind, x, y, 1.0)
}

func renderStageIconScaled(b *strings.Builder, kind string, x, y, scale float64) {
	if math.Abs(scale-1.0) < 0.01 {
		fmt.Fprintf(b, `<g transform="translate(%.1f,%.1f)">`, x, y)
	} else {
		fmt.Fprintf(b, `<g transform="translate(%.1f,%.1f) scale(%.2f)">`, x, y, scale)
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "js", "script":
		b.WriteString(`<path d="M12 4 H46 L62 20 V68 H12 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<path d="M46 4 V20 H62" fill="none" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<rect x="4" y="34" width="34" height="22" rx="4" fill="#E33325"/>`)
		b.WriteString(`<text x="21" y="50" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="14" fill="#FFFFFF">JS</text>`)
		b.WriteString(`<circle cx="50" cy="45" r="7" fill="none" stroke="#E33325" stroke-width="2.4"/>`)
	case "ps1", "powershell", "shell":
		b.WriteString(`<rect x="6" y="10" width="62" height="52" rx="8" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="6" y1="24" x2="68" y2="24" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M20 35 L32 43 L20 51" fill="none" stroke="#2F96CF" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>`)
		b.WriteString(`<line x1="36" y1="51" x2="52" y2="51" stroke="#2F96CF" stroke-width="3.2" stroke-linecap="round"/>`)
	case "decode", "decrypt", "crypto", "unpack":
		b.WriteString(`<polygon points="37,8 64,21 37,34 10,21" fill="#FFFFFF" stroke="#E33325" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<polyline points="10,36 37,49 64,36" fill="none" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<polyline points="10,50 37,63 64,50" fill="none" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
	case "task", "persistence", "persist":
		b.WriteString(`<rect x="8" y="12" width="52" height="48" rx="7" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<rect x="8" y="12" width="52" height="14" rx="5" fill="#E33325"/>`)
		b.WriteString(`<circle cx="56" cy="54" r="13" fill="#FFFFFF" stroke="#E33325" stroke-width="2.6"/>`)
		b.WriteString(`<path d="M56 47 V54 L61 57" fill="none" stroke="#202124" stroke-width="2.4" stroke-linecap="round"/>`)
	case "wmi":
		b.WriteString(`<circle cx="37" cy="37" r="24" fill="#FFFFFF" stroke="#202124" stroke-width="2.8" stroke-dasharray="9 5"/>`)
		b.WriteString(`<circle cx="37" cy="37" r="18" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<text x="37" y="42" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="14" fill="#E33325">WMI</text>`)
	case "hollow", "inject", "injection":
		b.WriteString(`<rect x="6" y="10" width="54" height="42" rx="6" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="6" y1="22" x2="60" y2="22" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="52" cy="50" r="15" fill="#FFFFFF" stroke="#E33325" stroke-width="2.6"/>`)
		b.WriteString(`<circle cx="52" cy="50" r="6" fill="none" stroke="#E33325" stroke-width="2.2"/>`)
		b.WriteString(`<line x1="52" y1="31" x2="52" y2="69" stroke="#E33325" stroke-width="2"/>`)
		b.WriteString(`<line x1="33" y1="50" x2="71" y2="50" stroke="#E33325" stroke-width="2"/>`)
	case "dotnet", "cs":
		b.WriteString(`<path d="M14 4 H48 L64 20 V68 H14 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<path d="M48 4 V20 H64" fill="none" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<text x="39" y="37" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="13" fill="#202124">.NET</text>`)
		b.WriteString(`<rect x="8" y="44" width="38" height="20" rx="4" fill="#E33325"/>`)
		b.WriteString(`<text x="27" y="59" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="13" fill="#FFFFFF">PE</text>`)
	case "apk", "android", "java", "dex":
		b.WriteString(`<path d="M14 4 H48 L64 20 V68 H14 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<path d="M48 4 V20 H64" fill="none" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<rect x="8" y="42" width="44" height="22" rx="4" fill="#36C583"/>`)
		b.WriteString(`<text x="30" y="58" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="13" fill="#FFFFFF">APK</text>`)
	case "shield", "guard", "anti_analysis", "anti-analysis", "watchdog", "av":
		b.WriteString(`<path d="M37 6 L62 16 V36 C62 52 50 63 37 68 C24 63 12 52 12 36 V16 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<circle cx="37" cy="36" r="11" fill="none" stroke="#E33325" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="29" y1="28" x2="45" y2="44" stroke="#E33325" stroke-width="2.6" stroke-linecap="round"/>`)
	case "vpn", "tunnel", "blackhole", "sinkhole":
		b.WriteString(`<circle cx="33" cy="37" r="23" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<ellipse cx="33" cy="37" rx="10" ry="23" fill="none" stroke="#202124" stroke-width="2"/>`)
		b.WriteString(`<line x1="10" y1="37" x2="56" y2="37" stroke="#202124" stroke-width="2"/>`)
		b.WriteString(`<rect x="44" y="44" width="24" height="20" rx="4" fill="#E33325"/>`)
		b.WriteString(`<path d="M49 44 V38 A7 7 0 0 1 63 38 V44" fill="none" stroke="#E33325" stroke-width="2.6"/>`)
		b.WriteString(`<circle cx="56" cy="54" r="2.6" fill="#FFFFFF"/>`)
	case "mobile", "phone", "device", "launcher", "home":
		b.WriteString(`<rect x="18" y="6" width="38" height="62" rx="7" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="18" y1="16" x2="56" y2="16" stroke="#202124" stroke-width="2"/>`)
		b.WriteString(`<line x1="18" y1="56" x2="56" y2="56" stroke="#202124" stroke-width="2"/>`)
		b.WriteString(`<path d="M27 36 L37 27 L47 36 V47 H27 Z" fill="none" stroke="#E33325" stroke-width="2.5" stroke-linejoin="round"/>`)
		b.WriteString(`<circle cx="37" cy="62" r="2.2" fill="#202124"/>`)
	case "install", "dropper", "package", "deploy", "drop":
		b.WriteString(`<rect x="12" y="34" width="50" height="32" rx="6" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="12" y1="45" x2="62" y2="45" stroke="#202124" stroke-width="2"/>`)
		b.WriteString(`<path d="M37 8 V38 M26 27 L37 39 L48 27" fill="none" stroke="#E33325" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>`)
		b.WriteString(`<rect x="26" y="51" width="22" height="7" rx="2" fill="#36C583"/>`)
	case "telegram", "bot", "telemetry", "chat":
		b.WriteString(`<polygon points="8,36 66,12 54,62 34,47 26,56 26,42" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<line x1="66" y1="12" x2="26" y2="42" stroke="#2F96CF" stroke-width="2.6" stroke-linecap="round"/>`)
		b.WriteString(`<circle cx="56" cy="56" r="8" fill="#E33325"/>`)
	case "accessibility", "monitor", "eye", "surveillance":
		b.WriteString(`<path d="M8 37 C16 20 26 15 37 15 C48 15 58 20 66 37 C58 54 48 59 37 59 C26 59 16 54 8 37 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<circle cx="37" cy="37" r="12" fill="none" stroke="#E33325" stroke-width="2.6"/>`)
		b.WriteString(`<circle cx="37" cy="37" r="4.5" fill="#E33325"/>`)
	case "browser", "web", "portal", "lure", "phish":
		b.WriteString(`<rect x="6" y="10" width="62" height="52" rx="7" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<line x1="6" y1="24" x2="68" y2="24" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="15" cy="17" r="2.2" fill="#E33325"/><circle cx="23" cy="17" r="2.2" fill="#36C583"/>`)
		b.WriteString(`<circle cx="37" cy="43" r="12" fill="none" stroke="#2F96CF" stroke-width="2.4"/>`)
		b.WriteString(`<line x1="25" y1="43" x2="49" y2="43" stroke="#2F96CF" stroke-width="2"/>`)
	case "c2", "network", "download":
		b.WriteString(`<rect x="12" y="10" width="50" height="22" rx="5" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<rect x="12" y="40" width="50" height="22" rx="5" fill="#FFFFFF" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<circle cx="23" cy="21" r="3" fill="#E33325"/><circle cx="23" cy="51" r="3" fill="#36C583"/>`)
		b.WriteString(`<line x1="34" y1="21" x2="52" y2="21" stroke="#202124" stroke-width="2.4"/>`)
		b.WriteString(`<line x1="34" y1="51" x2="52" y2="51" stroke="#202124" stroke-width="2.4"/>`)
	case "registry":
		b.WriteString(`<polygon points="37,8 62,22 62,50 37,64 12,50 12,22" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<line x1="37" y1="36" x2="37" y2="64" stroke="#202124" stroke-width="2.4"/>`)
		b.WriteString(`<line x1="37" y1="36" x2="62" y2="22" stroke="#202124" stroke-width="2.4"/>`)
		b.WriteString(`<line x1="37" y1="36" x2="12" y2="22" stroke="#E33325" stroke-width="2.6"/>`)
	default: // "pe", "binary", "exe"
		b.WriteString(`<path d="M14 4 H48 L64 20 V68 H14 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.6" stroke-linejoin="round"/>`)
		b.WriteString(`<path d="M48 4 V20 H64" fill="none" stroke="#202124" stroke-width="2.6"/>`)
		b.WriteString(`<rect x="8" y="42" width="40" height="22" rx="4" fill="#E33325"/>`)
		b.WriteString(`<text x="28" y="58" text-anchor="middle" font-family="Segoe UI,Arial" font-weight="700" font-size="13" fill="#FFFFFF">BIN</text>`)
	}
	b.WriteString("</g>\n")
}

func renderCapabilityIcon(b *strings.Builder, kind string, x, y float64) {
	fmt.Fprintf(b, `<g transform="translate(%.1f,%.1f)">`, x, y)
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "globe":
		b.WriteString(`<g fill="none" stroke="#202124" stroke-width="2.4"><circle cx="24" cy="24" r="18"/><ellipse cx="24" cy="24" rx="8" ry="18"/><path d="M6 24h36" stroke="#16996B"/></g>`)
	case "exploit":
		b.WriteString(`<path d="M27 4L9 27H22L20 44L39 20H26Z" fill="#FDEDEC" stroke="#D9352B" stroke-width="2.4" stroke-linejoin="round"/>`)
	case "key":
		b.WriteString(`<path d="M24 22a11 11 0 1 0 4 5L41 14V7H34Z" fill="none" stroke="#202124" stroke-width="2.6"/><circle cx="15" cy="33" r="3" fill="#E33325"/>`)
	case "c2":
		b.WriteString(`<rect x="6" y="8" width="36" height="14" rx="3" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<rect x="6" y="26" width="36" height="14" rx="3" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="14" cy="15" r="2.3" fill="#E33325"/><circle cx="14" cy="33" r="2.3" fill="#36C583"/>`)
	case "remote", "shell":
		b.WriteString(`<rect x="4" y="8" width="40" height="28" rx="4" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<line x1="16" y1="42" x2="32" y2="42" stroke="#202124" stroke-width="2.4" stroke-linecap="round"/>`)
		b.WriteString(`<polygon points="22,16 32,23 26,25 24,31" fill="#E33325"/>`)
	case "keylog":
		b.WriteString(`<rect x="4" y="12" width="40" height="26" rx="4" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<g fill="#E33325"><rect x="9" y="17" width="4" height="4"/><rect x="16" y="17" width="4" height="4"/><rect x="23" y="17" width="4" height="4"/><rect x="30" y="17" width="4" height="4"/><rect x="13" y="29" width="20" height="4" rx="1"/></g>`)
	case "screenshot":
		b.WriteString(`<rect x="6" y="12" width="36" height="26" rx="5" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="24" cy="25" r="7" fill="none" stroke="#E33325" stroke-width="2.4"/>`)
	case "clipboard":
		b.WriteString(`<rect x="10" y="8" width="28" height="34" rx="4" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<rect x="17" y="4" width="14" height="7" rx="2" fill="#E33325"/>`)
		b.WriteString(`<line x1="16" y1="20" x2="32" y2="20" stroke="#202124" stroke-width="2"/><line x1="16" y1="28" x2="28" y2="28" stroke="#202124" stroke-width="2"/>`)
	case "theft", "exfil", "credentials":
		b.WriteString(`<ellipse cx="24" cy="13" rx="14" ry="5" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M10 13 V35 C10 38 38 38 38 35 V13" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M10 24 C10 27 38 27 38 24" fill="none" stroke="#E33325" stroke-width="2.2"/>`)
	case "encrypt", "ransom":
		b.WriteString(`<rect x="10" y="20" width="28" height="22" rx="4" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M16 20 V14 A8 8 0 0 1 32 14 V20" fill="none" stroke="#E33325" stroke-width="2.6"/>`)
	case "vpn", "blackhole", "sinkhole":
		b.WriteString(`<path d="M24 6 L40 13 V25 C40 35 33 41 24 44 C15 41 8 35 8 25 V13 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.2" stroke-linejoin="round"/>`)
		b.WriteString(`<circle cx="24" cy="24" r="7" fill="none" stroke="#E33325" stroke-width="2.2"/>`)
		b.WriteString(`<line x1="19" y1="19" x2="29" y2="29" stroke="#E33325" stroke-width="2.2"/>`)
	case "shield", "guard", "anti_analysis", "anti-analysis":
		b.WriteString(`<path d="M24 6 L40 13 V25 C40 35 33 41 24 44 C15 41 8 35 8 25 V13 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.2" stroke-linejoin="round"/>`)
		b.WriteString(`<path d="M17 24 L22 29 L32 19" fill="none" stroke="#36C583" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>`)
	case "persist", "persistence", "boot", "task":
		b.WriteString(`<circle cx="24" cy="24" r="16" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M24 14 V24 L31 28" fill="none" stroke="#E33325" stroke-width="2.4" stroke-linecap="round"/>`)
	case "mobile", "phone", "home", "launcher":
		b.WriteString(`<rect x="12" y="5" width="24" height="38" rx="4" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M18 24 L24 18 L30 24 V31 H18 Z" fill="none" stroke="#E33325" stroke-width="2.1" stroke-linejoin="round"/>`)
		b.WriteString(`<circle cx="24" cy="38" r="1.6" fill="#202124"/>`)
	case "install", "dropper", "drop":
		b.WriteString(`<rect x="8" y="23" width="32" height="19" rx="3" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<path d="M24 6 V26 M17 19 L24 27 L31 19" fill="none" stroke="#E33325" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>`)
	case "telegram", "bot", "telemetry":
		b.WriteString(`<polygon points="6,23 42,9 35,40 23,30 18,36 18,27" fill="#FFFFFF" stroke="#202124" stroke-width="2.2" stroke-linejoin="round"/>`)
		b.WriteString(`<line x1="42" y1="9" x2="18" y2="27" stroke="#2F96CF" stroke-width="2.2" stroke-linecap="round"/>`)
	case "eye", "monitor", "accessibility", "surveillance":
		b.WriteString(`<path d="M5 24 C11 13 17 10 24 10 C31 10 37 13 43 24 C37 35 31 38 24 38 C17 38 11 35 5 24 Z" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="24" cy="24" r="6" fill="none" stroke="#E33325" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="24" cy="24" r="2.4" fill="#E33325"/>`)
	case "unpack", "decode", "decrypt", "loader", "payload":
		b.WriteString(`<polygon points="24,6 41,15 24,24 7,15" fill="#FFFFFF" stroke="#E33325" stroke-width="2.2" stroke-linejoin="round"/>`)
		b.WriteString(`<polyline points="7,24 24,33 41,24" fill="none" stroke="#202124" stroke-width="2.2" stroke-linejoin="round"/>`)
		b.WriteString(`<polyline points="7,33 24,42 41,33" fill="none" stroke="#202124" stroke-width="2.2" stroke-linejoin="round"/>`)
	case "wipe", "destruct", "delete":
		b.WriteString(`<rect x="11" y="13" width="26" height="28" rx="3" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<line x1="7" y1="13" x2="41" y2="13" stroke="#E33325" stroke-width="2.4" stroke-linecap="round"/>`)
		b.WriteString(`<line x1="19" y1="20" x2="19" y2="34" stroke="#E33325" stroke-width="2.1"/><line x1="29" y1="20" x2="29" y2="34" stroke="#E33325" stroke-width="2.1"/>`)
	case "plugin", "module":
		b.WriteString(`<rect x="9" y="9" width="30" height="30" rx="5" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<line x1="24" y1="9" x2="24" y2="39" stroke="#202124" stroke-width="2"/><line x1="9" y1="24" x2="39" y2="24" stroke="#36C583" stroke-width="2.2"/>`)
	default:
		b.WriteString(`<circle cx="24" cy="24" r="16" fill="#FFFFFF" stroke="#202124" stroke-width="2.2"/>`)
		b.WriteString(`<circle cx="24" cy="24" r="6" fill="#E33325"/>`)
	}
	b.WriteString("</g>\n")
}

// RenderFlowSVGToPNG converts a rendered 1920x1080 flow SVG to crisp PNG bytes using
// scripts/render_flow_png.py (Playwright headless Chromium, already installed in host Python).
// When svgText wraps a custom agent/analyst-uploaded PNG (FlowSVGCustomRasterMarker),
// the lossless original PNG bytes are returned directly without invoking a browser.
func RenderFlowSVGToPNG(ctx context.Context, svgText string, scriptDir string) ([]byte, error) {
	if strings.TrimSpace(svgText) == "" {
		return nil, errors.New("empty SVG content")
	}
	if raw, ok := ExtractCustomFlowRasterPNG(svgText); ok {
		return raw, nil
	}
	scriptPath := findHelperScript(scriptDir, "render_flow_png.py")
	if scriptPath == "" {
		return nil, errors.New("scripts/render_flow_png.py not found")
	}
	tmpDir, err := MkdirScratch("artex-flow-png-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	inSVG := filepath.Join(tmpDir, "flow.svg")
	outPNG := filepath.Join(tmpDir, "flow.png")
	if err := os.WriteFile(inSVG, []byte(svgText), 0o600); err != nil {
		return nil, err
	}
	pyBin := findHostPython()
	if pyBin == "" {
		return nil, errors.New("python interpreter not found for SVG->PNG rendering")
	}
	runCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, pyBin, scriptPath, inSVG, outPNG)
	HideCmdWindow(cmd)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("render_flow_png failed: %v (%s)", err, trimSnippet(stderr.Bytes(), 400))
	}
	return os.ReadFile(outPNG)
}

func findHelperScript(scriptDir, filename string) string {
	candidates := []string{}
	if strings.TrimSpace(scriptDir) != "" {
		candidates = append(candidates, filepath.Join(scriptDir, filename))
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, "scripts", filename),
			filepath.Join(wd, "..", "scripts", filename),
		)
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), "scripts", filename))
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

func findHostPython() string {
	for _, name := range []string{"python", "python3", "py"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p
		}
	}
	return ""
}
