package re

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Canonical malware-report-flow style tokens (skills/malware-report-flow/assets/style-tokens.json).
const (
	flowColorCanvas    = "#F7F8F8"
	flowColorCard      = "#FFFFFF"
	flowColorText      = "#202124"
	flowColorBody      = "#363B43"
	flowColorFrame     = "#76CEA2"
	flowColorArrow     = "#36C583"
	flowColorPale      = "#E9F6EF"
	flowColorAccent    = "#E33325"
	flowColorBlue      = "#2F96CF"
	flowColorSecondary = "#858B91"
)

type svgRect struct {
	x, y, w, h float64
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

// RenderFlowGraphSVG renders a verified malware FlowGraph into a publication-ready
// 1920x1080 SVG strictly adhering to the malware-report-flow visual contract
// (white/mint/black palette with tiny red accents, English concise labels, no dark theme).
func RenderFlowGraphSVG(fg FlowGraph) string {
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
		artifacts    []string
		action       string
		technique    string
		details      []string
		status       string
		rowHint      int
		isCapCard    bool
		capabilities []FlowCapability
	}
	cards := make([]cardItem, 0, len(fg.Stages)+1)
	maxStep := 0
	for _, st := range fg.Stages {
		if st.Step > maxStep {
			maxStep = st.Step
		}
		cards = append(cards, cardItem{
			id:        st.ID,
			step:      st.Step,
			title:     st.Title,
			icon:      st.Icon,
			artifacts: st.Artifacts,
			action:    st.Action,
			technique: st.Technique,
			details:   st.Details,
			status:    st.Status,
			rowHint:   st.Row,
		})
	}
	hasCapCard := len(fg.Capabilities) > 0
	capCardID := "__capabilities__"
	if hasCapCard {
		cards = append(cards, cardItem{
			id:           capCardID,
			step:         maxStep + 1,
			title:        "Capabilities",
			isCapCard:    true,
			capabilities: fg.Capabilities,
			status:       "confirmed",
		})
	}

	// Partition cards into clean horizontal rows (1-4 rows depending on stage count).
	var rows [][]int
	n := len(cards)
	if n == 0 {
		rows = nil
	} else {
		// Check if explicit row hints were supplied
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
		if hasHints && maxHint <= 4 {
			rows = make([][]int, maxHint)
			for idx, c := range cards {
				r := c.rowHint - 1
				if r < 0 || r >= maxHint {
					r = maxHint - 1
				}
				rows[r] = append(rows[r], idx)
			}
			// Compact empty rows
			compact := make([][]int, 0, len(rows))
			for _, rw := range rows {
				if len(rw) > 0 {
					compact = append(compact, rw)
				}
			}
			rows = compact
		} else {
			// Automatic balanced rows at report density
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
			default:
				// 3 rows of ~3-4 cards
				r1 := (n + 2) / 3
				r2 := (n - r1 + 1) / 2
				r3 := n - r1 - r2
				rowSizes = []int{r1, r2, r3}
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

	// Geometry inside 1920x1080 safe margin
	const (
		canvasW   = 1920.0
		canvasH   = 1080.0
		marginX   = 72.0
		topY      = 128.0
		gapX      = 56.0
		gapY      = 50.0
	)
	bottomReserve := 56.0
	if strings.TrimSpace(fg.SummaryBar) != "" || strings.TrimSpace(fg.SourceNote) != "" {
		bottomReserve = 96.0
	}
	availW := canvasW - 2*marginX
	availH := canvasH - topY - bottomReserve
	numRows := max(len(rows), 1)
	cardH := (availH - float64(numRows-1)*gapY) / float64(numRows)
	if cardH > 260 {
		cardH = 260
	}
	if cardH < 155 {
		cardH = 155
	}
	totalGridH := float64(numRows)*cardH + float64(numRows-1)*gapY
	startY := topY + (availH-totalGridH)/2
	if startY < topY {
		startY = topY
	}

	// Compute bounding boxes per card ID
	rects := make(map[string]svgRect, len(cards))
	rowOf := make(map[string]int, len(cards))
	colOf := make(map[string]int, len(cards))
	for rIdx, rw := range rows {
		cnt := len(rw)
		y := startY + float64(rIdx)*(cardH+gapY)
		// Give capability card slightly wider share if paired with 1 sibling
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
		usableRowW := availW - float64(cnt-1)*gapX
		curX := marginX
		for cIdx, cardIdx := range rw {
			w := usableRowW * (weights[cIdx] / totalWeight)
			cid := cards[cardIdx].id
			rects[cid] = svgRect{x: curX, y: y, w: w, h: cardH}
			rowOf[cid] = rIdx
			colOf[cid] = cIdx
			curX += w + gapX
		}
	}

	// Build edges (auto-chain last stage -> capabilities card if user didn't wire it explicitly)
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
	// If no edges supplied at all, link consecutive stages linearly
	if len(edges) == 0 && len(cards) > 1 {
		for i := 0; i < len(cards)-1; i++ {
			edges = append(edges, FlowEdge{From: cards[i].id, To: cards[i+1].id, Status: "confirmed"})
		}
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1920 1080" width="1920" height="1080">`+"\n")
	b.WriteString(`<defs>
  <style>
    .title { font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-weight: 700; font-size: 46px; fill: #202124; }
    .card-title { font-family: "Segoe UI", "Inter", "Helvetica Neue", Arial, sans-serif; font-weight: 700; font-size: 27px; fill: #202124; }
    .step-num { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 21px; fill: #FFFFFF; }
    .art-label { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 19px; fill: #202124; }
    .body-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 400; font-size: 17px; fill: #363B43; }
    .mono-txt { font-family: "Consolas", "Cascadia Mono", "Courier New", monospace; font-weight: 600; font-size: 16px; fill: #202124; }
    .edge-lbl { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 600; font-size: 15px; fill: #363B43; }
    .cap-lbl { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 600; font-size: 16px; fill: #202124; }
    .pill-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 700; font-size: 21px; fill: #202124; }
    .note-txt { font-family: "Segoe UI", "Inter", Arial, sans-serif; font-weight: 400; font-size: 14px; fill: #858B91; }
  </style>
  <marker id="arrow-mint" viewBox="0 0 12 12" refX="10" refY="6" markerWidth="10" markerHeight="10" orient="auto-start-reverse">
    <path d="M 1 1.5 L 10.5 6 L 1 10.5 z" fill="#36C583"/>
  </marker>
</defs>` + "\n")

	// 1. Clean white/off-white canvas
	fmt.Fprintf(&b, `<rect x="0" y="0" width="1920" height="1080" fill="%s"/>`+"\n", flowColorCanvas)

	// 2. Title header with red vertical accent bar
	fmt.Fprintf(&b, `<rect x="56" y="42" width="10" height="48" rx="3" fill="%s"/>`+"\n", flowColorAccent)
	fmt.Fprintf(&b, `<text x="82" y="81" class="title">%s</text>`+"\n", xmlEsc(truncLabel(title, 64)))

	// 3. Legend if any inferred dashed edge exists
	hasInferred := false
	for _, e := range edges {
		if strings.EqualFold(strings.TrimSpace(e.Status), "inferred") {
			hasInferred = true
			break
		}
	}
	if hasInferred {
		b.WriteString(`<g transform="translate(1580, 56)">`)
		fmt.Fprintf(&b, `<line x1="0" y1="10" x2="42" y2="10" stroke="%s" stroke-width="3" stroke-dasharray="7 5" marker-end="url(#arrow-mint)"/>`, flowColorArrow)
		b.WriteString(`<text x="54" y="15" class="note-txt">Inferred / Conditional Link</text></g>` + "\n")
	}

	// 4. Draw cards
	for _, c := range cards {
		rc, ok := rects[c.id]
		if !ok {
			continue
		}
		strokeDash := ""
		if strings.EqualFold(strings.TrimSpace(c.status), "inferred") {
			strokeDash = ` stroke-dasharray="9 6"`
		}
		fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="24" fill="%s" stroke="%s" stroke-width="2.6"%s/>`+"\n",
			rc.x, rc.y, rc.w, rc.h, flowColorCard, flowColorFrame, strokeDash)

		// Header: optional black circle step marker + bold title
		titleX := rc.x + 28
		headerY := rc.y + 42
		if c.step > 0 {
			cx := rc.x + 38
			cy := rc.y + 34
			fmt.Fprintf(&b, `<circle cx="%.1f" cy="%.1f" r="20" fill="%s"/>`+"\n", cx, cy, flowColorText)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="step-num">%d</text>`+"\n", cx, cy+7, c.step)
			titleX = rc.x + 70
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="card-title">%s</text>`+"\n", titleX, headerY, xmlEsc(truncLabel(c.title, 34)))

		if c.isCapCard {
			renderCapabilitiesStrip(&b, rc, c.capabilities)
			continue
		}

		// Card body: Left crisp vector icon + Right compact structured rows
		bodyTop := rc.y + 64
		bodyH := rc.h - 78
		iconX := rc.x + 36
		iconY := bodyTop + (bodyH-74)/2
		if iconY < bodyTop {
			iconY = bodyTop
		}
		renderStageIcon(&b, c.icon, iconX, iconY)

		contentX := rc.x + 136
		contentMaxW := rc.w - 160
		maxChars := max(int(contentMaxW/10.5), 20)

		// Action / Technique pill + artifact chips + up to 3 detail rows with tiny red checkmarks
		curY := bodyTop + 22
		if len(c.artifacts) > 0 {
			artLine := strings.Join(c.artifacts, "  ·  ")
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="art-label">%s</text>`+"\n", contentX, curY, xmlEsc(truncLabel(artLine, maxChars)))
			curY += 28
		}
		if strings.TrimSpace(c.action) != "" || strings.TrimSpace(c.technique) != "" {
			line := strings.TrimSpace(c.action)
			if strings.TrimSpace(c.technique) != "" {
				if line != "" {
					line += " — " + strings.TrimSpace(c.technique)
				} else {
					line = strings.TrimSpace(c.technique)
				}
			}
			// Pale mint micro-tag for technique/action
			tagText := truncLabel(line, maxChars)
			tagW := min(float64(len([]rune(tagText)))*9.6+22, contentMaxW)
			fmt.Fprintf(&b, `<rect x="%.1f" y="%.1f" width="%.1f" height="28" rx="8" fill="%s"/>`+"\n", contentX-6, curY-20, tagW, flowColorPale)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="mono-txt">%s</text>`+"\n", contentX+4, curY, xmlEsc(tagText))
			curY += 32
		}
		maxDetails := 3
		if cardH < 180 {
			maxDetails = 2
		}
		for i, det := range c.details {
			if i >= maxDetails || curY > rc.y+rc.h-14 {
				break
			}
			// Tiny red checkmark accent for completed steps
			fmt.Fprintf(&b, `<path d="M %.1f %.1f l 4 4 l 8 -9" fill="none" stroke="%s" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>`+"\n",
				contentX, curY-6, flowColorAccent)
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" class="body-txt">%s</text>`+"\n",
				contentX+20, curY, xmlEsc(truncLabel(det, maxChars-2)))
			curY += 24
		}
	}

	// 5. Draw directional mint arrows between stages
	for _, e := range edges {
		src, ok1 := rects[e.From]
		dst, ok2 := rects[e.To]
		if !ok1 || !ok2 {
			continue
		}
		dash := ""
		if strings.EqualFold(strings.TrimSpace(e.Status), "inferred") {
			dash = ` stroke-dasharray="8 6"`
		}
		rFrom, rTo := rowOf[e.From], rowOf[e.To]
		cFrom, cTo := colOf[e.From], colOf[e.To]

		var pathD string
		var lblX, lblY float64
		if rFrom == rTo && cTo > cFrom {
			// Same row left -> right
			x1 := src.x + src.w + 2
			y1 := src.y + src.h/2
			x2 := dst.x - 4
			y2 := dst.y + dst.h/2
			pathD = fmt.Sprintf("M %.1f %.1f L %.1f %.1f", x1, y1, x2, y2)
			lblX, lblY = (x1+x2)/2, y1-10
		} else if rFrom == rTo && cTo < cFrom {
			// Same row right -> left
			x1 := src.x - 2
			y1 := src.y + src.h/2
			x2 := dst.x + dst.w + 4
			y2 := dst.y + dst.h/2
			pathD = fmt.Sprintf("M %.1f %.1f L %.1f %.1f", x1, y1, x2, y2)
			lblX, lblY = (x1+x2)/2, y1-10
		} else if rTo > rFrom {
			// Orthogonal elbow from bottom of src to top of dst
			x1 := src.x + src.w/2
			y1 := src.y + src.h + 2
			x2 := dst.x + dst.w/2
			y2 := dst.y - 4
			midY := y1 + (y2-y1)/2
			if rTo-rFrom > 1 {
				// Route cleanly via nearest gap below src
				midY = src.y + src.h + gapY/2
			}
			pathD = fmt.Sprintf("M %.1f %.1f L %.1f %.1f L %.1f %.1f L %.1f %.1f", x1, y1, x1, midY, x2, midY, x2, y2)
			lblX, lblY = (x1+x2)/2, midY-8
		} else {
			// Upward/backtrack edge along right margin
			x1 := src.x + src.w/2
			y1 := src.y - 2
			x2 := dst.x + dst.w/2
			y2 := dst.y + dst.h + 4
			midY := (y1 + y2) / 2
			pathD = fmt.Sprintf("M %.1f %.1f L %.1f %.1f L %.1f %.1f L %.1f %.1f", x1, y1, x1, midY, x2, midY, x2, y2)
			lblX, lblY = (x1+x2)/2, midY-8
		}
		fmt.Fprintf(&b, `<path d="%s" fill="none" stroke="%s" stroke-width="3.2" stroke-linejoin="round" marker-end="url(#arrow-mint)"%s/>`+"\n",
			pathD, flowColorArrow, dash)
		if lbl := strings.TrimSpace(e.Label); lbl != "" {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="edge-lbl">%s</text>`+"\n",
				lblX, lblY, xmlEsc(truncLabel(lbl, 26)))
		}
	}

	// 6. Optional bottom summary pill & source note
	if sb := strings.TrimSpace(fg.SummaryBar); sb != "" {
		pillText := truncLabel(sb, 96)
		pillW := min(float64(len([]rune(pillText)))*12.2+76, 1520)
		pillX := (canvasW - pillW) / 2
		fmt.Fprintf(&b, `<rect x="%.1f" y="1002" width="%.1f" height="46" rx="23" fill="%s"/>`+"\n", pillX, pillW, flowColorPale)
		fmt.Fprintf(&b, `<text x="960" y="1032" text-anchor="middle" class="pill-txt">%s</text>`+"\n", xmlEsc(pillText))
	}
	if sn := strings.TrimSpace(fg.SourceNote); sn != "" {
		fmt.Fprintf(&b, `<text x="1848" y="1068" text-anchor="end" class="note-txt">%s</text>`+"\n", xmlEsc(truncLabel(sn, 110)))
	}

	b.WriteString("</svg>\n")
	return b.String()
}

func renderCapabilitiesStrip(b *strings.Builder, rc svgRect, caps []FlowCapability) {
	if len(caps) == 0 {
		return
	}
	show := caps
	if len(show) > 6 {
		show = show[:6]
	}
	padX := 18.0
	innerW := rc.w - 2*padX
	slotW := innerW / float64(len(show))
	iconY := rc.y + 72
	lblY := rc.y + 150
	if lblY > rc.y+rc.h-18 {
		iconY = rc.y + 56
		lblY = rc.y + rc.h - 20
	}
	fontSize := 14.0
	maxChars := 16
	if len(show) == 5 {
		fontSize = 12.5
		maxChars = max(10, int(slotW/7.4))
	} else if len(show) >= 6 {
		fontSize = 11.5
		maxChars = max(9, int(slotW/6.8))
	}
	for i, capItem := range show {
		cx := rc.x + padX + float64(i)*slotW + slotW/2
		if i > 0 {
			sepX := rc.x + padX + float64(i)*slotW
			fmt.Fprintf(b, `<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="#E2E6E9" stroke-width="1.5"/>`+"\n",
				sepX, iconY+4, sepX, lblY+4)
		}
		renderCapabilityIcon(b, capItem.Icon, cx-24, iconY)
		fmt.Fprintf(b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="cap-lbl" style="font-size:%.1fpx">%s</text>`+"\n",
			cx, lblY, fontSize, xmlEsc(truncLabel(capItem.Label, maxChars)))
	}
}

// renderStageIcon draws crisp flat monochrome line pictograms (74x74) with tiny red/blue/mint accents.
func renderStageIcon(b *strings.Builder, kind string, x, y float64) {
	fmt.Fprintf(b, `<g transform="translate(%.1f,%.1f)">`, x, y)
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
	case "persist", "persistence", "boot":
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
	case "unpack", "decode", "decrypt", "loader":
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
func RenderFlowSVGToPNG(ctx context.Context, svgText string, scriptDir string) ([]byte, error) {
	if strings.TrimSpace(svgText) == "" {
		return nil, errors.New("empty SVG content")
	}
	scriptPath := findHelperScript(scriptDir, "render_flow_png.py")
	if scriptPath == "" {
		return nil, errors.New("scripts/render_flow_png.py not found")
	}
	tmpDir, err := os.MkdirTemp("", "artex-flow-png-*")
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
