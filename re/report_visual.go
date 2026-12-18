package re

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Natural Earth, 1:110m. Only local geometry is sent to the print view.
//
//go:embed data/world_110m.json
var worldGeometry []byte

type ReportMap struct {
	Dots           map[string][2]float64 `json:"dots"`
	Countries      map[string]string     `json:"countries"`
	Primary        []string              `json:"primary"`
	Secondary      []string              `json:"secondary"`
	PrimaryLabel   string                `json:"primary_label"`
	SecondaryLabel string                `json:"secondary_label"`
}

type ReportVisual struct {
	ArtifactID     int64        `json:"artifact_id"`
	EvidenceRef    string       `json:"evidence_ref"`
	Title          string       `json:"title"`
	Description    string       `json:"description"`
	BehaviorGroup  string       `json:"behavior_group"`
	Snippet        string       `json:"snippet"`
	Language       string       `json:"language"`
	Theme          string       `json:"theme"`
	HighlightLines []int        `json:"highlight_lines"`
	Callouts       []PoCCallout `json:"callouts"`
	AutoWidth      *bool        `json:"auto_width"`
	WidthPx        int          `json:"width_px"`
	Primary        []string     `json:"primary"`
	Secondary      []string     `json:"secondary"`
	PrimaryLabel   string       `json:"primary_label"`
	SecondaryLabel string       `json:"secondary_label"`
	SymbolID       int64        `json:"symbol_id"`
	VA             string       `json:"va"`
	ReplaceID      int64        `json:"replace_poc_id"`
}

var ErrVisualInput = errors.New("invalid report illustration")

func (v ReportVisual) payload(kind string) (PoCCapturePayload, error) {
	var p PoCCapturePayload
	if v.SymbolID != 0 || v.VA != "" || v.ReplaceID != 0 {
		return p, errors.New("illustrations are new media, omit symbol_id, va and replace_poc_id")
	}
	if strings.TrimSpace(v.EvidenceRef) == "" || strings.TrimSpace(v.Title) == "" || len([]rune(v.Title)) > 100 {
		return p, errors.New("supply evidence_ref and a title of 1–100 characters")
	}
	switch kind {
	case "snippet":
		if len(v.Primary)+len(v.Secondary) > 0 {
			return p, errors.New("country groups require world-map")
		}
		lang := strings.ToLower(strings.TrimSpace(v.Language))
		switch lang {
		case "json", "http", "powershell", "shell", "text":
		default:
			return p, errors.New("language must be json, http, powershell, shell or text")
		}
		code := strings.TrimSuffix(strings.ReplaceAll(v.Snippet, "\r\n", "\n"), "\n")
		n := CountCodeLines(code)
		if n == 0 || n > MaxPoCCaptureLines || len(code) > 16384 || strings.ContainsAny(code, "\x00\r") {
			return p, errors.New("snippet must be plain text, 1–90 lines, at most 16 KiB")
		}
		for _, line := range v.HighlightLines {
			if line < 1 || line > n {
				return p, errors.New("highlight outside snippet")
			}
		}
		for _, c := range v.Callouts {
			if c.Line < 1 || c.Line > n || strings.TrimSpace(c.Label) == "" {
				return p, errors.New("invalid snippet callout")
			}
		}
		auto := v.WidthPx <= 0
		if v.AutoWidth != nil {
			auto = *v.AutoWidth
		}
		p = PoCCapturePayload{Language: "snippet", SnippetLanguage: lang, Code: code, StartLine: 1, EndLine: n, Theme: v.Theme, WidthPx: v.WidthPx, AutoWidth: auto, HighlightLines: v.HighlightLines, Callouts: v.Callouts}
	case "world-map":
		if v.Snippet != "" || len(v.Primary) == 0 || len(v.Primary)+len(v.Secondary) > 256 {
			return p, errors.New("provide primary and optionally secondary country codes, without snippet")
		}
		var m ReportMap
		if err := json.Unmarshal(worldGeometry, &m); err != nil {
			return p, err
		}
		m.PrimaryLabel = strings.TrimSpace(v.PrimaryLabel)
		m.SecondaryLabel = strings.TrimSpace(v.SecondaryLabel)
		if m.PrimaryLabel == "" || (len(v.Secondary) > 0 && (m.SecondaryLabel == "" || strings.EqualFold(m.PrimaryLabel, m.SecondaryLabel))) || len([]rune(m.PrimaryLabel)) > 36 || len([]rune(m.SecondaryLabel)) > 36 {
			return p, errors.New("each group needs a distinct descriptive label of 1–36 characters")
		}
		seen := map[string]bool{}
		for i, group := range [][]string{v.Primary, v.Secondary} {
			for _, country := range group {
				code := strings.ToUpper(strings.TrimSpace(country))
				if _, point := m.Dots[code]; !point && m.Countries[code] == "" {
					return p, fmt.Errorf("country %q unavailable at 110m resolution, use a table instead", code)
				}
				if seen[code] {
					return p, fmt.Errorf("duplicate country %s", code)
				}
				seen[code] = true
				if i == 0 {
					m.Primary = append(m.Primary, code)
				} else {
					m.Secondary = append(m.Secondary, code)
				}
			}
		}
		p = PoCCapturePayload{Language: "world-map", Code: v.Title, WidthPx: 1200, WorldMap: &m}
	default:
		return p, errors.New("unknown illustration mode")
	}
	return p, nil
}

// A reference establishes provenance, not independent verification of the
// supplied excerpt or geography. The normal client approval gate still applies.
type ReportVisualStore interface {
	ValidateReportVisualRef(taskID, artifactID int64, ref, excerpt string) error
	InsertREPoCMedia(PoCMedia) (*PoCMedia, error)
}

func SaveReportVisual(ctx context.Context, store ReportVisualStore, taskID int64, dir, base, kind string, v ReportVisual) (*PoCMedia, error) {
	p, err := v.payload(kind)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVisualInput, err)
	}
	var excerpt string
	if kind == "snippet" {
		excerpt = p.Code
	}
	if err = store.ValidateReportVisualRef(taskID, v.ArtifactID, v.EvidenceRef, excerpt); err != nil {
		return nil, err
	}
	png, w, h, err := RenderPoCToPNG(ctx, p, base, "")
	if err != nil {
		return nil, err
	}
	file, err := WritePoCPNGFile(dir, "", v.Title, png)
	if err != nil {
		return nil, err
	}
	media := PoCMedia{TaskID: taskID, Title: v.Title, Description: v.Description, BehaviorGroup: v.BehaviorGroup, SourceTool: "report_" + kind, Filename: file, MimeType: "image/png", Width: w, Height: h, EvidenceRef: v.EvidenceRef}
	if v.ArtifactID > 0 {
		media.ArtifactID = &v.ArtifactID
	}
	saved, err := store.InsertREPoCMedia(media)
	if err != nil {
		_ = os.Remove(filepath.Join(dir, file))
	}
	return saved, err
}
