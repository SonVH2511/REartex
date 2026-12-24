package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

// SaveClientReport is the shared boundary for manual, generated and internal
// writes. Only the server-side snapshot determines what can be pinned.
func SaveClientReport(pg *db.DB, pocDir string, rep re.ClientReport, opts db.ClientReportWrite) (*re.ClientReport, error) {
	snap, err := SnapshotReportAssets(rep.TaskID, pg, pocDir, rep.Markdown)
	if err != nil {
		return nil, err
	}
	rep.ApprovedAssets = snap.Digests
	_, opts.ReferencedAssets = ReferencedMarkdownAssets(rep.Markdown)
	return pg.WriteREClientReport(rep, opts)
}

type UnapprovedReportAsset struct {
	ID           int64  `json:"id"`
	ImageVersion string `json:"image_version,omitempty"`
	Title        string `json:"title"`
	Filename     string `json:"filename"`
	Alt          string `json:"alt,omitempty"`
	Target       string `json:"target,omitempty"`
	Line         int    `json:"line,omitempty"`
	Reason       string `json:"reason"`
}

type AssetSnapshot struct {
	Digests           map[string]string
	StagedPoCBytes    map[string][]byte
	FlowSVG           string
	ReportFlowSVG     string
	NeedFlowPNG       bool
	NeedFlowSVG       bool
	NeedReportFlowPNG bool
	NeedReportFlowSVG bool
	Unapproved        []UnapprovedReportAsset
	Warnings          []string
}

func sha256BytesHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SnapshotReportAssets inspects every local image referenced by markdown,
// separates unapproved internal PoCs from client-approved assets, reads each approved
// PoC byte slice once into memory, and computes deterministic content digests covering
// both PoC file bytes and the canonical FlowGraph SVG.
func SnapshotReportAssets(taskID int64, pg *db.DB, pocDir, markdown string) (*AssetSnapshot, error) {
	refs := ParseMarkdownImageRefs(markdown)
	firstRefByBase := make(map[string]MarkdownImageRef, len(refs))
	orderedBases := make([]string, 0, len(refs))
	for _, ref := range refs {
		if _, seen := firstRefByBase[ref.Basename]; !seen {
			firstRefByBase[ref.Basename] = ref
			orderedBases = append(orderedBases, ref.Basename)
		}
	}

	pocs, err := pg.ListREPoCMedia(taskID)
	if err != nil {
		return nil, fmt.Errorf("list PoC media failed: %w", err)
	}
	pocByBase := make(map[string]re.PoCMedia, len(pocs))
	for _, p := range pocs {
		pocByBase[filepath.Base(p.Filename)] = p
	}

	snap := &AssetSnapshot{
		Digests:        make(map[string]string),
		StagedPoCBytes: make(map[string][]byte),
	}

	for _, base := range orderedBases {
		if base == "flow.png" {
			snap.NeedFlowPNG = true
			continue
		}
		if base == "flow.svg" {
			snap.NeedFlowSVG = true
			continue
		}
		if base == "report_flow.png" {
			snap.NeedReportFlowPNG = true
			continue
		}
		if base == "report_flow.svg" {
			snap.NeedReportFlowSVG = true
			continue
		}
		poc, exists := pocByBase[base]
		if !exists {
			continue
		}
		if !poc.ClientApproved {
			ref := firstRefByBase[base]
			snap.Unapproved = append(snap.Unapproved, UnapprovedReportAsset{
				ID:           poc.ID,
				ImageVersion: poc.ImageVersion,
				Title:        poc.Title,
				Filename:     base,
				Alt:          ref.Alt,
				Target:       ref.Target,
				Line:         ref.Line,
				Reason:       "PoC is marked internal/unapproved for client delivery; approve it or remove the image reference and caption before exporting",
			})
			continue
		}
		data, rErr := re.ReadPoCImage(pocDir, poc)
		if rErr != nil {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("poc %s unreadable: %v", base, rErr))
			continue
		}
		if len(data) == 0 {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("poc %s is empty", base))
			continue
		}
		snap.Digests[base] = "sha256:" + sha256BytesHex(data)
		snap.StagedPoCBytes[base] = data
	}

	if snap.NeedReportFlowPNG || snap.NeedReportFlowSVG || snap.NeedFlowPNG || snap.NeedFlowSVG {
		clientFlowOpts := re.FlowRenderOptions{HideEvidenceBadges: true}
		rfRec, rfSVG, rfErr := pg.GetREReportFlowGraph(taskID)
		if rfErr != nil {
			return nil, fmt.Errorf("load report flow graph failed: %w", rfErr)
		}
		if rfRec != nil && (len(rfRec.Graph.Stages) > 0 || re.IsCustomFlowSVG(rfSVG)) {
			if !re.IsCurrentFlowSVGWithOptions(rfSVG, clientFlowOpts) {
				rfSVG = re.RenderFlowGraphSVGWithOptions(rfRec.Graph, clientFlowOpts)
			}
			snap.ReportFlowSVG = rfSVG
			rfDigest := "report-flow-svg-sha256:" + sha256BytesHex([]byte(rfSVG))
			if snap.NeedReportFlowPNG {
				snap.Digests["report_flow.png"] = rfDigest
			}
			if snap.NeedReportFlowSVG {
				snap.Digests["report_flow.svg"] = rfDigest
			}
		}
		if snap.NeedFlowPNG || snap.NeedFlowSVG {
			// When a dedicated Report Flow exists, legacy assets/flow.png|svg also binds to
			// Report Flow so edits in Binary Topology Execution Flow never mutate report assets.
			if snap.ReportFlowSVG != "" {
				snap.FlowSVG = snap.ReportFlowSVG
				flowDigest := "report-flow-svg-sha256:" + sha256BytesHex([]byte(snap.FlowSVG))
				if snap.NeedFlowPNG {
					snap.Digests["flow.png"] = flowDigest
				}
				if snap.NeedFlowSVG {
					snap.Digests["flow.svg"] = flowDigest
				}
			} else {
				fg, svg, fErr := pg.GetREFlowGraph(taskID)
				if fErr != nil {
					return nil, fmt.Errorf("load flow graph failed: %w", fErr)
				}
				if fg != nil && len(fg.Stages) > 0 {
					if !re.IsCurrentFlowSVGWithOptions(svg, clientFlowOpts) {
						svg = re.RenderFlowGraphSVGWithOptions(*fg, clientFlowOpts)
					}
					snap.FlowSVG = svg
					flowDigest := "flow-svg-sha256:" + sha256BytesHex([]byte(svg))
					if snap.NeedFlowPNG {
						snap.Digests["flow.png"] = flowDigest
					}
					if snap.NeedFlowSVG {
						snap.Digests["flow.svg"] = flowDigest
					}
				}
			}
		}
	}
	return snap, nil
}
