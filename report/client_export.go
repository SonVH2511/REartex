package report

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/re"
)

func diffAssetDigests(approved, live map[string]string) (changed []string, removed []string) {
	for k, exp := range approved {
		got, ok := live[k]
		if !ok {
			removed = append(removed, k)
			continue
		}
		if got != exp {
			changed = append(changed, k)
		}
	}
	for k := range live {
		if _, ok := approved[k]; !ok {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	sort.Strings(removed)
	return changed, removed
}

// ExportStage owns a private directory for the document renderer and the
// same verified bytes for ZIP. Call Cleanup after either renderer finishes.
type ExportStage struct {
	Dir         string
	StagedBytes map[string][]byte
	BundleHash  string
	Warnings    []string
	Cleanup     func()
}

type UnapprovedExportMedia struct {
	Images   []UnapprovedReportAsset
	Warnings []string
}

func (e *UnapprovedExportMedia) Error() string {
	return fmt.Sprintf("Report references %d unapproved internal PoC image(s); approve them for client delivery or remove their references and captions before exporting.", len(e.Images))
}

type ExportAssetConflict struct {
	Changed, Removed              []string
	ExpectedBundle, CurrentBundle string
	Current                       map[string]string
}

func (e *ExportAssetConflict) Error() string {
	return "One or more referenced report images or Flow diagrams changed since approval; review the updated assets and re-approve before exporting."
}

// Verify the complete approved set on delivery. Saving an edited draft
// deliberately has different rules for newly added or removed references.
func (snap *AssetSnapshot) verifyExport(rep *re.ClientReport, expected string) (string, error) {
	if len(snap.Unapproved) > 0 {
		return "", &UnapprovedExportMedia{snap.Unapproved, snap.Warnings}
	}
	expected = strings.TrimSpace(expected)
	live := re.ClientReportBundleHash(rep.Language, rep.Title, rep.Markdown, snap.Digests)
	changed, removed := diffAssetDigests(rep.ApprovedAssets, snap.Digests)
	if len(changed) > 0 || len(removed) > 0 || (expected != "" && expected != live) {
		if expected == "" {
			expected = rep.BundleHash
		}
		return "", &ExportAssetConflict{changed, removed, expected, live, snap.Digests}
	}
	return live, nil
}

// StageClientExport verifies and materializes a single immutable snapshot.
// No database transaction spans rendering. Draft mode never relaxes approval.
func StageClientExport(ctx context.Context, pg *db.DB, pocDir string, rep *re.ClientReport, expected string) (*ExportStage, error) {
	snap, err := SnapshotReportAssets(rep.TaskID, pg, pocDir, rep.Markdown)
	if err != nil {
		return nil, err
	}
	live, err := snap.verifyExport(rep, expected)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "artex-rep-assets-*")
	if err != nil {
		return nil, err
	}
	stage := &ExportStage{
		Dir: dir, BundleHash: live, Warnings: snap.Warnings,
		StagedBytes: make(map[string][]byte, len(snap.StagedPoCBytes)+2),
		Cleanup:     func() { _ = os.RemoveAll(dir) },
	}
	assets := filepath.Join(dir, "assets")
	if err = os.MkdirAll(assets, 0o755); err != nil {
		stage.Cleanup()
		return nil, err
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(assets, name), data, 0o600); err != nil {
			// A partial file must never be mistaken for an embedded image.
			_ = os.Remove(filepath.Join(assets, name))
			stage.Warnings = append(stage.Warnings, fmt.Sprintf("%s write failed: %v", name, err))
			return
		}
		stage.StagedBytes[name] = data
	}
	for name, data := range snap.StagedPoCBytes {
		write(name, data)
	}
	flow := func(base, svg string, needSVG, needPNG bool) {
		if svg == "" {
			return
		}
		if needSVG {
			write(base+".svg", []byte(svg))
		}
		if !needPNG {
			return
		}
		png, err := re.RenderFlowSVGToPNG(ctx, svg, "")
		if err != nil {
			stage.Warnings = append(stage.Warnings, fmt.Sprintf("%s.png render failed: %v", base, err))
		} else if len(png) == 0 {
			stage.Warnings = append(stage.Warnings, base+".png render returned empty image")
		} else {
			write(base+".png", png)
		}
	}
	flow("flow", snap.FlowSVG, snap.NeedFlowSVG, snap.NeedFlowPNG)
	flow("report_flow", snap.ReportFlowSVG, snap.NeedReportFlowSVG, snap.NeedReportFlowPNG)
	return stage, nil
}
