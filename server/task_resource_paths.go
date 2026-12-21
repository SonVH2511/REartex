package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

// TaskDiskResource describes one task-owned filesystem location governed by the
// unified Archive / Restore / Delete resource registry.
type TaskDiskResource struct {
	Kind       string                 // workspace | spill | transcript | re_task_dir | re_solver_jobs | ida_overlay
	Lifecycle  pgdb.ResourceLifecycle // must_preserve | regenerable_cache | ephemeral
	Source     string                 // live path under dataDir
	ArchiveRel string                 // relative path inside archive payload/ (e.g. "files/re_task_dir")
}

// enumerateTaskDiskResources is the SINGLE source of truth used by Archive,
// Restore, and Delete(DeleteFiles=true) so no per-task directory can be archived
// without deletion or deleted without archiving.
//
// Shared content-addressed stores (artifacts/blobs/<xx>/<sha>.bin and baseline
// artifacts/ida_cache/<xx>/<sha>/sample.i64) are intentionally NOT returned here
// because they are shared across tasks and must never be removed by single-task
// compaction or deletion.
func enumerateTaskDiskResources(dataDir, taskID string, explorationID int64) ([]TaskDiskResource, error) {
	return taskResourcesAt(dataDir, taskID, explorationID, "")
}

// taskResourcesAt discovers the same pairs in both directions. A restore must
// enumerate the extracted tree, since the live paths need not exist yet.
func taskResourcesAt(dataDir, taskID string, explorationID int64, extractedDir string) ([]TaskDiskResource, error) {
	restoring := extractedDir != ""
	readPath := func(live, relative string) string {
		if restoring {
			return filepath.Join(extractedDir, relative)
		}
		return live
	}
	out := []TaskDiskResource{}
	addIfExists := func(kind string, life pgdb.ResourceLifecycle, src, rel string) error {
		if _, err := os.Lstat(readPath(src, rel)); err == nil {
			out = append(out, TaskDiskResource{Kind: kind, Lifecycle: life, Source: src, ArchiveRel: rel})
		} else if !os.IsNotExist(err) {
			return err
		}
		return nil
	}

	// 1. Primary task workspace (tasks/<id>, includes uploads/, main/, i<N>/)
	if err := addIfExists(
		"workspace", pgdb.LifecycleMustPreserve,
		filepath.Join(dataDir, "tasks", taskID),
		filepath.Join("files", "tasks", taskID),
	); err != nil {
		return nil, err
	}

	// 2. Command-output spill directory (spill/tasks/<id>)
	if err := addIfExists(
		"spill", pgdb.LifecycleEphemeral,
		agent.TaskSpillDir(dataDir, taskID),
		filepath.Join("files", "spill", "tasks", taskID),
	); err != nil {
		return nil, err
	}

	// 3. Task-scoped RE directory (tasks/task_<id>, includes pocs/ PNG media)
	reTaskDir := filepath.Join(dataDir, "tasks", "task_"+taskID)
	if err := addIfExists(
		"re_task_dir", pgdb.LifecycleMustPreserve,
		reTaskDir,
		filepath.Join("files", "re_task_dir"),
	); err != nil {
		return nil, err
	}

	// 4. Task-scoped background Python solver jobs & checkpoints (re_solver_jobs/task_<id>)
	solverDir := filepath.Join(dataDir, "re_solver_jobs", "task_"+taskID)
	if err := addIfExists(
		"re_solver_jobs", pgdb.LifecycleMustPreserve,
		solverDir,
		filepath.Join("files", "re_solver_jobs"),
	); err != nil {
		return nil, err
	}

	// 5. Task-isolated IDA .i64 overlays: artifacts/ida_cache/<xx>/<sha>/tasks/task_<id>
	//    Scans only task-specific child directories; baseline sample.i64 is NEVER touched.
	idaCacheRoot := filepath.Join(dataDir, "artifacts", "ida_cache")
	overlayRel := filepath.Join("files", "ida_overlays")
	scanRoot := readPath(idaCacheRoot, overlayRel)
	if buckets, err := os.ReadDir(scanRoot); err == nil {
		for _, b := range buckets {
			if !b.IsDir() {
				continue
			}
			shaDirs, sErr := os.ReadDir(filepath.Join(scanRoot, b.Name()))
			if sErr != nil {
				return nil, sErr
			}
			for _, sd := range shaDirs {
				if !sd.IsDir() {
					continue
				}
				sha := sd.Name()
				overlayDir := filepath.Join(idaCacheRoot, b.Name(), sha, "tasks", "task_"+taskID)
				if err := addIfExists(
					"ida_overlay", pgdb.LifecycleMustPreserve,
					overlayDir,
					filepath.Join(overlayRel, b.Name(), sha),
				); err != nil {
					return nil, err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	// 6. Exploration transcripts (transcripts/exp<expID>-*)
	if restoring || explorationID > 0 {
		transcriptDir := filepath.Join(dataDir, "transcripts")
		transcriptRel := filepath.Join("files", "transcripts")
		entries, err := os.ReadDir(readPath(transcriptDir, transcriptRel))
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		prefix := fmt.Sprintf("exp%d-", explorationID)
		for _, entry := range entries {
			name := entry.Name()
			if !restoring && (!strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl"))) {
				continue
			}
			out = append(out, TaskDiskResource{
				Kind:       "transcript",
				Lifecycle:  pgdb.LifecycleMustPreserve,
				Source:     filepath.Join(transcriptDir, name),
				ArchiveRel: filepath.Join(transcriptRel, name),
			})
		}
	}
	return out, nil
}

// collectArchiveFileDigests walks payload/files and records relative path, byte size,
// and SHA-256 digest for every regular file packed in the archive.
func collectArchiveFileDigests(payloadDir string) ([]pgdb.ArchiveFileDigest, error) {
	filesRoot := filepath.Join(payloadDir, "files")
	if _, err := os.Stat(filesRoot); os.IsNotExist(err) {
		return nil, nil
	}
	var out []pgdb.ArchiveFileDigest
	err := filepath.WalkDir(filesRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		rel, err := filepath.Rel(payloadDir, p)
		if err != nil {
			return err
		}
		out = append(out, pgdb.ArchiveFileDigest{
			RelativePath: filepath.ToSlash(rel),
			Size:         n,
			SHA256:       hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RelativePath < out[j].RelativePath })
	return out, nil
}

// verifyArchiveFileDigests validates every recorded ArchiveFileDigest in extractedDir
// before installing files onto the live data directory.
func verifyArchiveFileDigests(extractedDir string, digests []pgdb.ArchiveFileDigest) error {
	for _, entry := range digests {
		clean := filepath.FromSlash(filepath.Clean("/" + entry.RelativePath))[1:]
		full := filepath.Join(extractedDir, clean)
		f, err := os.Open(full)
		if err != nil {
			return fmt.Errorf("archive file missing (%s): %w", entry.RelativePath, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return fmt.Errorf("read archive file (%s): %w", entry.RelativePath, copyErr)
		}
		if closeErr != nil {
			return closeErr
		}
		gotSHA := hex.EncodeToString(h.Sum(nil))
		if n != entry.Size || gotSHA != entry.SHA256 {
			return fmt.Errorf("archive file digest mismatch (%s): got size=%d sha=%s want size=%d sha=%s",
				entry.RelativePath, n, gotSHA, entry.Size, entry.SHA256)
		}
	}
	return nil
}
