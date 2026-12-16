package re

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ArchiveExtractBudget bounds file count and uncompressed disk scratch usage BEFORE
// and DURING external 7z extraction so archives cannot exhaust temp storage.
type ArchiveExtractBudget struct {
	MaxFiles           int
	MaxTotalBytes      int64
	MaxSingleFileBytes int64
	ScratchRoot        string // optional parent directory for isolated artex-7z-* temp dirs (defaults to ScratchRootForBlob / ScratchRoot / os.TempDir())
}

// DefaultArchiveExtractBudget returns the standard static-ingestion extraction limits.
// Operators can override the single-file extraction cap via ARTEX_ARCHIVE_MAX_FILE_BYTES
// (bytes) or ARTEX_ARCHIVE_MAX_FILE_MB (MiB), or scale both total and single-file caps
// via ARTEX_RE_MAX_ARTIFACT_MB (MiB) when large single-file exports (such as >512 MiB
// IDA HTML listings inside .rar/.7z/.zip) must be unpacked.
func DefaultArchiveExtractBudget() ArchiveExtractBudget {
	maxTotal := EffectiveMaxArtifactBytes()
	maxSingle := int64(256 << 20)
	if maxTotal > MaxArtifactBytes {
		maxSingle = maxTotal
	}
	if raw := strings.TrimSpace(os.Getenv("ARTEX_ARCHIVE_MAX_FILE_BYTES")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= (1<<20) {
			maxSingle = v
		}
	} else if raw := strings.TrimSpace(os.Getenv("ARTEX_ARCHIVE_MAX_FILE_MB")); raw != "" {
		if mb, err := strconv.ParseInt(raw, 10, 64); err == nil && mb >= 1 {
			maxSingle = mb << 20
		}
	}
	if maxSingle > maxTotal {
		maxTotal = maxSingle
	}
	return ArchiveExtractBudget{
		MaxFiles:           40,
		MaxTotalBytes:      maxTotal,
		MaxSingleFileBytes: maxSingle,
	}
}

func (b ArchiveExtractBudget) normalized() ArchiveExtractBudget {
	def := DefaultArchiveExtractBudget()
	if b.MaxFiles <= 0 {
		b.MaxFiles = def.MaxFiles
	}
	if b.MaxTotalBytes <= 0 {
		b.MaxTotalBytes = def.MaxTotalBytes
	}
	if b.MaxSingleFileBytes <= 0 {
		b.MaxSingleFileBytes = def.MaxSingleFileBytes
	}
	if b.MaxSingleFileBytes > b.MaxTotalBytes {
		b.MaxSingleFileBytes = b.MaxTotalBytes
	}
	return b
}

// ErrArchiveBudgetExceeded indicates an archive violates file-count, single-file,
// total uncompressed, or live scratch-disk limits during extraction.
type ErrArchiveBudgetExceeded struct {
	Phase  string // precheck | scratch | collect
	Reason string
}

func (e *ErrArchiveBudgetExceeded) Error() string {
	return fmt.Sprintf(
		"archive extraction budget exceeded (%s): %s [non-retryable: do NOT retry re_extract_archive, do NOT invoke 7z/unrar via subprocess, and do NOT run disassemblers on the archive container; use existing imported symbols/annotations/facts/flow instead, or raise ARTEX_ARCHIVE_MAX_FILE_MB / ARTEX_ARCHIVE_MAX_FILE_BYTES / ARTEX_RE_MAX_ARTIFACT_MB]",
		e.Phase, e.Reason,
	)
}

// ArchiveListingEntry holds metadata parsed from `7z l -slt` output before extracting.
type ArchiveListingEntry struct {
	Path      string
	Size      int64
	KnownSize bool
	IsDir     bool
	IsSymlink bool
}

// Parse7ZipSltListing parses `7z l -slt` technical listing stanzas into entries.
func Parse7ZipSltListing(raw []byte) []ArchiveListingEntry {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var entries []ArchiveListingEntry
	var cur *ArchiveListingEntry
	inEntries := false

	flush := func() {
		if cur != nil && cur.Path != "" {
			entries = append(entries, *cur)
		}
		cur = nil
	}
	for _, line := range lines {
		st := strings.TrimSpace(line)
		if strings.HasPrefix(st, "----------") {
			inEntries = true
			flush()
			continue
		}
		if st == "" {
			if inEntries {
				flush()
			}
			continue
		}
		if !inEntries {
			// `-ba` omits the header separator and starts directly with `Path = ...`
			if strings.HasPrefix(st, "Path = ") {
				inEntries = true
			} else {
				continue
			}
		}
		eq := strings.Index(st, " = ")
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(st[:eq])
		v := strings.TrimSpace(st[eq+3:])
		switch k {
		case "Path":
			flush()
			cur = &ArchiveListingEntry{Path: v}
		case "Size":
			if cur != nil && v != "" {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
					cur.Size = n
					cur.KnownSize = true
				}
			}
		case "Folder":
			if cur != nil && v == "+" {
				cur.IsDir = true
			}
		case "Attributes":
			if cur != nil {
				low := strings.ToLower(v)
				if strings.HasPrefix(v, "D") {
					cur.IsDir = true
				}
				if strings.HasPrefix(low, "l") || strings.Contains(low, "reparse") {
					cur.IsSymlink = true
				}
			}
		case "Symbolic Link":
			if cur != nil && v != "" {
				cur.IsSymlink = true
			}
		}
	}
	flush()
	return entries
}

func checkArchiveListingBudget(entries []ArchiveListingEntry, budget ArchiveExtractBudget) error {
	fileCount := 0
	var totalBytes int64
	for _, e := range entries {
		norm := filepath.ToSlash(strings.TrimSpace(e.Path))
		if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
			return &ErrArchiveBudgetExceeded{Phase: "precheck", Reason: fmt.Sprintf("unsafe absolute member path %q", e.Path)}
		}
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return &ErrArchiveBudgetExceeded{Phase: "precheck", Reason: fmt.Sprintf("path traversal member %q", e.Path)}
			}
		}
		if e.IsDir || e.IsSymlink {
			continue
		}
		fileCount++
		if fileCount > budget.MaxFiles {
			return &ErrArchiveBudgetExceeded{
				Phase:  "precheck",
				Reason: fmt.Sprintf("archive contains more than %d files (stopped at entry %d: %s)", budget.MaxFiles, fileCount, e.Path),
			}
		}
		if e.KnownSize {
			if e.Size > budget.MaxSingleFileBytes {
				return &ErrArchiveBudgetExceeded{
					Phase:  "precheck",
					Reason: fmt.Sprintf("member %q uncompressed size %d exceeds single-file limit %d bytes", e.Path, e.Size, budget.MaxSingleFileBytes),
				}
			}
			totalBytes += e.Size
			if totalBytes > budget.MaxTotalBytes {
				return &ErrArchiveBudgetExceeded{
					Phase:  "precheck",
					Reason: fmt.Sprintf("total uncompressed size %d exceeds limit %d bytes", totalBytes, budget.MaxTotalBytes),
				}
			}
		}
	}
	return nil
}

func measureDirUsage(root string) (files int, totalBytes int64, maxFile int64) {
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		files++
		sz := info.Size()
		if sz > 0 {
			totalBytes += sz
			if sz > maxFile {
				maxFile = sz
			}
		}
		return nil
	})
	return files, totalBytes, maxFile
}

// Find7ZipBinary locates 7z / 7zz on the host for universal static archive extraction
// (.7z, .zip with AES-256 password, .rar, .tar.*, .xz, .gz, .iso, .cab, .msi, .nsis).
func Find7ZipBinary() (string, bool) {
	for _, name := range []string{"7z", "7z.exe", "7zz", "7zz.exe"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, true
		}
	}
	if runtime.GOOS == "windows" {
		for _, cand := range []string{
			`C:\Program Files\7-Zip\7z.exe`,
			`C:\Program Files (x86)\7-Zip\7z.exe`,
		} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, true
			}
		}
	}
	return "", false
}

// ExtractArchiveOrFile safely ingests either a single binary file or an archive
// (.7z, .zip, .rar, .tar, .gz, .xz, etc. — optionally password-protected such as
// "infected" or "flare") into memory slices without executing anything.
func ExtractArchiveOrFile(ctx context.Context, srcPath, password string) ([]ExtractedArtifactFile, error) {
	return ExtractArchiveWithBudget(ctx, srcPath, password, DefaultArchiveExtractBudget())
}

// ExtractArchiveWithBudget unpacks srcPath enforcing file-count, single-file, and total
// byte budgets BEFORE (via `7z l -slt`) and DURING extraction (scratch dir monitor),
// always cleaning up its temporary scratch directory before returning.
func ExtractArchiveWithBudget(ctx context.Context, srcPath, password string, budget ArchiveExtractBudget) ([]ExtractedArtifactFile, error) {
	budget = budget.normalized()
	cleanSrc := filepath.Clean(strings.TrimSpace(srcPath))
	st, err := os.Stat(cleanSrc)
	if err != nil {
		return nil, fmt.Errorf("source path unavailable (%s): %w", cleanSrc, err)
	}
	if st.IsDir() {
		// If operator pointed at a directory of challenge files, ingest top-level/nested regular files safely.
		return collectExtractedDirWithBudget(cleanSrc, budget)
	}
	// Transparently materialize ARTXQB01 encrypted-at-rest vault blobs into an isolated temp file.
	origSrc := cleanSrc
	readableSrc, cleanupBlob, prepErr := PrepareReadableBlobForTool(cleanSrc, filepath.Ext(cleanSrc))
	if prepErr != nil {
		return nil, fmt.Errorf("prepare source blob (%s): %w", cleanSrc, prepErr)
	}
	defer cleanupBlob()
	cleanSrc = readableSrc
	st, err = os.Stat(cleanSrc)
	if err != nil {
		return nil, fmt.Errorf("source path unavailable (%s): %w", cleanSrc, err)
	}
	if st.Size() <= 0 {
		return nil, errors.New("source file is empty")
	}
	maxBytes := EffectiveMaxArtifactBytes()
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("source file exceeds %d MiB cap (set ARTEX_RE_MAX_ARTIFACT_MB up to %d to override)", maxBytes>>20, HardMaxArtifactBytes>>20)
	}

	ext := strings.ToLower(filepath.Ext(cleanSrc))
	isLikelyArchive := password != "" || isArchiveExtension(ext)
	if !isLikelyArchive {
		// Also peek magic bytes for 7z / ZIP / RAR / GZIP / XZ when extension is .bin or missing.
		if f, oErr := os.Open(cleanSrc); oErr == nil {
			var hdr [8]byte
			n, _ := f.Read(hdr[:])
			_ = f.Close()
			isLikelyArchive = hasArchiveMagic(hdr[:n])
		}
	}

	if !isLikelyArchive {
		raw, rErr := os.ReadFile(cleanSrc)
		if rErr != nil {
			return nil, rErr
		}
		return []ExtractedArtifactFile{{
			Filename: filepath.Base(cleanSrc),
			Data:     raw,
			Size:     len(raw),
		}}, nil
	}

	sevenZip, ok := Find7ZipBinary()
	if !ok {
		return nil, errors.New("7z binary not found to unpack archive")
	}

	// Try caller-supplied password first, then common CTF/malware archive passwords ("flare", "infected", "malware", "")
	candidates := []string{password}
	for _, fallback := range []string{"flare", "infected", "malware", "virus", ""} {
		if fallback != password {
			candidates = append(candidates, fallback)
		}
	}

	var lastOut, lastErr []byte
	var lastRunErr error
	for _, pw := range candidates {
		// Phase 1: pre-check uncompressed file count, single-file size, total size & path safety
		// BEFORE writing a single extracted byte to disk!
		listCtx, listCancel := context.WithTimeout(ctx, 20*time.Second)
		listOut, _, listErr := runBoundedCmd(listCtx, sevenZip, "l", "-slt", "-ba", "-y", "-bd", "-p"+pw, cleanSrc)
		listCancel()
		if listErr == nil && len(listOut) > 0 {
			entries := Parse7ZipSltListing(listOut)
			if bErr := checkArchiveListingBudget(entries, budget); bErr != nil {
				return nil, bErr
			}
		}

		// Phase 2: extract into isolated temp directory with live scratch-disk watchdog.
		scratchParent := strings.TrimSpace(budget.ScratchRoot)
		if scratchParent == "" {
			scratchParent = ScratchRootForBlob(origSrc)
		}
		tmpDir, mErr := MkdirScratchIn(scratchParent, "artex-7z-*")
		if mErr != nil {
			return nil, mErr
		}
		outDir := filepath.Join(tmpDir, "out")
		if mErr := os.MkdirAll(outDir, 0o700); mErr != nil {
			_ = os.RemoveAll(tmpDir)
			return nil, mErr
		}
		runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		var scratchExceeded atomic.Bool
		var scratchReason atomic.Value
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			tk := time.NewTicker(40 * time.Millisecond)
			defer tk.Stop()
			for {
				select {
				case <-runCtx.Done():
					return
				case <-tk.C:
					fc, tb, mf := measureDirUsage(outDir)
					if fc > budget.MaxFiles {
						scratchReason.Store(fmt.Sprintf("scratch file count %d exceeded limit %d", fc, budget.MaxFiles))
						scratchExceeded.Store(true)
						cancel()
						return
					}
					if mf > budget.MaxSingleFileBytes {
						scratchReason.Store(fmt.Sprintf("scratch single file %d exceeded limit %d bytes", mf, budget.MaxSingleFileBytes))
						scratchExceeded.Store(true)
						cancel()
						return
					}
					if tb > budget.MaxTotalBytes {
						scratchReason.Store(fmt.Sprintf("scratch bytes %d exceeded limit %d bytes", tb, budget.MaxTotalBytes))
						scratchExceeded.Store(true)
						cancel()
						return
					}
				}
			}
		}()

		args := []string{"x", cleanSrc, "-o" + outDir, "-y", "-bd", "-snl-", "-p" + pw}
		out, stderr, runErr := runBoundedCmdEnv(runCtx, tempDirEnv(tmpDir), sevenZip, args...)
		cancel()
		<-watchDone

		if scratchExceeded.Load() {
			_ = os.RemoveAll(tmpDir)
			reason, _ := scratchReason.Load().(string)
			return nil, &ErrArchiveBudgetExceeded{Phase: "scratch", Reason: reason}
		}

		if runErr == nil {
			items, walkErr := collectExtractedDirWithBudget(outDir, budget)
			_ = os.RemoveAll(tmpDir)
			var bErr *ErrArchiveBudgetExceeded
			if errors.As(walkErr, &bErr) {
				return nil, walkErr
			}
			if len(items) > 0 {
				return items, nil
			}
			if walkErr != nil {
				lastRunErr = walkErr
			}
		} else {
			_ = os.RemoveAll(tmpDir)
			lastOut, lastErr, lastRunErr = out, stderr, runErr
		}
	}
	return nil, fmt.Errorf("archive extraction failed (wrong password or corrupt archive?): %v (%s %s)",
		lastRunErr, trimSnippet(lastOut, 300), trimSnippet(lastErr, 300))
}

func collectExtractedDir(root string, maxFiles int) ([]ExtractedArtifactFile, error) {
	b := DefaultArchiveExtractBudget()
	if maxFiles > 0 {
		b.MaxFiles = maxFiles
	}
	return collectExtractedDirWithBudget(root, b)
}

func collectExtractedDirWithBudget(root string, budget ArchiveExtractBudget) ([]ExtractedArtifactFile, error) {
	budget = budget.normalized()
	var out []ExtractedArtifactFile
	var totalBytes int64
	var budgetErr error
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || d.IsDir() {
			return nil
		}
		if len(out) >= budget.MaxFiles {
			budgetErr = &ErrArchiveBudgetExceeded{
				Phase:  "collect",
				Reason: fmt.Sprintf("extracted file count exceeded limit %d", budget.MaxFiles),
			}
			return fs.SkipAll
		}
		rel, rErr := filepath.Rel(root, path)
		if rErr != nil || strings.HasPrefix(rel, "..") {
			return nil
		}
		info, iErr := d.Info()
		if iErr != nil || info.Size() <= 0 {
			return nil
		}
		if info.Size() > budget.MaxSingleFileBytes {
			budgetErr = &ErrArchiveBudgetExceeded{
				Phase:  "collect",
				Reason: fmt.Sprintf("member %q size %d exceeded single-file limit %d bytes", rel, info.Size(), budget.MaxSingleFileBytes),
			}
			return fs.SkipAll
		}
		if totalBytes+info.Size() > budget.MaxTotalBytes {
			budgetErr = &ErrArchiveBudgetExceeded{
				Phase:  "collect",
				Reason: fmt.Sprintf("total extracted size %d exceeded limit %d bytes", totalBytes+info.Size(), budget.MaxTotalBytes),
			}
			return fs.SkipAll
		}
		raw, fErr := os.ReadFile(path)
		if fErr != nil || len(raw) == 0 {
			return nil
		}
		totalBytes += int64(len(raw))
		// Keep nested relative path flattened safely for clarity (e.g. "bin__NeonOutRun" or basename when unique).
		displayName := strings.ReplaceAll(filepath.ToSlash(rel), "/", "__")
		out = append(out, ExtractedArtifactFile{
			Filename: displayName,
			Data:     raw,
			Size:     len(raw),
		})
		return nil
	})
	if budgetErr != nil {
		return nil, budgetErr
	}
	return out, err
}

func isArchiveExtension(ext string) bool {
	switch ext {
	case ".7z", ".zip", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".cab":
		return true
	default:
		return false
	}
}

func hasArchiveMagic(hdr []byte) bool {
	if len(hdr) >= 6 && hdr[0] == '7' && hdr[1] == 'z' && hdr[2] == 0xBC && hdr[3] == 0xAF && hdr[4] == 0x27 && hdr[5] == 0x1C {
		return true // 7z
	}
	if len(hdr) >= 4 && hdr[0] == 'P' && hdr[1] == 'K' && hdr[2] == 0x03 && hdr[3] == 0x04 {
		// Note: APK/JAR/MSIX are also PK\x03\x04, handled by extension check above when no password is given
		return false
	}
	if len(hdr) >= 6 && hdr[0] == 'R' && hdr[1] == 'a' && hdr[2] == 'r' && hdr[3] == '!' {
		return true // RAR
	}
	return false
}
