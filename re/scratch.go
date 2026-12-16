package re

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	scratchRootMu         sync.RWMutex
	configuredScratchRoot string
)

// SetScratchRoot configures the default parent directory for temporary RE
// staging directories (archive extraction, encrypted blob materialization,
// Python solver workspaces, and static analyzer scratch). Keeping scratch
// inside the application's data directory (e.g. <dataDir>/staging) avoids
// writing live malware bytes into the host OS %TEMP% folder outside AV
// exclusions. Pass an empty string to clear the override.
func SetScratchRoot(dir string) {
	cleaned := strings.TrimSpace(dir)
	if cleaned != "" {
		if abs, err := filepath.Abs(cleaned); err == nil {
			cleaned = abs
		}
	}
	scratchRootMu.Lock()
	configuredScratchRoot = cleaned
	scratchRootMu.Unlock()
}

// ConfiguredScratchRoot returns the configured process-wide scratch root
// (or empty string if none is set).
func ConfiguredScratchRoot() string {
	scratchRootMu.RLock()
	defer scratchRootMu.RUnlock()
	return configuredScratchRoot
}

// blobArtifactsStagingDir derives <artifactsRoot>/.staging when blobPath lives
// under <artifactsRoot>/blobs/<xx>/<sha>.bin (the immutable BlobStore layout).
func blobArtifactsStagingDir(blobPath string) string {
	p := strings.TrimSpace(blobPath)
	if p == "" {
		return ""
	}
	parent2 := filepath.Dir(filepath.Dir(p))
	if strings.EqualFold(filepath.Base(parent2), "blobs") {
		artifactsRoot := filepath.Dir(parent2)
		if artifactsRoot != "" && artifactsRoot != "." && artifactsRoot != string(filepath.Separator) {
			return filepath.Join(artifactsRoot, ".staging")
		}
	}
	return ""
}

// ScratchRoot resolves the parent directory for RE scratch files:
//  1. ARTEX_RE_SCRATCH_DIR environment variable (explicit operator override)
//  2. Process-configured scratch root set via SetScratchRoot (e.g. <dataDir>/staging)
//  3. Empty string (defers to os.TempDir() for standalone tests/CLI tools)
func ScratchRoot() string {
	if envDir := strings.TrimSpace(os.Getenv("ARTEX_RE_SCRATCH_DIR")); envDir != "" {
		if abs, err := filepath.Abs(envDir); err == nil {
			return abs
		}
		return envDir
	}
	return ConfiguredScratchRoot()
}

// ScratchRootForBlob resolves the parent directory for RE scratch associated
// with blobPath:
//  1. ARTEX_RE_SCRATCH_DIR environment variable
//  2. <artifactsRoot>/.staging when blobPath is inside a BlobStore (.../blobs/<xx>/<sha>.bin)
//  3. Process-configured scratch root (e.g. <dataDir>/staging)
//  4. Empty string (defers to os.TempDir())
func ScratchRootForBlob(blobPath string) string {
	if envDir := strings.TrimSpace(os.Getenv("ARTEX_RE_SCRATCH_DIR")); envDir != "" {
		if abs, err := filepath.Abs(envDir); err == nil {
			return abs
		}
		return envDir
	}
	if blobStage := blobArtifactsStagingDir(blobPath); blobStage != "" {
		return blobStage
	}
	return ConfiguredScratchRoot()
}

func ensureScratchDir(parent string) (string, error) {
	parent = strings.TrimSpace(parent)
	if parent == "" {
		return "", nil
	}
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return "", fmt.Errorf("create RE scratch root %s: %w", parent, err)
	}
	return parent, nil
}

// MkdirScratch creates an isolated temporary directory under ScratchRoot().
func MkdirScratch(pattern string) (string, error) {
	return MkdirScratchIn(ScratchRoot(), pattern)
}

// MkdirScratchForBlob creates an isolated temporary directory under ScratchRootForBlob(blobPath).
func MkdirScratchForBlob(blobPath, pattern string) (string, error) {
	return MkdirScratchIn(ScratchRootForBlob(blobPath), pattern)
}

// MkdirScratchIn creates an isolated temporary directory under parent (or os.TempDir() if parent is empty).
func MkdirScratchIn(parent, pattern string) (string, error) {
	dir, err := ensureScratchDir(parent)
	if err != nil {
		return "", err
	}
	return os.MkdirTemp(dir, pattern)
}

// CreateScratchFileForBlob creates an isolated temporary file under ScratchRootForBlob(blobPath).
func CreateScratchFileForBlob(blobPath, pattern string) (*os.File, error) {
	dir, err := ensureScratchDir(ScratchRootForBlob(blobPath))
	if err != nil {
		return nil, err
	}
	return os.CreateTemp(dir, pattern)
}

// tempDirEnv returns TEMP/TMP/TMPDIR environment overrides pointing at a
// dedicated child directory inside scratchDir so external static tools (7z,
// IDA, Ghidra, UPX, JADX, dnSpy, Python solver) do not spill temporary malware
// files into the host OS %TEMP% folder.
func tempDirEnv(scratchDir string) []string {
	sub := filepath.Join(scratchDir, "tmp")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		sub = scratchDir
	}
	return []string{
		"TEMP=" + sub,
		"TMP=" + sub,
		"TMPDIR=" + sub,
	}
}
