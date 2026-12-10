package re

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParse7ZipSltListingAndBudgetChecks(t *testing.T) {
	sample := strings.Join([]string{
		"Path = folder",
		"Folder = +",
		"Size = 0",
		"",
		"Path = folder/a.bin",
		"Folder = -",
		"Size = 1024",
		"Attributes = A",
		"",
		"Path = folder/b.bin",
		"Folder = -",
		"Size = 2048",
		"Attributes = A",
		"",
	}, "\n")

	entries := Parse7ZipSltListing([]byte(sample))
	if len(entries) != 3 {
		t.Fatalf("expected 3 entries, got %d: %+v", len(entries), entries)
	}
	if !entries[0].IsDir || entries[1].Size != 1024 || entries[2].Size != 2048 {
		t.Fatalf("unexpected parsed entries: %+v", entries)
	}

	if err := checkArchiveListingBudget(entries, ArchiveExtractBudget{MaxFiles: 5, MaxTotalBytes: 4096, MaxSingleFileBytes: 4096}); err != nil {
		t.Fatalf("expected within budget, got %v", err)
	}

	var bErr *ErrArchiveBudgetExceeded
	if err := checkArchiveListingBudget(entries, ArchiveExtractBudget{MaxFiles: 1, MaxTotalBytes: 4096, MaxSingleFileBytes: 4096}); !errors.As(err, &bErr) {
		t.Fatalf("expected file-count budget error, got %v", err)
	}
	if err := checkArchiveListingBudget(entries, ArchiveExtractBudget{MaxFiles: 5, MaxTotalBytes: 2500, MaxSingleFileBytes: 2500}); !errors.As(err, &bErr) {
		t.Fatalf("expected total-bytes budget error, got %v", err)
	}
	if err := checkArchiveListingBudget(entries, ArchiveExtractBudget{MaxFiles: 5, MaxTotalBytes: 4096, MaxSingleFileBytes: 1500}); !errors.As(err, &bErr) {
		t.Fatalf("expected single-file budget error, got %v", err)
	}
	if err := checkArchiveListingBudget([]ArchiveListingEntry{{Path: "../escape.bin", Size: 10, KnownSize: true}}, DefaultArchiveExtractBudget()); !errors.As(err, &bErr) {
		t.Fatalf("expected path traversal rejection, got %v", err)
	}
}

func makeBenignZip(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "benign.zip")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractArchiveWithBudget_EnforcesLimitsAndCleansScratch(t *testing.T) {
	scratch := t.TempDir()
	zipPath := makeBenignZip(t, map[string][]byte{
		"one.bin": bytes.Repeat([]byte("A"), 2048),
		"two.bin": bytes.Repeat([]byte("B"), 2048),
		"sub.bin": bytes.Repeat([]byte("C"), 2048),
	})

	// Directory collection enforces budget even without external 7z binary.
	rawDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(rawDir, "a.bin"), bytes.Repeat([]byte("X"), 1024), 0o600)
	_ = os.WriteFile(filepath.Join(rawDir, "b.bin"), bytes.Repeat([]byte("Y"), 1024), 0o600)
	var bErr *ErrArchiveBudgetExceeded
	if _, err := ExtractArchiveWithBudget(context.Background(), rawDir, "", ArchiveExtractBudget{
		MaxFiles: 5, MaxTotalBytes: 1500, MaxSingleFileBytes: 1500,
	}); !errors.As(err, &bErr) {
		t.Fatalf("directory budget check expected *ErrArchiveBudgetExceeded, got %v", err)
	}

	if _, ok := Find7ZipBinary(); !ok {
		t.Skip("7z binary not installed on host; skipping live 7z budget subtests")
	}

	// 1. Generous budget succeeds
	items, err := ExtractArchiveWithBudget(context.Background(), zipPath, "", ArchiveExtractBudget{
		MaxFiles: 10, MaxTotalBytes: 64 * 1024, MaxSingleFileBytes: 16 * 1024, ScratchRoot: scratch,
	})
	if err != nil || len(items) != 3 {
		t.Fatalf("expected 3 extracted files within budget, got len=%d err=%v", len(items), err)
	}

	// 2. Tiny byte budget rejects cleanly and leaves ZERO temp dirs
	if _, err := ExtractArchiveWithBudget(context.Background(), zipPath, "", ArchiveExtractBudget{
		MaxFiles: 10, MaxTotalBytes: 3000, MaxSingleFileBytes: 3000, ScratchRoot: scratch,
	}); !errors.As(err, &bErr) {
		t.Fatalf("expected *ErrArchiveBudgetExceeded for byte limit, got %v", err)
	}

	// 3. Tiny file-count budget rejects cleanly and leaves ZERO temp dirs
	if _, err := ExtractArchiveWithBudget(context.Background(), zipPath, "", ArchiveExtractBudget{
		MaxFiles: 2, MaxTotalBytes: 64 * 1024, MaxSingleFileBytes: 16 * 1024, ScratchRoot: scratch,
	}); !errors.As(err, &bErr) {
		t.Fatalf("expected *ErrArchiveBudgetExceeded for file-count limit, got %v", err)
	}

	leftovers, err := os.ReadDir(scratch)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("expected scratch dir cleaned after budget rejection, found %d entries", len(leftovers))
	}
}
