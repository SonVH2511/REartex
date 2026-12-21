package re

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

var imageRevision = regexp.MustCompile(`^[0-9a-f]{32}-[0-9a-f]{64}$`)

// The nonce is the compare-and-swap token, even for identical successive images.
// The digest protects reads of the immutable file independently of the report.
func WritePoCRevision(dir string, data []byte) (string, error) {
	return writePoCRevision(dir, data, (*os.File).Write)
}

func writePoCRevision(dir string, data []byte, write func(*os.File, []byte) (int, error)) (string, error) {
	if dir == "" || len(data) == 0 {
		return "", errors.New("missing image directory or bytes")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	version := fmt.Sprintf("%x-%x", nonce, sha256.Sum256(data))
	root := filepath.Join(dir, ".versions")
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(root, ".poc-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = write(f, data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	if err = os.Rename(tmp, filepath.Join(root, version)); err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{root, dir} {
			folder, err := os.Open(path)
			if err != nil {
				return "", err
			}
			err = folder.Sync()
			folder.Close()
			if err != nil {
				return "", err
			}
		}
	}
	return version, nil
}

func ReadPoCImage(dir string, p PoCMedia) ([]byte, error) {
	if p.ImageVersion == "" {
		if !filepath.IsLocal(p.Filename) || filepath.Base(p.Filename) != p.Filename {
			return nil, errors.New("invalid legacy image filename")
		}
		return os.ReadFile(filepath.Join(dir, p.Filename))
	}
	if !imageRevision.MatchString(p.ImageVersion) {
		return nil, errors.New("invalid image revision")
	}
	data, err := os.ReadFile(filepath.Join(dir, ".versions", p.ImageVersion))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != p.ImageVersion[33:] {
		return nil, errors.New("image digest mismatch")
	}
	return data, nil
}

// Start the grace period when the pointer moves, not when the file was created.
// Legacy files may have external references and are never swept by filename.
func RetirePoCRevision(dir, version string) error {
	if version == "" {
		return nil
	}
	if !imageRevision.MatchString(version) {
		return errors.New("invalid image revision")
	}
	now := time.Now()
	err := os.Chtimes(filepath.Join(dir, ".versions", version), now, now)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// Called under the same per-task transaction lock as publication. The grace
// period lets in-flight previews/exports finish reading their old snapshots.
func SweepPoCRevisions(dir string, live map[string]bool) error {
	root := filepath.Join(dir, ".versions")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	for _, entry := range entries {
		name := entry.Name()
		tmp, _ := filepath.Match(".poc-*.tmp", name)
		if live[name] || (!tmp && !imageRevision.MatchString(name)) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.ModTime().Before(cutoff) {
			if err := os.Remove(filepath.Join(root, name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}
