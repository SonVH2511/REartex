package re

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// MaxArtifactBytes caps default single-artifact ingestion (512 MiB, aligned with server workspace upload cap).
const MaxArtifactBytes = 512 << 20

// HardMaxArtifactBytes bounds optional ARTEX_RE_MAX_ARTIFACT_MB overrides (2 GiB)
// so large HTML/disassembly listings (e.g. 865 MiB IDA HTML exports) can be ingested when opted in.
const HardMaxArtifactBytes = 2048 << 20

// EffectiveMaxArtifactBytes returns the active artifact ingestion ceiling in bytes:
// defaults to MaxArtifactBytes (512 MiB), overridable via ARTEX_RE_MAX_ARTIFACT_MB (64..2048).
func EffectiveMaxArtifactBytes() int64 {
	raw := strings.TrimSpace(os.Getenv("ARTEX_RE_MAX_ARTIFACT_MB"))
	if raw == "" {
		return MaxArtifactBytes
	}
	mb, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || mb <= 0 {
		return MaxArtifactBytes
	}
	if mb < 64 {
		mb = 64
	}
	if mb > HardMaxArtifactBytes>>20 {
		mb = HardMaxArtifactBytes >> 20
	}
	return mb << 20
}

const (
	// blobVaultMagic prefixes encrypted-at-rest quarantine blobs ("ARTXQB01" + 16-byte IV + AES-256-CTR ciphertext).
	// Storing malware samples under a seekable quarantine envelope prevents host AV (e.g., Windows Defender)
	// from silently quarantining files inside data/artifacts/blobs/ while preserving O(1) random-access ReadRange
	// and full backward compatibility with legacy plaintext .bin blobs.
	blobVaultMagic      = "ARTXQB01"
	blobVaultIVSize     = 16
	blobVaultHeaderSize = len(blobVaultMagic) + blobVaultIVSize // 24 bytes
)

var blobVaultKey = sha256.Sum256([]byte("REartex-Quarantine-Envelope-v1-Static-At-Rest"))

func blobVaultEncryptionEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_BLOB_VAULT")))
	return v != "plain" && v != "off" && v != "0" && v != "false"
}

// addCounter128 returns a big-endian 128-bit counter incremented by blocks (matching Go's cipher.NewCTR).
func addCounter128(iv []byte, blocks uint64) [16]byte {
	var out [16]byte
	copy(out[:], iv[:16])
	hi := binary.BigEndian.Uint64(out[0:8])
	lo := binary.BigEndian.Uint64(out[8:16])
	newLo := lo + blocks
	if newLo < lo {
		hi++
	}
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], newLo)
	return out
}

// BlobReader provides transparent streaming (io.Reader) and O(1) seekable (io.ReaderAt)
// plaintext access over both encrypted-at-rest ARTXQB01 vault blobs and legacy plaintext blobs.
type BlobReader struct {
	f           *os.File
	encrypted   bool
	iv          [16]byte
	block       cipher.Block
	stream      cipher.Stream
	logicalSize int64
	diskSize    int64
	pos         int64
}

// OpenBlobReader opens an artifact blob on disk, transparently detecting ARTXQB01 quarantine encryption.
func OpenBlobReader(path string) (*BlobReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	br := &BlobReader{
		f:           f,
		logicalSize: st.Size(),
		diskSize:    st.Size(),
	}
	if st.Size() >= int64(blobVaultHeaderSize) {
		var hdr [blobVaultHeaderSize]byte
		if n, rErr := f.ReadAt(hdr[:], 0); rErr == nil && n == blobVaultHeaderSize && bytes.Equal(hdr[:len(blobVaultMagic)], []byte(blobVaultMagic)) {
			blk, cErr := aes.NewCipher(blobVaultKey[:])
			if cErr != nil {
				_ = f.Close()
				return nil, cErr
			}
			br.encrypted = true
			copy(br.iv[:], hdr[len(blobVaultMagic):])
			br.block = blk
			br.stream = cipher.NewCTR(blk, br.iv[:])
			br.logicalSize = st.Size() - int64(blobVaultHeaderSize)
			if _, sErr := f.Seek(int64(blobVaultHeaderSize), io.SeekStart); sErr != nil {
				_ = f.Close()
				return nil, sErr
			}
		}
	}
	return br, nil
}

// Close closes the underlying file descriptor.
func (r *BlobReader) Close() error {
	if r == nil || r.f == nil {
		return nil
	}
	return r.f.Close()
}

// Size returns the logical plaintext byte length of the artifact.
func (r *BlobReader) Size() int64 {
	if r == nil {
		return 0
	}
	return r.logicalSize
}

// DiskSize returns the raw on-disk byte length (including vault header if encrypted).
func (r *BlobReader) DiskSize() int64 {
	if r == nil {
		return 0
	}
	return r.diskSize
}

// IsEncrypted reports whether the underlying blob is stored in ARTXQB01 quarantine format.
func (r *BlobReader) IsEncrypted() bool {
	return r != nil && r.encrypted
}

// Read implements sequential plaintext streaming.
func (r *BlobReader) Read(p []byte) (int, error) {
	n, err := r.f.Read(p)
	if n > 0 {
		if r.encrypted {
			r.stream.XORKeyStream(p[:n], p[:n])
		}
		r.pos += int64(n)
	}
	return n, err
}

// ReadAt reads len(p) logical plaintext bytes starting at off in O(1) time without reading preceding bytes.
func (r *BlobReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative blob offset")
	}
	if off >= r.logicalSize {
		return 0, io.EOF
	}
	if !r.encrypted {
		return r.f.ReadAt(p, off)
	}
	maxRead := r.logicalSize - off
	target := p
	if int64(len(target)) > maxRead {
		target = p[:maxRead]
	}
	n, err := r.f.ReadAt(target, int64(blobVaultHeaderSize)+off)
	if n > 0 {
		blockIdx := uint64(off / aes.BlockSize)
		withinBlock := int(off % aes.BlockSize)
		ctrIV := addCounter128(r.iv[:], blockIdx)
		stream := cipher.NewCTR(r.block, ctrIV[:])
		if withinBlock > 0 {
			var skip [aes.BlockSize]byte
			stream.XORKeyStream(skip[:withinBlock], skip[:withinBlock])
		}
		stream.XORKeyStream(target[:n], target[:n])
	}
	if err == nil && n < len(p) {
		return n, io.EOF
	}
	return n, err
}

// ReadBlobBytes reads the full decrypted plaintext bytes of a blob file (vault or legacy).
func ReadBlobBytes(path string) ([]byte, error) {
	br, err := OpenBlobReader(path)
	if err != nil {
		return nil, err
	}
	defer br.Close()
	return io.ReadAll(br)
}

// BlobLogicalSize returns the logical plaintext size of a blob file without reading its body.
func BlobLogicalSize(path string) (int64, error) {
	br, err := OpenBlobReader(path)
	if err != nil {
		return 0, err
	}
	sz := br.Size()
	_ = br.Close()
	return sz, nil
}

// PrepareReadableBlobForTool returns a filesystem path containing plaintext bytes for external
// static CLI tools (IDA, JADX, dnSpy, DIE, Rizin, LLVM, Ghidra, UPX, 7-Zip, Python solver).
// For legacy plaintext blobs it returns blobPath directly with a no-op cleanup; for ARTXQB01
// encrypted-at-rest blobs it decrypts into an isolated temp file and cleans it up via cleanup().
func PrepareReadableBlobForTool(blobPath, extHint string) (readablePath string, cleanup func(), err error) {
	noop := func() {}
	br, err := OpenBlobReader(blobPath)
	if err != nil {
		return "", noop, err
	}
	if !br.IsEncrypted() {
		_ = br.Close()
		return blobPath, noop, nil
	}
	defer br.Close()

	tmpDir, err := MkdirScratchForBlob(blobPath, "artex-mat-*")
	if err != nil {
		return "", noop, err
	}
	cleanExt := strings.TrimSpace(extHint)
	if cleanExt != "" && !strings.HasPrefix(cleanExt, ".") {
		cleanExt = "." + cleanExt
	}
	if cleanExt == "" {
		cleanExt = filepath.Ext(blobPath)
		if cleanExt == "" {
			cleanExt = ".bin"
		}
	}
	base := strings.TrimSuffix(filepath.Base(blobPath), filepath.Ext(blobPath))
	if base == "" {
		base = "sample"
	}
	outPath := filepath.Join(tmpDir, base+cleanExt)
	outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", noop, err
	}
	if _, err := io.Copy(outFile, br); err != nil {
		_ = outFile.Close()
		_ = os.RemoveAll(tmpDir)
		return "", noop, err
	}
	if err := outFile.Close(); err != nil {
		_ = os.RemoveAll(tmpDir)
		return "", noop, err
	}
	return outPath, func() { _ = os.RemoveAll(tmpDir) }, nil
}

type verifiedBlobEntry struct {
	logicalSize int64
	diskSize    int64
	modTimeNano int64
}

// BlobStore manages immutable, content-addressed binary blobs on disk under
// <Dir>/blobs/<2hex>/<sha256>.bin (Proposal §§8, 9: original artifacts stay
// unmodified and read-only for reproducible provenance verification).
// By default new blobs are stored encrypted-at-rest using the seekable ARTXQB01
// quarantine envelope so host AV does not silently delete stored malware samples.
type BlobStore struct {
	Dir string

	verifiedMu sync.RWMutex
	verified   map[string]verifiedBlobEntry
}

// NewBlobStore constructs a content-addressed read-only artifact store rooted at dir.
func NewBlobStore(dir string) *BlobStore {
	return &BlobStore{
		Dir:      dir,
		verified: make(map[string]verifiedBlobEntry),
	}
}

// BlobPath returns the deterministic path for a validated lowercase SHA-256 hex digest.
func (s *BlobStore) BlobPath(sha256Hex string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if len(h) != 64 {
		return "", errors.New("invalid artifact sha256 length")
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", errors.New("invalid artifact sha256 hex")
	}
	return filepath.Join(s.Dir, "blobs", h[:2], h+".bin"), nil
}

// Put writes r atomically into the content-addressed store (encrypted-at-rest by default),
// enforces read-only file permissions, and returns the verified plaintext SHA-256 digest and logical size.
func (s *BlobStore) Put(r io.Reader) (sha256Hex string, size int64, err error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return "", 0, errors.New("artifact blob store directory is not configured")
	}
	stageDir := filepath.Join(s.Dir, ".staging")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(stageDir, "artifact-")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	defer func() {
		tmp.Close()
		_ = os.Remove(tmpName)
	}()

	var dstWriter io.Writer = tmp
	if blobVaultEncryptionEnabled() {
		var iv [blobVaultIVSize]byte
		if _, rErr := rand.Read(iv[:]); rErr != nil {
			return "", 0, fmt.Errorf("generate vault iv: %w", rErr)
		}
		blk, cErr := aes.NewCipher(blobVaultKey[:])
		if cErr != nil {
			return "", 0, cErr
		}
		var hdr [blobVaultHeaderSize]byte
		copy(hdr[:len(blobVaultMagic)], blobVaultMagic)
		copy(hdr[len(blobVaultMagic):], iv[:])
		if _, wErr := tmp.Write(hdr[:]); wErr != nil {
			return "", 0, wErr
		}
		dstWriter = &cipher.StreamWriter{
			S: cipher.NewCTR(blk, iv[:]),
			W: tmp,
		}
	}

	hasher := sha256.New()
	maxBytes := EffectiveMaxArtifactBytes()
	limited := io.LimitReader(r, maxBytes+1)
	n, err := io.Copy(io.MultiWriter(dstWriter, hasher), limited)
	if err != nil {
		return "", 0, err
	}
	if n > maxBytes {
		return "", 0, fmt.Errorf("artifact exceeds maximum size (%d MiB; set ARTEX_RE_MAX_ARTIFACT_MB up to %d to override)", maxBytes>>20, HardMaxArtifactBytes>>20)
	}
	if err := tmp.Sync(); err != nil {
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}

	sha256Hex = hex.EncodeToString(hasher.Sum(nil))
	dest, err := s.BlobPath(sha256Hex)
	if err != nil {
		return "", 0, err
	}

	if existingSize, szErr := BlobLogicalSize(dest); szErr == nil {
		if existingSize != n {
			return "", 0, fmt.Errorf("existing artifact blob size mismatch for %s", sha256Hex)
		}
		return sha256Hex, n, nil
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		return "", 0, err
	}
	// Mark stored artifact read-only (0444) so neither tools nor subprocesses can mutate or execute it.
	_ = os.Chmod(dest, 0o444)
	return sha256Hex, n, nil
}

func (s *BlobStore) recordVerified(sha256Hex string, logicalSize, diskSize, modTimeNano int64) {
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	s.verifiedMu.Lock()
	if s.verified == nil {
		s.verified = make(map[string]verifiedBlobEntry)
	}
	s.verified[h] = verifiedBlobEntry{
		logicalSize: logicalSize,
		diskSize:    diskSize,
		modTimeNano: modTimeNano,
	}
	s.verifiedMu.Unlock()
}

// VerifyOnce streams and SHA-256-verifies a stored immutable blob once per (sha256, diskSize, mtime),
// avoiding repeated full-file hashing on warm range reads while immediately re-verifying if
// file size or modification time ever changes. Returns logical plaintext size.
func (s *BlobStore) VerifyOnce(sha256Hex string) (path string, size int64, verifiedBytes int64, err error) {
	p, err := s.BlobPath(sha256Hex)
	if err != nil {
		return "", 0, 0, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", 0, 0, err
	}
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	s.verifiedMu.RLock()
	cached, ok := s.verified[h]
	s.verifiedMu.RUnlock()
	if ok && cached.diskSize == st.Size() && cached.modTimeNano == st.ModTime().UnixNano() {
		return p, cached.logicalSize, 0, nil
	}

	br, err := OpenBlobReader(p)
	if err != nil {
		return "", 0, 0, err
	}
	defer br.Close()
	hasher := sha256.New()
	n, err := io.Copy(hasher, br)
	if err != nil {
		return "", 0, 0, err
	}
	if hex.EncodeToString(hasher.Sum(nil)) != h {
		return "", 0, n, fmt.Errorf("artifact integrity check failed for %s", sha256Hex)
	}
	s.recordVerified(h, br.Size(), st.Size(), st.ModTime().UnixNano())
	return p, br.Size(), n, nil
}

// ReadRange reads a bounded plaintext slice [offset, offset+length) directly via O(1) seekable ReadAt
// after ensuring the blob has been SHA-256-verified (streaming verify once on cold cache, stat-only on warm cache).
func (s *BlobStore) ReadRange(sha256Hex string, offset int64, length int) (data []byte, fileSize int64, diskBytesRead int64, err error) {
	p, sz, verBytes, err := s.VerifyOnce(sha256Hex)
	if err != nil {
		return nil, 0, verBytes, err
	}
	if offset < 0 || offset >= sz {
		return nil, sz, verBytes, fmt.Errorf("file offset 0x%x out of range (size 0x%x)", offset, sz)
	}
	if length <= 0 {
		return []byte{}, sz, verBytes, nil
	}
	avail := sz - offset
	if int64(length) > avail {
		length = int(avail)
	}
	br, err := OpenBlobReader(p)
	if err != nil {
		return nil, sz, verBytes, err
	}
	defer br.Close()
	buf := make([]byte, length)
	n, rErr := br.ReadAt(buf, offset)
	if rErr != nil && !errors.Is(rErr, io.EOF) {
		return nil, sz, verBytes + int64(n), rErr
	}
	return buf[:n], sz, verBytes + int64(n), nil
}

// ReadVerified reads and SHA-256-verifies a stored artifact's immutable plaintext bytes.
func (s *BlobStore) ReadVerified(sha256Hex string) ([]byte, error) {
	p, err := s.BlobPath(sha256Hex)
	if err != nil {
		return nil, err
	}
	st, statErr := os.Stat(p)
	data, err := ReadBlobBytes(p)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	h := strings.ToLower(strings.TrimSpace(sha256Hex))
	if hex.EncodeToString(sum[:]) != h {
		return nil, fmt.Errorf("artifact integrity check failed for %s", sha256Hex)
	}
	if statErr == nil {
		s.recordVerified(h, int64(len(data)), st.Size(), st.ModTime().UnixNano())
	}
	return data, nil
}
