package re

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	idaSessionMaxOpen     = 3
	idaSessionIdleTTL     = 5 * time.Minute
	idaSessionStartWait   = 25 * time.Second
	idaSessionDefaultExec = 30 * time.Second
	idaSessionMaxExec     = 90 * time.Second
	idaSessionMaxScript   = 32 * 1024
)

var (
	validEnumNameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,127}$`)
	cpythonPycRe    = regexp.MustCompile(`cpython-3(\d{1,2})\.pyc$`)
)

// NormalizeIDBNumFormat validates and normalizes a set_num_format value:
// char | hex | dec | bin | oct | default | enum:<EnumOrMemberName>.
func NormalizeIDBNumFormat(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	low := strings.ToLower(trimmed)
	switch low {
	case "char", "hex", "dec", "bin", "oct", "default":
		return low, true
	}
	if strings.HasPrefix(low, "enum:") {
		spec := strings.TrimSpace(trimmed[5:])
		if validEnumNameRe.MatchString(spec) {
			return "enum:" + spec, true
		}
	}
	return "", false
}

// IDASessionExecRequest describes a bounded IDAPython command executed inside
// REartex's managed persistent headless `idalib` session for a task's `.i64`.
type IDASessionExecRequest struct {
	Script     string   `json:"script"`
	Mutate     bool     `json:"mutate,omitempty"`
	RefreshVAs []string `json:"refresh_vas,omitempty"`
	Note       string   `json:"note,omitempty"`
	TimeoutSec int      `json:"timeout_sec,omitempty"`
}

// IDASessionExecResult is returned by ExecIDASessionScriptForTask.
type IDASessionExecResult struct {
	OK             bool      `json:"ok"`
	Error          string    `json:"error,omitempty"`
	Stdout         string    `json:"stdout,omitempty"`
	Stderr         string    `json:"stderr,omitempty"`
	Saved          bool      `json:"saved"`
	SaveError      string    `json:"save_error,omitempty"`
	Symbols        []Symbol  `json:"symbols,omitempty"`
	RefreshedCount int       `json:"refreshed_count"`
	ElapsedMs      int64     `json:"elapsed_ms"`
	BackendMode    string    `json:"backend_mode"`
	IDAVersion     string    `json:"ida_version,omitempty"`
}

// IDASessionStatus summarizes one live persistent headless `idalib` session.
type IDASessionStatus struct {
	Key        string    `json:"key"`
	TaskID     int64     `json:"task_id"`
	IDAVersion string    `json:"ida_version,omitempty"`
	HexRays    bool      `json:"hexrays"`
	FuncCount  int       `json:"func_count"`
	OpCount    int       `json:"op_count"`
	StartedAt  time.Time `json:"started_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	IdleSec    int64     `json:"idle_sec"`
}

type idalibRuntime struct {
	checked    bool
	available  bool
	idaDir     string
	pythonPath string
	pythonBin  string
	pythonArgs []string
	reason     string
}

type idaSession struct {
	key         string
	baseDir     string
	taskID      int64
	workI64     string
	sessionDir  string
	sourceMtime time.Time
	sourceSize  int64

	cmd        *exec.Cmd
	stdin      io.WriteCloser
	stdout     *bufio.Reader
	stderrTail *cappedTailBuffer

	idaVersion string
	hexrays    bool
	funcCount  int
	opCount    int
	startedAt  time.Time
	lastUsedAt time.Time

	callMu sync.Mutex
	closed bool
}

type cappedTailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newCappedTailBuffer(max int) *cappedTailBuffer {
	return &cappedTailBuffer{max: max}
}

func (b *cappedTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		b.buf = append([]byte(nil), b.buf[len(b.buf)-b.max:]...)
	}
	return len(p), nil
}

func (b *cappedTailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.TrimSpace(string(b.buf))
}

type idaSessionPool struct {
	mu         sync.Mutex
	rtMu       sync.Mutex
	rt         idalibRuntime
	sessions   map[string]*idaSession
	reaperStop chan struct{}
}

var defaultIDASessions = &idaSessionPool{
	sessions: make(map[string]*idaSession),
}

// ResetIDALibDetection clears the cached idalib probe (e.g. after updating Tool Manager paths).
func ResetIDALibDetection() {
	defaultIDASessions.rtMu.Lock()
	defaultIDASessions.rt = idalibRuntime{}
	defaultIDASessions.rtMu.Unlock()
}

// IDALibRuntimeInfo returns diagnostic metadata about headless idalib availability.
func IDALibRuntimeInfo() map[string]any {
	rt := defaultIDASessions.detectRuntime()
	info := map[string]any{
		"available": rt.available,
		"ida_dir":   rt.idaDir,
		"reason":    rt.reason,
	}
	if rt.available {
		cmdStr := rt.pythonBin
		if len(rt.pythonArgs) > 0 {
			cmdStr += " " + strings.Join(rt.pythonArgs, " ")
		}
		info["python"] = cmdStr
	}
	return info
}

// ListIDASessions returns live persistent idalib sessions (optionally filtered to taskID > 0).
func ListIDASessions(taskID int64) []IDASessionStatus {
	defaultIDASessions.evictIdle()
	defaultIDASessions.mu.Lock()
	defer defaultIDASessions.mu.Unlock()
	now := time.Now()
	out := make([]IDASessionStatus, 0, len(defaultIDASessions.sessions))
	for _, s := range defaultIDASessions.sessions {
		if taskID > 0 && s.taskID != taskID {
			continue
		}
		out = append(out, IDASessionStatus{
			Key:        s.key,
			TaskID:     s.taskID,
			IDAVersion: s.idaVersion,
			HexRays:    s.hexrays,
			FuncCount:  s.funcCount,
			OpCount:    s.opCount,
			StartedAt:  s.startedAt,
			LastUsedAt: s.lastUsedAt,
			IdleSec:    int64(now.Sub(s.lastUsedAt).Seconds()),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastUsedAt.After(out[j].LastUsedAt) })
	return out
}

// InvalidateIDASession closes any warm idalib session for the given blob & task.
func InvalidateIDASession(blobPath string, taskID int64) {
	baseDir, _, _, _, err := resolveTaskIDBCachePaths(blobPath, taskID)
	if err != nil {
		return
	}
	invalidateIDASessionByBaseDir(baseDir, taskID)
}

func invalidateIDASessionByBaseDir(baseDir string, taskID int64) {
	key := sessionPoolKey(baseDir, taskID)
	defaultIDASessions.mu.Lock()
	sess, ok := defaultIDASessions.sessions[key]
	if ok {
		delete(defaultIDASessions.sessions, key)
	}
	defaultIDASessions.mu.Unlock()
	if ok && sess != nil {
		sess.close()
	}
}

// InvalidateIDASessionsForTask closes all warm idalib sessions belonging to taskID.
func InvalidateIDASessionsForTask(taskID int64) {
	if taskID <= 0 {
		return
	}
	var victims []*idaSession
	defaultIDASessions.mu.Lock()
	for k, s := range defaultIDASessions.sessions {
		if s.taskID == taskID {
			victims = append(victims, s)
			delete(defaultIDASessions.sessions, k)
		}
	}
	defaultIDASessions.mu.Unlock()
	for _, s := range victims {
		s.close()
	}
}

// CloseAllIDASessions cleanly terminates every open headless idalib worker.
func CloseAllIDASessions() {
	var victims []*idaSession
	defaultIDASessions.mu.Lock()
	if defaultIDASessions.reaperStop != nil {
		close(defaultIDASessions.reaperStop)
		defaultIDASessions.reaperStop = nil
	}
	for k, s := range defaultIDASessions.sessions {
		victims = append(victims, s)
		delete(defaultIDASessions.sessions, k)
	}
	defaultIDASessions.mu.Unlock()
	for _, s := range victims {
		s.close()
	}
}

func sessionPoolKey(baseDir string, taskID int64) string {
	return fmt.Sprintf("%s|task_%d", filepath.Clean(baseDir), taskID)
}

func (p *idaSessionPool) ensureReaperLocked() {
	if p.reaperStop != nil {
		return
	}
	stop := make(chan struct{})
	p.reaperStop = stop
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				p.evictIdle()
			}
		}
	}()
}

func (p *idaSessionPool) evictIdle() {
	now := time.Now()
	var victims []*idaSession
	p.mu.Lock()
	for k, s := range p.sessions {
		if now.Sub(s.lastUsedAt) >= idaSessionIdleTTL {
			victims = append(victims, s)
			delete(p.sessions, k)
		}
	}
	p.mu.Unlock()
	for _, s := range victims {
		s.close()
	}
}

func (p *idaSessionPool) detectRuntime() idalibRuntime {
	p.rtMu.Lock()
	defer p.rtMu.Unlock()
	if p.rt.checked {
		return p.rt
	}
	res := idalibRuntime{checked: true}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_DISABLE_IDALIB")), "1") ||
		strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_DISABLE_IDALIB")), "true") {
		res.reason = "disabled by ARTEX_DISABLE_IDALIB"
		p.rt = res
		return res
	}
	bin, ok := FindProviderBinary("ida")
	if !ok {
		res.reason = "IDA headless binary (idat64) not configured"
		p.rt = res
		return res
	}
	idaDir := filepath.Dir(bin)
	res.idaDir = idaDir
	libName := "libidalib.so"
	switch runtime.GOOS {
	case "windows":
		libName = "idalib.dll"
	case "darwin":
		libName = "libidalib.dylib"
	}
	if _, err := os.Stat(filepath.Join(idaDir, libName)); err != nil {
		res.reason = fmt.Sprintf("%s not found in %s (requires IDA 9.0+)", libName, idaDir)
		p.rt = res
		return res
	}
	pyPath := filepath.Join(idaDir, "idalib", "python")
	if st, err := os.Stat(filepath.Join(pyPath, "idapro")); err != nil || !st.IsDir() {
		res.reason = fmt.Sprintf("idalib python package not found under %s", pyPath)
		p.rt = res
		return res
	}
	res.pythonPath = pyPath

	type pyCand struct {
		bin  string
		args []string
	}
	var cands []pyCand
	if explicit := strings.TrimSpace(os.Getenv("ARTEX_IDALIB_PYTHON")); explicit != "" {
		cands = append(cands, pyCand{bin: explicit})
	}
	// Inspect IDA's own python/__pycache__/*.pyc to discover the exact CPython minor version it links against!
	if pyMinor := detectIDAPythonMinor(idaDir); pyMinor != "" {
		if runtime.GOOS == "windows" {
			cands = append(cands, pyCand{bin: "py", args: []string{"-3." + pyMinor}})
			cands = append(cands, pyCand{bin: "python3." + pyMinor})
		} else {
			cands = append(cands, pyCand{bin: "python3." + pyMinor})
		}
	}
	if runtime.GOOS == "windows" {
		for _, v := range []string{"-3.14", "-3.13", "-3.12", "-3.11"} {
			cands = append(cands, pyCand{bin: "py", args: []string{v}})
		}
		cands = append(cands, pyCand{bin: "python"}, pyCand{bin: "python3"})
	} else {
		for _, nm := range []string{"python3.14", "python3.13", "python3.12", "python3.11", "python3", "python"} {
			cands = append(cands, pyCand{bin: nm})
		}
	}

	seen := map[string]bool{}
	var lastErr string
	for _, c := range cands {
		sig := c.bin + "|" + strings.Join(c.args, " ")
		if seen[sig] {
			continue
		}
		seen[sig] = true
		resolved, lErr := exec.LookPath(c.bin)
		if lErr != nil {
			continue
		}
		if err := probeIDALibPython(resolved, c.args, idaDir, pyPath); err == nil {
			res.available = true
			res.pythonBin = resolved
			res.pythonArgs = c.args
			res.reason = "ready"
			p.rt = res
			return res
		} else {
			lastErr = fmt.Sprintf("%s %v: %v", c.bin, c.args, err)
		}
	}
	if lastErr == "" {
		res.reason = "no Python 3 interpreter found for idalib"
	} else {
		res.reason = "idalib Python probe failed (" + lastErr + ")"
	}
	p.rt = res
	return res
}

func detectIDAPythonMinor(idaDir string) string {
	entries, err := os.ReadDir(filepath.Join(idaDir, "python", "__pycache__"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if m := cpythonPycRe.FindStringSubmatch(e.Name()); len(m) == 2 {
			return m[1]
		}
	}
	return ""
}

func probeIDALibPython(pythonBin string, pythonArgs []string, idaDir, pyPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	args := append(append([]string{}, pythonArgs...), "-c", "import idapro; print('ARTEX_IDALIB_OK')")
	cmd := exec.CommandContext(ctx, pythonBin, args...)
	HideCmdWindow(cmd)
	cleanUsr, err := os.MkdirTemp("", "artex-idalib-probe-*")
	if err == nil {
		defer os.RemoveAll(cleanUsr)
	}
	env := append(os.Environ(),
		"IDADIR="+idaDir,
		"PYTHONPATH="+joinPythonPath(pyPath, os.Getenv("PYTHONPATH")),
	)
	if cleanUsr != "" {
		env = append(env, "IDAUSR="+cleanUsr)
	}
	cmd.Env = env
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		return fmt.Errorf("%v (%s)", runErr, trimLogTail(out, 240))
	}
	if !bytes.Contains(out, []byte("ARTEX_IDALIB_OK")) {
		return fmt.Errorf("missing probe marker: %s", trimLogTail(out, 200))
	}
	return nil
}

func joinPythonPath(first, existing string) string {
	if strings.TrimSpace(existing) == "" {
		return first
	}
	return first + string(os.PathListSeparator) + existing
}

func (p *idaSessionPool) getOrOpen(ctx context.Context, baseDir, workI64, blobPath string, taskID int64, scriptDir string) (*idaSession, error) {
	rt := p.detectRuntime()
	if !rt.available {
		return nil, errors.New(rt.reason)
	}
	workerScript, err := locateREScript("ida_session_worker.py", scriptDir)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(workI64)
	if err != nil || st.IsDir() || st.Size() == 0 {
		return nil, errors.New("cached .i64 database not built yet")
	}

	key := sessionPoolKey(baseDir, taskID)
	p.mu.Lock()
	existing := p.sessions[key]
	if existing != nil {
		if existing.closed || existing.sourceSize != st.Size() || !existing.sourceMtime.Equal(st.ModTime()) {
			delete(p.sessions, key)
			p.mu.Unlock()
			existing.close()
		} else {
			existing.lastUsedAt = time.Now()
			p.mu.Unlock()
			return existing, nil
		}
	} else {
		p.mu.Unlock()
	}

	// Open a fresh persistent worker against a private session copy of workI64 so workI64
	// is never file-locked on Windows (atomic commits & archive snapshots remain lock-free).
	sessDir, err := MkdirScratchForBlob(blobPath, "artex-idalib-sess-*")
	if err != nil {
		return nil, err
	}
	sessI64 := filepath.Join(sessDir, "session.i64")
	if err := copyFileAtomic(workI64, sessI64); err != nil {
		_ = os.RemoveAll(sessDir)
		return nil, fmt.Errorf("stage session .i64: %w", err)
	}

	args := append(append([]string{}, rt.pythonArgs...), workerScript, sessI64)
	cmd := exec.Command(rt.pythonBin, args...)
	HideCmdWindow(cmd)
	extraEnv := tempDirEnv(sessDir)
	extraEnv = append(extraEnv,
		"IDADIR="+rt.idaDir,
		"PYTHONPATH="+joinPythonPath(rt.pythonPath, os.Getenv("PYTHONPATH")),
	)
	if cleanUsr := prepareCleanIDAUserDir(baseDir); cleanUsr != "" {
		extraEnv = append(extraEnv, "IDAUSR="+cleanUsr)
	}
	cmd.Env = append(os.Environ(), extraEnv...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = os.RemoveAll(sessDir)
		return nil, err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		_ = os.RemoveAll(sessDir)
		return nil, err
	}
	stderrTail := newCappedTailBuffer(8192)
	cmd.Stderr = stderrTail

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = os.RemoveAll(sessDir)
		return nil, fmt.Errorf("start idalib worker: %w", err)
	}

	sess := &idaSession{
		key:         key,
		baseDir:     baseDir,
		taskID:      taskID,
		workI64:     workI64,
		sessionDir:  sessDir,
		sourceMtime: st.ModTime(),
		sourceSize:  st.Size(),
		cmd:         cmd,
		stdin:       stdin,
		stdout:      bufio.NewReaderSize(stdoutPipe, 256*1024),
		stderrTail:  stderrTail,
		startedAt:   time.Now(),
		lastUsedAt:  time.Now(),
	}

	// Wait for initial {"ready": true, ...} handshake.
	startCtx, cancel := context.WithTimeout(ctx, idaSessionStartWait)
	defer cancel()
	line, rErr := sess.readLineCtx(startCtx)
	if rErr != nil {
		sess.close()
		return nil, fmt.Errorf("idalib worker handshake failed: %w (stderr: %s)", rErr, stderrTail.String())
	}
	var ready struct {
		Ready      bool   `json:"ready"`
		Error      string `json:"error"`
		IDAVersion string `json:"ida_version"`
		HexRays    bool   `json:"hexrays"`
		FuncCount  int    `json:"func_count"`
	}
	if err := json.Unmarshal(line, &ready); err != nil || !ready.Ready {
		sess.close()
		msg := ready.Error
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if strings.Contains(msg, "open_database failed") && taskID > 0 {
			quarantineCorruptIDB(workI64)
			msg += " (corrupted task .i64 quarantined; baseline .i64 is intact)"
		}
		return nil, fmt.Errorf("idalib worker failed to open database: %s (stderr: %s)", msg, stderrTail.String())
	}
	sess.idaVersion = ready.IDAVersion
	sess.hexrays = ready.HexRays
	sess.funcCount = ready.FuncCount

	// Register into LRU pool, evicting the oldest idle session if at capacity.
	var evicted *idaSession
	p.mu.Lock()
	p.ensureReaperLocked()
	if old, dup := p.sessions[key]; dup && old != nil {
		evicted = old
	} else if len(p.sessions) >= idaSessionMaxOpen {
		var oldestKey string
		var oldestTime time.Time
		for k, s := range p.sessions {
			if oldestKey == "" || s.lastUsedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = s.lastUsedAt
			}
		}
		if oldestKey != "" {
			evicted = p.sessions[oldestKey]
			delete(p.sessions, oldestKey)
		}
	}
	p.sessions[key] = sess
	p.mu.Unlock()
	if evicted != nil {
		evicted.close()
	}
	return sess, nil
}

func (p *idaSessionPool) drop(sess *idaSession) {
	if sess == nil {
		return
	}
	p.mu.Lock()
	if cur, ok := p.sessions[sess.key]; ok && cur == sess {
		delete(p.sessions, sess.key)
	}
	p.mu.Unlock()
	sess.close()
}

func (s *idaSession) readLineCtx(ctx context.Context) ([]byte, error) {
	type readRes struct {
		line []byte
		err  error
	}
	ch := make(chan readRes, 1)
	go func() {
		line, err := s.stdout.ReadBytes('\n')
		ch <- readRes{line: bytes.TrimSpace(line), err: err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		if r.err != nil {
			return nil, r.err
		}
		if len(r.line) == 0 {
			return nil, io.EOF
		}
		return r.line, nil
	}
}

func (s *idaSession) call(ctx context.Context, req map[string]any) ([]byte, error) {
	s.callMu.Lock()
	defer s.callMu.Unlock()
	if s.closed {
		return nil, errors.New("idalib session closed")
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	if _, err := s.stdin.Write(payload); err != nil {
		return nil, err
	}
	line, err := s.readLineCtx(ctx)
	if err != nil {
		return nil, err
	}
	s.lastUsedAt = time.Now()
	s.opCount++
	return line, nil
}

func (s *idaSession) close() {
	s.callMu.Lock()
	if s.closed {
		s.callMu.Unlock()
		return
	}
	s.closed = true
	if s.stdin != nil {
		_, _ = s.stdin.Write([]byte("{\"cmd\":\"close\"}\n"))
		_ = s.stdin.Close()
	}
	cmd := s.cmd
	sessDir := s.sessionDir
	s.callMu.Unlock()

	if cmd != nil && cmd.Process != nil {
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	if sessDir != "" {
		_ = os.RemoveAll(sessDir)
	}
}

func (s *idaSession) refreshSourceStat() {
	if st, err := os.Stat(s.workI64); err == nil && !st.IsDir() {
		s.sourceMtime = st.ModTime()
		s.sourceSize = st.Size()
	}
}

// tryApplyIDBOpsViaSession executes ops against the persistent idalib session if available.
// Caller must already hold lockIDAArtifact(baseDir) and have validated workI64.
func tryApplyIDBOpsViaSession(ctx context.Context, baseDir, workDir, workI64, blobPath string, taskID int64, ops []IDBOp, scriptDir string) (*idaMutateScriptResult, error) {
	sess, err := defaultIDASessions.getOrOpen(ctx, baseDir, workI64, blobPath, taskID, scriptDir)
	if err != nil {
		return nil, err
	}
	saveTmp := filepath.Join(workDir, "sample.next.i64")
	_ = os.Remove(saveTmp)
	defer os.Remove(saveTmp)

	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	raw, err := sess.call(callCtx, map[string]any{
		"cmd":           "apply_ops",
		"ops":           ops,
		"save_i64_path": saveTmp,
	})
	if err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("idalib apply_ops RPC failed: %w", err)
	}
	var parsed idaMutateScriptResult
	if err := json.Unmarshal(raw, &parsed); err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("parse idalib apply_ops JSON: %w", err)
	}
	parsed.BackendMode = "idalib_session"
	if parsed.Saved {
		if !isValidIDBFile(saveTmp) {
			parsed.Saved = false
			parsed.Symbols = nil
			parsed.SaveError = "IDA session produced a corrupted staged .i64 (missing Root Node); preserved previous .i64 and reset session"
			defaultIDASessions.drop(sess)
			return &parsed, nil
		}
		if rErr := os.Rename(saveTmp, workI64); rErr != nil {
			parsed.Saved = false
			parsed.Symbols = nil
			parsed.SaveError = fmt.Sprintf("commit staged .i64: %v", rErr)
			defaultIDASessions.drop(sess)
			return &parsed, nil
		}
		sess.refreshSourceStat()
	}
	return &parsed, nil
}

// tryHydrateViaSession decompiles/disassembles targeted VAs in ~15ms using the warm idalib session.
// Caller must already hold lockIDAArtifact(baseDir).
func tryHydrateViaSession(ctx context.Context, baseDir, workI64, blobPath string, taskID int64, am *AddressMap, targets, scriptDir string) (*ImportedAnalysisBundle, error) {
	sess, err := defaultIDASessions.getOrOpen(ctx, baseDir, workI64, blobPath, taskID, scriptDir)
	if err != nil {
		return nil, err
	}
	callCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	raw, err := sess.call(callCtx, map[string]any{
		"cmd":     "hydrate",
		"targets": targets,
	})
	if err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("idalib hydrate RPC failed: %w", err)
	}
	var resp struct {
		OK        bool            `json:"ok"`
		Error     string          `json:"error"`
		ElapsedMs int64           `json:"elapsed_ms"`
		Bundle    json.RawMessage `json:"bundle"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("parse idalib hydrate response: %w", err)
	}
	if !resp.OK || len(resp.Bundle) == 0 {
		return nil, fmt.Errorf("idalib hydrate failed: %s", resp.Error)
	}
	bundle, err := ParseAnalysisImport("ida", resp.Bundle, am)
	if err != nil {
		return nil, err
	}
	if bundle.Summary == nil {
		bundle.Summary = make(map[string]any)
	}
	bundle.Summary["backend_mode"] = "idalib_session"
	bundle.Summary["elapsed_ms"] = resp.ElapsedMs
	bundle.Scope = "partial"
	return bundle, nil
}

// ExecIDASessionScriptForTask executes a bounded IDAPython inspection or mutation script inside
// REartex's managed persistent headless `idalib` session on the task's isolated `.i64` overlay.
func ExecIDASessionScriptForTask(ctx context.Context, blobPath string, taskID int64, req IDASessionExecRequest, scriptDir string) (*IDASessionExecResult, error) {
	script := strings.TrimSpace(req.Script)
	if script == "" {
		return nil, errors.New("script is required")
	}
	if len(script) > idaSessionMaxScript {
		return nil, fmt.Errorf("script exceeds %d bytes limit", idaSessionMaxScript)
	}
	baseDir, baseI64, taskDir, taskI64, err := resolveTaskIDBCachePaths(blobPath, taskID)
	if err != nil {
		return nil, err
	}
	mu := lockIDAArtifact(baseDir)
	defer mu.Unlock()

	workDir, workI64, err := prepareMutateWorkIDB(baseDir, baseI64, taskDir, taskI64, taskID)
	if err != nil {
		return nil, err
	}
	sess, err := defaultIDASessions.getOrOpen(ctx, baseDir, workI64, blobPath, taskID, scriptDir)
	if err != nil {
		return nil, fmt.Errorf("idalib persistent session unavailable: %w", err)
	}

	timeout := idaSessionDefaultExec
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec) * time.Second
		if timeout > idaSessionMaxExec {
			timeout = idaSessionMaxExec
		}
	}

	var saveTmp string
	if req.Mutate {
		saveTmp = filepath.Join(workDir, "sample.next.i64")
		_ = os.Remove(saveTmp)
		defer os.Remove(saveTmp)
	}

	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := sess.call(callCtx, map[string]any{
		"cmd":           "exec_script",
		"script":        script,
		"mutate":        req.Mutate,
		"save_i64_path": saveTmp,
		"refresh_vas":   req.RefreshVAs,
	})
	if err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("idalib exec_script failed: %w", err)
	}

	var res IDASessionExecResult
	if err := json.Unmarshal(raw, &res); err != nil {
		defaultIDASessions.drop(sess)
		return nil, fmt.Errorf("parse idalib exec_script JSON: %w", err)
	}
	res.BackendMode = "idalib_session"
	res.IDAVersion = sess.idaVersion

	if req.Mutate {
		if !res.OK {
			// Script raised an exception mid-mutation: discard in-memory session so partial state never sticks.
			res.Saved = false
			res.Symbols = nil
			res.RefreshedCount = 0
			defaultIDASessions.drop(sess)
			return &res, nil
		}
		if res.Saved {
			if !isValidIDBFile(saveTmp) {
				res.Saved = false
				res.Symbols = nil
				res.RefreshedCount = 0
				res.SaveError = "IDA session produced a corrupted staged .i64 (missing Root Node); preserved previous .i64 and reset session"
				defaultIDASessions.drop(sess)
				return &res, nil
			}
			if rErr := os.Rename(saveTmp, workI64); rErr != nil {
				res.Saved = false
				res.Symbols = nil
				res.RefreshedCount = 0
				res.SaveError = fmt.Sprintf("commit staged .i64: %v", rErr)
				defaultIDASessions.drop(sess)
				return &res, nil
			}
			sess.refreshSourceStat()
		}
	}
	return &res, nil
}
