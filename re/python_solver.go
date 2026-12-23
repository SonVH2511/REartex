package re

import (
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

// SolverIsolationMode controls how RunPythonSolver treats OS-level sandboxing.
type SolverIsolationMode string

const (
	// SolverIsolationAuto uses OS-level Linux bubblewrap (bwrap) when available,
	// else any registered OS credential-drop hook (e.g. server ExecPrivilege),
	// else host temporary-directory execution with explicit unisolated metadata.
	SolverIsolationAuto SolverIsolationMode = "auto"
	// SolverIsolationStrict requires OS-enforced filesystem + network isolation
	// (currently Linux bubblewrap 'bwrap'); it fails closed instead of running
	// host Python when no OS sandbox backend is available.
	SolverIsolationStrict SolverIsolationMode = "strict"
	// SolverIsolationHost explicitly runs host Python in a temporary directory
	// with regex guard, scrubbed environment, and timeout (no OS FS/net jail).
	SolverIsolationHost SolverIsolationMode = "host"
)

// SolverIsolationStatus reports the actual OS-level isolation enforced for
// re_python_solve on the current runtime environment.
type SolverIsolationStatus struct {
	Mode               SolverIsolationMode `json:"mode"`
	Backend            string              `json:"backend"` // bwrap | exec-uid-drop | host-tempdir | unavailable
	OS                 string              `json:"os"`
	FilesystemEnforced bool                `json:"filesystem_enforced"`
	NetworkEnforced    bool                `json:"network_enforced"`
	PrivilegeDropped   bool                `json:"privilege_dropped"`
	Warning            string              `json:"warning,omitempty"`
}

// Summary formats a concise, truthful one-line description for prompts and diagnostics.
func (s SolverIsolationStatus) Summary() string {
	switch s.Backend {
	case "bwrap":
		net := "network shared"
		if s.NetworkEnforced {
			net = "network namespace isolated (--unshare-net)"
		}
		return fmt.Sprintf("OS sandbox active via Linux bubblewrap (bwrap): read-only artifact mounts, writable temp extract dir only, %s", net)
	case "wsl-tempdir":
		return s.Warning
	case "exec-uid-drop":
		return "partial OS isolation via unprivileged UID/GID drop + temp dir + regex guard + timeout (host container filesystem/network not jailed by bwrap; full FS/net isolation depends on outer container policy)"
	default:
		return "host Python in temporary directory with regex process-spawn guard, scrubbed env, and timeout (NO OS-level filesystem or network sandbox on this host; set ARTEX_RE_SOLVER_ISOLATION=strict on Linux with bubblewrap or enforce outer container/OS isolation on shared hosts)"
	}
}

var (
	pyExecHookMu    sync.RWMutex
	pyExecHookLabel string
	pyExecHookFn    func(*exec.Cmd)
)

// SetPythonSolverExecHook registers an optional process-level credential/sandbox
// hook (e.g. server.ExecPrivilege UID/GID drop) applied to non-bwrap solver runs.
func SetPythonSolverExecHook(label string, fn func(*exec.Cmd)) {
	pyExecHookMu.Lock()
	defer pyExecHookMu.Unlock()
	pyExecHookLabel = strings.TrimSpace(label)
	pyExecHookFn = fn
}

func currentPythonExecHook() (string, func(*exec.Cmd)) {
	pyExecHookMu.RLock()
	defer pyExecHookMu.RUnlock()
	return pyExecHookLabel, pyExecHookFn
}

// EffectiveSolverIsolationMode resolves the requested mode (request override ->
// ARTEX_RE_SOLVER_ISOLATION env var -> SolverIsolationAuto).
func EffectiveSolverIsolationMode(reqMode SolverIsolationMode) (SolverIsolationMode, error) {
	raw := strings.ToLower(strings.TrimSpace(string(reqMode)))
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RE_SOLVER_ISOLATION")))
	}
	switch raw {
	case "", "auto":
		return SolverIsolationAuto, nil
	case "strict":
		return SolverIsolationStrict, nil
	case "host":
		return SolverIsolationHost, nil
	default:
		return "", fmt.Errorf("invalid Python solver isolation mode %q (supported: auto, strict, host)", raw)
	}
}

func findBubblewrap() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	p, err := exec.LookPath("bwrap")
	if err != nil {
		return ""
	}
	return p
}

// DiagnosePythonSolverIsolation inspects the current host/deployment and reports
// what isolation boundaries are actually enforced by the OS vs application guards.
func DiagnosePythonSolverIsolation(networkPolicy string) SolverIsolationStatus {
	mode, err := EffectiveSolverIsolationMode("")
	if err != nil {
		mode = SolverIsolationAuto
	}
	return diagnosePythonSolverIsolationWithMode(mode, networkPolicy)
}

func diagnosePythonSolverIsolationWithMode(mode SolverIsolationMode, networkPolicy string) SolverIsolationStatus {
	offline := strings.ToLower(strings.TrimSpace(networkPolicy)) != "restricted"
	st := SolverIsolationStatus{
		Mode: mode,
		OS:   runtime.GOOS,
	}
	if mode != SolverIsolationHost && findBubblewrap() != "" {
		st.Backend = "bwrap"
		st.FilesystemEnforced = true
		st.NetworkEnforced = offline
		return st
	}
	if mode == SolverIsolationStrict {
		st.Backend = "unavailable"
		st.Warning = fmt.Sprintf("strict isolation requested (ARTEX_RE_SOLVER_ISOLATION=strict), but Linux bubblewrap (bwrap) is not available on %s; refusing unisolated host Python execution", runtime.GOOS)
		return st
	}
	return hostIsolation(mode)
}

func alternateIsolation(mode SolverIsolationMode, rt resolvedAltRuntime) SolverIsolationStatus {
	if !rt.WSL {
		return hostIsolation(mode)
	}
	return SolverIsolationStatus{
		Mode: mode, OS: runtime.GOOS, Backend: "wsl-tempdir",
		Warning: fmt.Sprintf("WSL distro %q uses a temporary directory without OS filesystem or network isolation.", rt.WSLDistro),
	}
}

func hostIsolation(mode SolverIsolationMode) SolverIsolationStatus {
	st := SolverIsolationStatus{Mode: mode, OS: runtime.GOOS}
	hookLabel, hookFn := currentPythonExecHook()
	if hookFn != nil {
		st.Backend = "exec-uid-drop"
		if hookLabel != "" {
			st.Backend = hookLabel
		}
		st.PrivilegeDropped = true
		st.Warning = "UID/GID privilege drop is active, but Python runs without a mount/network namespace jail; filesystem read scope and outbound network policy depend on the outer container/OS."
		return st
	}
	st.Backend = "host-tempdir"
	st.Warning = "No OS-level filesystem or network sandbox is enforced by re_python_solve on this host (only regex process-spawn guard, temporary working directory, scrubbed environment, and timeout). Shared or untrusted hosts require outer OS/container isolation or Linux bubblewrap (bwrap) with ARTEX_RE_SOLVER_ISOLATION=strict."
	return st
}

// PythonSolveRequest configures a bounded analytical Python run
// (Z3/SMT, GF(2) linear algebra, Capstone disassembly, Unicorn in-process CPU
// emulation, pefile/LIEF structural parsing, custom VM lifting, or stage extraction).
type PythonSolveRequest struct {
	Script        string              // Python 3 script source
	Runtime       string              // "python" (default) | "sage" (sage --python) | "wsl_python" (WSL Linux Python w/ RE & lattice packages)
	PrimaryBlob   string              // Read-only path to the primary artifact (optional)
	ArtifactBlobs map[string]string   // Map of artifact_id -> read-only blob path
	Timeout       time.Duration       // Default 60s, max 180s (or MaxTimeout when specified by async jobs)
	MaxTimeout    time.Duration       // Optional ceiling override for async solver jobs (defaults to 180s when <=0)
	NetworkPolicy string              // "offline" (default) | "restricted"
	IsolationMode SolverIsolationMode // "" / "auto" | "strict" | "host"
	CheckpointDir string              // Optional persistent read-write checkpoint dir (exposed as ARTEX_CHECKPOINT_DIR)
	JobID         string              // Optional job identifier (exposed as ARTEX_JOB_ID)
	StdoutSink    io.Writer           // Optional live tee writer for stdout while running
	StderrSink    io.Writer           // Optional live tee writer for stderr while running
}

// NormalizeSolverRuntime validates and normalizes the solver runtime selector.
func NormalizeSolverRuntime(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "python", "py", "python3":
		return "python", nil
	case "sage", "sagemath":
		return "sage", nil
	case "wsl_python", "wsl-python", "wsl":
		return "wsl_python", nil
	default:
		return "", fmt.Errorf("invalid solver runtime %q (supported: python, sage, wsl_python)", raw)
	}
}

// PythonSolveResult captures bounded stdout/stderr, actual isolation posture, and extracted child stages.
type PythonSolveResult struct {
	Runtime   string                  `json:"runtime,omitempty"`
	ExitCode  int                     `json:"exit_code"`
	Stdout    string                  `json:"stdout"`
	Stderr    string                  `json:"stderr,omitempty"`
	Truncated bool                    `json:"truncated,omitempty"`
	Extracted []ExtractedArtifactFile `json:"extracted,omitempty"`
	Isolation SolverIsolationStatus   `json:"isolation"`
}

var (
	forbiddenExecRe = regexp.MustCompile(`(?i)\b(os\.startfile|ctypes\.windll\.kernel32\.CreateProcess|subprocess\.(Popen|run|call|check_output|check_call)|os\.(system|popen|execv|execve|execl|spawn))\b`)
	// forbiddenMemLoadRe prevents in-memory native code/DLL/shellcode loading or directly
	// evaluating/executing decoded/downloaded stage bytes (anti-auto-load-into-memory guard).
	forbiddenMemLoadRe = regexp.MustCompile(`(?i)(\bctypes\.(windll|WinDLL|OleDLL|oledll|CFUNCTYPE|WINFUNCTYPE)\b|\bwin32process\b|\bmmap\.PROT_EXEC\b|\bimportlib\.machinery\.ExtensionFileLoader\b|\b(exec|eval)\s*\(\s*(open|pathlib\.Path|urllib|requests|httpx|http\.client|zlib\.decompress|base64\.b64decode|marshal\.loads|compile\s*\())`)
	ctypesCDLLCallRe   = regexp.MustCompile(`(?i)\bctypes\.(CDLL|PyDLL|cdll\.LoadLibrary)\s*\(([^)]*)\)`)
	safeCLibArgRe      = regexp.MustCompile(`(?i)^\s*['"](libc\.so(\.\d+)?|msvcrt(\.dll)?|ucrtbase(\.dll)?|libSystem\.B\.dylib)['"]\s*$`)
	// outboundNetRe enforces network_policy="offline" at the application layer on hosts
	// without OS network namespace isolation (e.g. Windows host-tempdir), while allowing
	// offline parsing helpers like urllib.parse, socket.inet_ntoa, and sqlite3.connect.
	outboundNetRe = regexp.MustCompile(`(?i)\b(urllib\.request\.(urlopen|urlretrieve)|requests\.(get|post|put|delete|head|patch|request|Session)|httpx\.(get|post|put|delete|head|patch|request|Client|AsyncClient)|http\.client\.(HTTPConnection|HTTPSConnection)|socket\.(create_connection|socket)|aiohttp\.ClientSession)\s*\(`)
)

func normalizeSolverNetworkPolicy(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "restricted") {
		return "restricted"
	}
	return "offline"
}

func checkForbiddenPythonScript(code, netPolicy string) error {
	clean := stripPythonComments(code)
	if m := forbiddenExecRe.FindString(clean); m != "" {
		return fmt.Errorf("re_python_solve forbids spawning host OS processes (%s); for .7z/.zip archives or local paths use re_extract_archive, or use py7zr/pyzipper/zipfile/z3/capstone/keystone/triton/pyvex/angr/pefile/elftools/lief/pycryptodome/unicorn in Python", m)
	}
	if m := forbiddenMemLoadRe.FindString(clean); m != "" {
		return fmt.Errorf("re_python_solve forbids loading or executing native/decoded payloads in memory (%s); save raw/decrypted Stage-N bytes to ARTEX_EXTRACT_DIR for static RE instead of auto-loading payloads into memory", strings.TrimSpace(m))
	}
	for _, sub := range ctypesCDLLCallRe.FindAllStringSubmatch(clean, -1) {
		if len(sub) >= 3 && !safeCLibArgRe.MatchString(sub[2]) {
			return fmt.Errorf("re_python_solve forbids loading arbitrary native libraries into memory (%s); write Stage-N binaries to ARTEX_EXTRACT_DIR for static RE instead", strings.TrimSpace(sub[0]))
		}
	}
	if netPolicy != "restricted" {
		if m := outboundNetRe.FindString(clean); m != "" {
			return fmt.Errorf("re_python_solve blocked outbound network call (%s) under network_policy=offline; statically reverse the remote staging protocol and record the passive fetcher script, or set the task RE network_policy to 'restricted' to authorize passive non-executing Stage-N retrieval into ARTEX_EXTRACT_DIR", strings.TrimSpace(m))
		}
	}
	return nil
}

// FindPythonInterpreter locates a local Python 3 interpreter on the host.
func FindPythonInterpreter() (string, error) {
	if entry, ok := selectedTool("python"); ok {
		return entry.Path, checkToolFile(entry.Path)
	}
	return detectPython()
}

func detectPython() (string, error) {
	for _, name := range []string{"python", "python3", "py"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", errors.New("python3 interpreter not found in PATH")
}

// ExtractedArtifactFile holds a child stage/payload written into ARTEX_EXTRACT_DIR
// by a solver/unpacking script so the caller can ingest it into the immutable BlobStore.
type ExtractedArtifactFile struct {
	Filename string `json:"filename"`
	Data     []byte `json:"-"`
	Size     int    `json:"size"`
}

// SolverRuntimeStatus reports an execution runtime usable via re_python_solve(runtime=...).
type SolverRuntimeStatus struct {
	Name      string   `json:"name"` // "python" | "sage" | "wsl_python"
	Available bool     `json:"available"`
	Via       string   `json:"via,omitempty"`      // "native" | "wsl:<distro>"
	Command   string   `json:"command,omitempty"`  // interpreter path or WSL summary
	Packages  []string `json:"packages,omitempty"` // key packages confirmed available
	Error     string   `json:"error,omitempty"`
}

// PythonPackageStatus captures the actual import/version state of an analytical
// library inside the interpreter used by RunPythonSolver.
type PythonPackageStatus struct {
	Name       string `json:"name"`
	ImportName string `json:"import_name"`
	Installed  bool   `json:"installed"`
	Location   string `json:"location,omitempty"`
	Error      string `json:"error,omitempty"`
	Version    string `json:"version,omitempty"`
}

// PythonSolverEnv summarizes the truthfully probed Python backend interpreter
// and installed/missing RE, deobfuscation, and crypto packages plus alternate runtimes (SageMath / WSL Python).
type PythonSolverEnv struct {
	Available      bool                  `json:"available"`
	Interpreter    string                `json:"interpreter,omitempty"`
	PythonVersion  string                `json:"python_version,omitempty"`
	Packages       []PythonPackageStatus `json:"packages"`
	InstalledNames []string              `json:"installed_names"`
	MissingNames   []string              `json:"missing_names"`
	Runtimes       []SolverRuntimeStatus `json:"runtimes,omitempty"`
	Error          string                `json:"error,omitempty"`
}

// Summary formats a concise, truthful one-line dependency status for prompts and handoffs.
func (e PythonSolverEnv) Summary() string {
	if !e.Available {
		if e.Error != "" {
			return "python interpreter unavailable (" + e.Error + ")"
		}
		return "python interpreter unavailable"
	}
	inst := "none"
	if len(e.InstalledNames) > 0 {
		inst = strings.Join(e.InstalledNames, ", ")
	}
	miss := "none"
	if len(e.MissingNames) > 0 {
		miss = strings.Join(e.MissingNames, ", ")
	}
	ver := e.PythonVersion
	if ver == "" {
		ver = "unknown"
	}
	base := fmt.Sprintf("Python %s; installed: [%s]; missing: [%s]", ver, inst, miss)
	var alts []string
	for _, rt := range e.Runtimes {
		if !rt.Available || rt.Name == "python" {
			continue
		}
		desc := rt.Name
		if rt.Via != "" {
			if len(rt.Packages) > 0 {
				desc = fmt.Sprintf("%s (%s: %s)", rt.Name, rt.Via, strings.Join(rt.Packages, ", "))
			} else {
				desc = fmt.Sprintf("%s (%s)", rt.Name, rt.Via)
			}
		} else if len(rt.Packages) > 0 {
			desc = fmt.Sprintf("%s (%s)", rt.Name, strings.Join(rt.Packages, ", "))
		}
		alts = append(alts, desc)
	}
	if len(alts) > 0 {
		base += "; alt runtimes: [" + strings.Join(alts, ", ") + "]"
	}
	return base
}

type resolvedAltRuntime struct {
	Name      string
	Via       string // "native" or "wsl:<distro>"
	WSL       bool
	WSLDistro string
	NativeBin string
	Packages  []string
}

var (
	pyEnvMu     sync.Mutex
	pyEnvReady  bool
	pyEnvCached PythonSolverEnv
	altRtMu     sync.RWMutex
	altRtProbed bool
	altRtByName = map[string]resolvedAltRuntime{}
)

// CachedPythonSolverEnv probes the active Python solver backend once per process
// (bounded to 15 seconds to tolerate cold WSL startup) and returns the cached result.
func CachedPythonSolverEnv() PythonSolverEnv {
	pyEnvMu.Lock()
	defer pyEnvMu.Unlock()
	if !pyEnvReady {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pyEnvCached = ProbePythonSolverEnv(ctx)
		pyEnvReady = true
	}
	return pyEnvCached
}

func decodeWSLListOutput(raw []byte) []string {
	// wsl.exe -l -q emits UTF-16LE on Windows; strip NUL bytes and BOM cleanly.
	var cleaned bytes.Buffer
	for _, b := range raw {
		if b == 0 {
			continue
		}
		cleaned.WriteByte(b)
	}
	s := strings.TrimPrefix(cleaned.String(), "\xef\xbb\xbf")
	s = strings.TrimPrefix(s, "\xff\xfe")
	var distros []string
	for _, line := range strings.Split(s, "\n") {
		d := strings.TrimSpace(strings.Trim(line, "\r\t *"))
		if d == "" {
			continue
		}
		distros = append(distros, d)
	}
	return distros
}

func windowsToWSLPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	slashed := strings.ReplaceAll(p, "\\", "/")
	if len(slashed) >= 2 && slashed[1] == ':' {
		drive := strings.ToLower(slashed[:1])
		return "/mnt/" + drive + slashed[2:]
	}
	return slashed
}

func probeAlternateRuntimes(ctx context.Context) []SolverRuntimeStatus {
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
	}
	found := map[string]resolvedAltRuntime{}

	// 1. Check native `sage` in PATH (Linux/macOS or MSYS/Cygwin).
	if sageBin, err := exec.LookPath("sage"); err == nil {
		found["sage"] = resolvedAltRuntime{
			Name:      "sage",
			Via:       "native",
			NativeBin: sageBin,
			Packages:  []string{"sagemath", "fpylll"},
		}
	}

	// 2. On Windows, inspect WSL distros for SageMath (`sage`) and Linux Python w/ RE, deobf, or lattice packages.
	if runtime.GOOS == "windows" {
		if wslBin, err := exec.LookPath("wsl.exe"); err == nil {
			listCtx, listCancel := context.WithTimeout(ctx, 4*time.Second)
			listCmd := exec.CommandContext(listCtx, wslBin, "-l", "-q")
			HideCmdWindow(listCmd)
			out, lErr := listCmd.Output()
			listCancel()
			if lErr == nil {
				distros := decodeWSLListOutput(out)
				const wslProbeCmd = `echo "SAGE:$(command -v sage)"; echo "PYTHON:$(command -v python3)"; python3 -c "import importlib.util; mods=[m for m in ['angr','capstone','Crypto','elftools','flint','fpylll','gmpy2','keystone','lief','numpy','pefile','pysat','pyvex','sympy','triton','unicorn','z3'] if importlib.util.find_spec(m)]; print('PYMODS:' + ','.join(mods))" 2>/dev/null || true`
				for i, distro := range distros {
					if i >= 4 {
						break
					}
					if _, hasSage := found["sage"]; hasSage {
						if _, hasWSL := found["wsl_python"]; hasWSL {
							break
						}
					}
					pCtx, pCancel := context.WithTimeout(ctx, 8*time.Second)
					probeCmd := exec.CommandContext(pCtx, wslBin, "-d", distro, "--", "sh", "-c", wslProbeCmd)
					HideCmdWindow(probeCmd)
					pOut, pErr := probeCmd.Output()
					pCancel()
					if pErr != nil {
						continue
					}
					lines := strings.Split(strings.ReplaceAll(string(pOut), "\r\n", "\n"), "\n")
					var sagePath, pythonPath string
					var pyMods []string
					for _, ln := range lines {
						ln = strings.TrimSpace(ln)
						if strings.HasPrefix(ln, "SAGE:") {
							sagePath = strings.TrimPrefix(ln, "SAGE:")
						} else if strings.HasPrefix(ln, "PYTHON:") {
							pythonPath = strings.TrimPrefix(ln, "PYTHON:")
						} else if strings.HasPrefix(ln, "PYMODS:") {
							rawMods := strings.TrimSpace(strings.TrimPrefix(ln, "PYMODS:"))
							if rawMods != "" {
								for _, m := range strings.Split(rawMods, ",") {
									m = strings.TrimSpace(m)
									if m != "" {
										pyMods = append(pyMods, m)
									}
								}
							}
						}
					}
					if sagePath != "" {
						if _, exists := found["sage"]; !exists {
							found["sage"] = resolvedAltRuntime{
								Name:      "sage",
								Via:       "wsl:" + distro,
								WSL:       true,
								WSLDistro: distro,
								NativeBin: sagePath,
								Packages:  []string{"sagemath", "fpylll"},
							}
						}
					}
					hasWSLREMod := false
					for _, m := range pyMods {
						switch m {
						case "fpylll", "angr", "triton", "keystone", "flint", "lief", "pyvex", "unicorn", "z3":
							hasWSLREMod = true
						}
						if hasWSLREMod {
							break
						}
					}
					if pythonPath != "" && hasWSLREMod {
						if _, exists := found["wsl_python"]; !exists {
							found["wsl_python"] = resolvedAltRuntime{
								Name:      "wsl_python",
								Via:       "wsl:" + distro,
								WSL:       true,
								WSLDistro: distro,
								NativeBin: pythonPath,
								Packages:  pyMods,
							}
						}
					}
				}
			}
		}
	}

	altRtMu.Lock()
	altRtProbed = true
	altRtByName = found
	altRtMu.Unlock()

	var statuses []SolverRuntimeStatus
	for _, name := range []string{"sage", "wsl_python"} {
		rt, ok := found[name]
		if entry, pinned := selectedTool(name); pinned {
			rt, ok = entry.runtime(), true
			if err := entry.checkPath(ctx); err != nil {
				statuses = append(statuses, SolverRuntimeStatus{Name: name, Via: rt.Via, Command: entry.Path, Error: err.Error()})
				continue
			}
		}
		if ok {
			cmdDesc := rt.NativeBin
			if rt.WSL {
				if name == "sage" {
					cmdDesc = fmt.Sprintf("wsl -d %s -- %s --python", rt.WSLDistro, rt.command())
				} else {
					cmdDesc = fmt.Sprintf("wsl -d %s -- %s", rt.WSLDistro, rt.command())
				}
			} else if name == "sage" {
				cmdDesc = rt.NativeBin + " --python"
			}
			statuses = append(statuses, SolverRuntimeStatus{
				Name:      name,
				Available: true,
				Via:       rt.Via,
				Command:   cmdDesc,
				Packages:  append([]string(nil), rt.Packages...),
			})
		}
	}
	return statuses
}

func resolveAlternateRuntime(ctx context.Context, name string) (resolvedAltRuntime, bool) {
	if entry, ok := selectedTool(name); ok {
		return entry.runtime(), true
	}
	return detectedRuntime(ctx, name)
}

func detectedRuntime(ctx context.Context, name string) (resolvedAltRuntime, bool) {
	altRtMu.RLock()
	probed := altRtProbed
	rt, ok := altRtByName[name]
	altRtMu.RUnlock()
	if probed {
		return rt, ok
	}
	_ = probeAlternateRuntimes(ctx)
	altRtMu.RLock()
	rt, ok = altRtByName[name]
	altRtMu.RUnlock()
	return rt, ok
}

// ProbePythonSolverEnv runs a live read-only availability check on the interpreter
// selected by FindPythonInterpreter, plus any alternate runtimes (SageMath / WSL Python).
func ProbePythonSolverEnv(ctx context.Context) PythonSolverEnv {
	pyBin, err := FindPythonInterpreter()
	if err != nil {
		return PythonSolverEnv{
			Available:      false,
			Packages:       []PythonPackageStatus{},
			InstalledNames: []string{},
			MissingNames:   []string{},
			Runtimes:       probeAlternateRuntimes(ctx),
			Error:          err.Error(),
		}
	}
	env := ProbePythonSolverEnvWithBin(ctx, pyBin)
	altRts := probeAlternateRuntimes(ctx)
	rts := []SolverRuntimeStatus{{
		Name:      "python",
		Available: env.Available,
		Via:       "native",
		Command:   env.Interpreter,
		Packages:  append([]string(nil), env.InstalledNames...),
	}}
	rts = append(rts, altRts...)
	env.Runtimes = rts
	return env
}

const solverPackageSpecs = `[
    ("angr", "angr", ["angr"]),
    ("capstone", "capstone", ["capstone"]),
    ("fpylll", "fpylll", ["fpylll"]),
    ("galois", "galois", ["galois"]),
    ("gmpy2", "gmpy2", ["gmpy2"]),
    ("keystone-engine", "keystone", ["keystone-engine"]),
    ("lief", "lief", ["lief"]),
    ("numpy", "numpy", ["numpy"]),
    ("pefile", "pefile", ["pefile"]),
    ("pycryptodome", "Crypto", ["pycryptodome", "pycryptodomex"]),
    ("pyelftools", "elftools", ["pyelftools"]),
    ("python-flint", "flint", ["python-flint"]),
    ("pyvex", "pyvex", ["pyvex"]),
    ("sagemath", "sage", ["sagemath", "sage"]),
    ("scipy", "scipy", ["scipy"]),
    ("sympy", "sympy", ["sympy"]),
    ("triton-library", "triton", ["triton-library", "triton"]),
    ("unicorn", "unicorn", ["unicorn"]),
    ("z3-solver", "z3", ["z3-solver", "z3"]),
]`

// ProbePythonSolverEnvWithBin probes a specific Python binary without executing
// any target artifact code. Uses find_spec + importlib.metadata for fast inspection.
func ProbePythonSolverEnvWithBin(ctx context.Context, pyBin string) PythonSolverEnv {
	env := PythonSolverEnv{
		Interpreter:    pyBin,
		Packages:       []PythonPackageStatus{},
		InstalledNames: []string{},
		MissingNames:   []string{},
	}
	const probeScript = `
import importlib.metadata, importlib.util, json, sys
specs = ` + solverPackageSpecs + `
pkgs = []
for name, mod, dists in specs:
    ok = importlib.util.find_spec(mod) is not None
    ver = ""
    if ok:
        for d in dists:
            try:
                ver = importlib.metadata.version(d)
                break
            except Exception:
                pass
    pkgs.append({"name": name, "import_name": mod, "installed": ok, "version": ver})
print(json.dumps({
    "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
    "packages": pkgs,
}))
`
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, pyBin, "-B", "-P", "-c", probeScript)
	HideCmdWindow(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// Fallback for Python <3.11 where -P (safe sys.path) is not supported.
		stdout.Reset()
		stderr.Reset()
		cmd = exec.CommandContext(ctx, pyBin, "-B", "-c", probeScript)
		HideCmdWindow(cmd)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err2 := cmd.Run(); err2 != nil {
			env.Error = strings.TrimSpace(stderr.String())
			if env.Error == "" {
				env.Error = err2.Error()
			}
			return env
		}
	}

	var parsed struct {
		PythonVersion string                `json:"python_version"`
		Packages      []PythonPackageStatus `json:"packages"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		env.Error = "invalid probe output: " + err.Error()
		return env
	}
	env.Available = true
	env.PythonVersion = parsed.PythonVersion
	env.Packages = parsed.Packages
	sort.Slice(env.Packages, func(i, j int) bool {
		return env.Packages[i].Name < env.Packages[j].Name
	})
	for _, p := range env.Packages {
		if p.Installed {
			env.InstalledNames = append(env.InstalledNames, p.Name)
		} else {
			env.MissingNames = append(env.MissingNames, p.Name)
		}
	}
	return env
}

func stripPythonComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func buildBubblewrapArgs(bwrapBin, pyBin, tmpDir, scriptPath string, req PythonSolveRequest) []string {
	args := []string{
		"--die-with-parent",
		"--new-session",
		"--unshare-pid",
	}
	if strings.ToLower(strings.TrimSpace(req.NetworkPolicy)) != "restricted" {
		args = append(args, "--unshare-net")
	}
	// Read-only OS/Python runtime directories
	for _, roDir := range []string{"/usr", "/lib", "/lib64", "/bin", "/etc"} {
		if _, err := os.Stat(roDir); err == nil {
			args = append(args, "--ro-bind", roDir, roDir)
		}
	}
	args = append(args, "--proc", "/proc", "--dev", "/dev")

	// Mount ONLY authorized task artifact blobs read-only
	seenBlobs := map[string]bool{}
	var blobPaths []string
	addBlob := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if !seenBlobs[p] {
			seenBlobs[p] = true
			blobPaths = append(blobPaths, p)
		}
	}
	addBlob(req.PrimaryBlob)
	for _, bp := range req.ArtifactBlobs {
		addBlob(bp)
	}
	sort.Strings(blobPaths)
	for _, bp := range blobPaths {
		if _, err := os.Stat(bp); err == nil {
			args = append(args, "--ro-bind", bp, bp)
		}
	}

	// Optional persistent checkpoint directory (read-write inside sandbox)
	if cpDir := strings.TrimSpace(req.CheckpointDir); cpDir != "" {
		if absCP, err := filepath.Abs(cpDir); err == nil {
			cpDir = absCP
		}
		if _, err := os.Stat(cpDir); err == nil {
			args = append(args, "--bind", cpDir, cpDir)
		}
	}

	// Optional local deobfuscation kits (strictly read-only inside sandbox)
	if deobfKits := DetectLocalDeobfKits(); deobfKits.Available {
		args = append(args, "--ro-bind", deobfKits.Dir, deobfKits.Dir)
	}

	// Writable working/extract temp directory only
	args = append(args, "--bind", tmpDir, tmpDir, "--chdir", tmpDir, "--", pyBin, "-B", "-P", scriptPath)
	_ = bwrapBin
	return args
}

// RunPythonSolver executes an analytical Python script inside a temporary
// working directory with authorized artifact blob paths, regex process-spawn
// guard, scrubbed environment, and timeout. When Linux bubblewrap (bwrap) is
// present (or an OS ExecPrivilege hook is registered), OS-level isolation is
// applied automatically. When strict mode is requested without an OS sandbox
// backend, RunPythonSolver fails closed instead of silently running host Python.
func RunPythonSolver(ctx context.Context, req PythonSolveRequest) (*PythonSolveResult, error) {
	code := strings.TrimSpace(req.Script)
	if code == "" {
		return nil, errors.New("script is empty")
	}
	if len(code) > 256*1024 {
		return nil, errors.New("script exceeds 256 KiB limit")
	}
	runtimeName, err := NormalizeSolverRuntime(req.Runtime)
	if err != nil {
		return nil, err
	}
	netPolicy := normalizeSolverNetworkPolicy(req.NetworkPolicy)
	if err := checkForbiddenPythonScript(code, netPolicy); err != nil {
		return nil, err
	}

	mode, err := EffectiveSolverIsolationMode(req.IsolationMode)
	if err != nil {
		return nil, err
	}
	isoStatus := diagnosePythonSolverIsolationWithMode(mode, netPolicy)
	if mode == SolverIsolationStrict && runtimeName != "python" {
		return nil, fmt.Errorf("re_python_solve refused (fail-closed): strict isolation is unavailable for runtime %q", runtimeName)
	}
	if mode == SolverIsolationStrict && isoStatus.Backend != "bwrap" {
		return nil, fmt.Errorf("re_python_solve refused (fail-closed): %s", isoStatus.Warning)
	}

	var pyBin string
	var altRT resolvedAltRuntime
	if runtimeName == "python" {
		pyBin, err = FindPythonInterpreter()
		if err != nil {
			return nil, err
		}
	} else {
		var ok bool
		altRT, ok = resolveAlternateRuntime(ctx, runtimeName)
		if !ok {
			return nil, fmt.Errorf("solver runtime %q is not available on this host (inspect GET /api/tasks/{id}/re/solver-env for available runtimes)", runtimeName)
		}
		// Alternate runtimes never enter the native Python bwrap branch.
		isoStatus = alternateIsolation(mode, altRT)
	}

	maxTimeout := req.MaxTimeout
	if maxTimeout <= 0 {
		maxTimeout = 180 * time.Second
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	scratchBlob := strings.TrimSpace(req.PrimaryBlob)
	if scratchBlob == "" && len(req.ArtifactBlobs) > 0 {
		keys := make([]string, 0, len(req.ArtifactBlobs))
		for k := range req.ArtifactBlobs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if bp := strings.TrimSpace(req.ArtifactBlobs[k]); bp != "" {
				scratchBlob = bp
				break
			}
		}
	}
	tmpDir, err := MkdirScratchForBlob(scratchBlob, "artex-pysolve-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	extractDir := filepath.Join(tmpDir, "extracted")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		return nil, err
	}
	pyTmpDir := filepath.Join(tmpDir, "tmp")
	if err := os.MkdirAll(pyTmpDir, 0o700); err != nil {
		return nil, err
	}
	checkpointDir := strings.TrimSpace(req.CheckpointDir)
	if checkpointDir != "" {
		if absCP, aErr := filepath.Abs(checkpointDir); aErr == nil {
			checkpointDir = absCP
		}
		if err := os.MkdirAll(checkpointDir, 0o700); err != nil {
			return nil, fmt.Errorf("create checkpoint dir: %w", err)
		}
	}
	scriptPath := filepath.Join(tmpDir, "solve.py")
	if err := os.WriteFile(scriptPath, []byte(code), 0o600); err != nil {
		return nil, err
	}

	// Materialize any ARTXQB01 encrypted-at-rest vault blobs into tmpDir/blobs so the Python
	// solver reads plaintext bytes transparently and all temporary copies vanish with tmpDir.
	matReq := req
	matReq.CheckpointDir = checkpointDir
	matCache := map[string]string{}
	materializeForSolver := func(src, keyHint string) string {
		if strings.TrimSpace(src) == "" {
			return ""
		}
		if prev, ok := matCache[src]; ok {
			return prev
		}
		br, oErr := OpenBlobReader(src)
		if oErr != nil {
			return src
		}
		if !br.IsEncrypted() {
			_ = br.Close()
			matCache[src] = src
			return src
		}
		defer br.Close()
		matDir := filepath.Join(tmpDir, "blobs")
		_ = os.MkdirAll(matDir, 0o700)
		dst := filepath.Join(matDir, fmt.Sprintf("art_%s.bin", keyHint))
		f, fErr := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if fErr != nil {
			return src
		}
		if _, cErr := io.Copy(f, br); cErr != nil {
			_ = f.Close()
			return src
		}
		_ = f.Close()
		matCache[src] = dst
		return dst
	}
	if len(req.ArtifactBlobs) > 0 {
		matMap := make(map[string]string, len(req.ArtifactBlobs))
		for k, v := range req.ArtifactBlobs {
			matMap[k] = materializeForSolver(v, k)
		}
		matReq.ArtifactBlobs = matMap
	}
	if req.PrimaryBlob != "" {
		matReq.PrimaryBlob = materializeForSolver(req.PrimaryBlob, "primary")
	}

	artMapJSON, _ := json.Marshal(matReq.ArtifactBlobs)
	deobfKits := DetectLocalDeobfKits()
	var cmd *exec.Cmd
	if runtimeName != "python" && altRT.WSL {
		wslBlobs := make(map[string]string, len(matReq.ArtifactBlobs))
		for k, v := range matReq.ArtifactBlobs {
			wslBlobs[k] = windowsToWSLPath(v)
		}
		wslArtJSON, _ := json.Marshal(wslBlobs)
		wslScript := windowsToWSLPath(scriptPath)
		wslPrimary := windowsToWSLPath(matReq.PrimaryBlob)
		wslExtract := windowsToWSLPath(extractDir)
		wslTmp := windowsToWSLPath(pyTmpDir)
		wslArgs := []string{
			"-d", altRT.WSLDistro, "--exec", "env",
			"PYTHONIOENCODING=utf-8",
			"PYTHONUNBUFFERED=1",
			"PYTHONDONTWRITEBYTECODE=1",
			"PYTHONSAFEPATH=1",
			"TMPDIR=" + wslTmp,
			"TEMP=" + wslTmp,
			"TMP=" + wslTmp,
			"ARTEX_ARTIFACT_PATH=" + wslPrimary,
			"ARTIFACT_PATH=" + wslPrimary,
			"ARTEX_ARTIFACTS_JSON=" + string(wslArtJSON),
			"ARTEX_EXTRACT_DIR=" + wslExtract,
			"ARTEX_SOLVER_ISOLATION=" + isoStatus.Backend,
			"ARTEX_NETWORK_POLICY=" + netPolicy,
			"ARTEX_SOLVER_RUNTIME=" + runtimeName,
		}
		if deobfKits.Available {
			wslArgs = append(wslArgs, "ARTEX_DEOBF_DIR="+windowsToWSLPath(deobfKits.Dir))
		}
		if checkpointDir != "" {
			wslCPDir := windowsToWSLPath(checkpointDir)
			wslArgs = append(wslArgs,
				"ARTEX_CHECKPOINT_DIR="+wslCPDir,
				"ARTEX_CHECKPOINT_FILE="+wslCPDir+"/checkpoint.json",
			)
		}
		if jid := strings.TrimSpace(req.JobID); jid != "" {
			wslArgs = append(wslArgs, "ARTEX_JOB_ID="+jid)
		}
		if runtimeName == "sage" {
			wslArgs = append(wslArgs, altRT.command(), "--python", wslScript)
		} else {
			wslArgs = append(wslArgs, altRT.command(), "-B", wslScript)
		}
		cmd = exec.CommandContext(runCtx, "wsl.exe", wslArgs...)
		HideCmdWindow(cmd)
		cmd.Dir = tmpDir
	} else {
		if runtimeName == "sage" {
			cmd = exec.CommandContext(runCtx, altRT.NativeBin, "--python", scriptPath)
			cmd.Dir = tmpDir
		} else if isoStatus.Backend == "bwrap" {
			bwrapBin := findBubblewrap()
			cmd = exec.CommandContext(runCtx, bwrapBin, buildBubblewrapArgs(bwrapBin, pyBin, tmpDir, scriptPath, matReq)...)
		} else {
			cmd = exec.CommandContext(runCtx, pyBin, "-B", "-P", scriptPath)
			cmd.Dir = tmpDir
		}
		HideCmdWindow(cmd)

		env := []string{
			"PYTHONIOENCODING=utf-8",
			"PYTHONUNBUFFERED=1",
			"PYTHONDONTWRITEBYTECODE=1",
			"TEMP=" + pyTmpDir,
			"TMP=" + pyTmpDir,
			"TMPDIR=" + pyTmpDir,
			"ARTEX_ARTIFACT_PATH=" + matReq.PrimaryBlob,
			"ARTIFACT_PATH=" + matReq.PrimaryBlob, // backwards-compatible alias
			"ARTEX_ARTIFACTS_JSON=" + string(artMapJSON),
			"ARTEX_EXTRACT_DIR=" + extractDir,
			"ARTEX_SOLVER_ISOLATION=" + isoStatus.Backend,
			"ARTEX_NETWORK_POLICY=" + netPolicy,
			"ARTEX_SOLVER_RUNTIME=" + runtimeName,
		}
		if checkpointDir != "" {
			env = append(env,
				"ARTEX_CHECKPOINT_DIR="+checkpointDir,
				"ARTEX_CHECKPOINT_FILE="+filepath.Join(checkpointDir, "checkpoint.json"),
			)
		}
		if deobfKits.Available {
			env = append(env, "ARTEX_DEOBF_DIR="+deobfKits.Dir)
		}
		if jid := strings.TrimSpace(req.JobID); jid != "" {
			env = append(env, "ARTEX_JOB_ID="+jid)
		}
		// Preserve essential OS/Python runtime lookup variables without exposing secrets
		// or spilling temporary solver files into host %TEMP%.
		// Only forward proxy settings when network_policy="restricted" (passive Stage-N fetch).
		passVars := []string{"SYSTEMROOT", "WINDIR", "PATH", "PATHEXT", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOME", "LD_LIBRARY_PATH"}
		if netPolicy == "restricted" {
			passVars = append(passVars, "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy")
		}
		for _, key := range passVars {
			if v := os.Getenv(key); v != "" {
				env = append(env, key+"="+v)
			}
		}
		cmd.Env = env
		if isoStatus.Backend != "bwrap" {
			if _, hookFn := currentPythonExecHook(); hookFn != nil {
				hookFn(cmd)
			}
		}
	}

	const maxOut = 256 * 1024
	var outBuf, errBuf limitedBuffer
	outBuf.limit = maxOut + 1
	errBuf.limit = 64 * 1024
	if req.StdoutSink != nil {
		cmd.Stdout = io.MultiWriter(&outBuf, req.StdoutSink)
	} else {
		cmd.Stdout = &outBuf
	}
	if req.StderrSink != nil {
		cmd.Stderr = io.MultiWriter(&errBuf, req.StderrSink)
	} else {
		cmd.Stderr = &errBuf
	}

	runErr := cmd.Run()

	harvestExtracted := func() []ExtractedArtifactFile {
		// Harvest up to 8 unpacked/extracted child stages written into ARTEX_EXTRACT_DIR (recursing into nested subdirs, each <= 64 MiB).
		var extracted []ExtractedArtifactFile
		seenNames := map[string]int{}
		_ = filepath.WalkDir(extractDir, func(path string, d os.DirEntry, wErr error) error {
			if wErr != nil || d == nil {
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if len(extracted) >= 8 {
				return filepath.SkipAll
			}
			st, stErr := d.Info()
			if stErr != nil || st.Size() <= 0 || st.Size() > (64<<20) {
				return nil
			}
			raw, fErr := os.ReadFile(path)
			if fErr != nil || len(raw) == 0 {
				return nil
			}
			name := filepath.Base(path)
			if seenNames[name] > 0 {
				if rel, rErr := filepath.Rel(extractDir, path); rErr == nil && rel != "" {
					name = strings.ReplaceAll(filepath.ToSlash(rel), "/", "_")
				}
			}
			seenNames[filepath.Base(path)]++
			extracted = append(extracted, ExtractedArtifactFile{
				Filename: name,
				Data:     raw,
				Size:     len(raw),
			})
			return nil
		})
		return extracted
	}

	buildResult := func(code int) *PythonSolveResult {
		stdoutBytes := outBuf.Bytes()
		truncated := false
		if len(stdoutBytes) > maxOut {
			stdoutBytes = stdoutBytes[:maxOut]
			truncated = true
		}
		return &PythonSolveResult{
			Runtime:   runtimeName,
			ExitCode:  code,
			Stdout:    string(bytes.TrimRight(stdoutBytes, "\r\n")),
			Stderr:    strings.TrimSpace(errBuf.String()),
			Truncated: truncated,
			Extracted: harvestExtracted(),
			Isolation: isoStatus,
		}
	}

	exitCode := 0
	if runErr != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return buildResult(-1), fmt.Errorf("python solver timed out after %s: %w", timeout, context.DeadlineExceeded)
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			return buildResult(-1), fmt.Errorf("python solver cancelled: %w", context.Canceled)
		}
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			exitCode = ee.ExitCode()
		} else {
			return buildResult(-1), runErr
		}
	}

	return buildResult(exitCode), nil
}
