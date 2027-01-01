//go:build windows

package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/Autumn-27/artex/internal/appserver"
	"github.com/Autumn-27/artex/server"
	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

//go:embed assets/logo-mark.svg
var logoMarkSVG string

// Source version from VERSION. build-desktop.ps1 overrides via -ldflags -X main.version=...
var version = "1.7.0"

const (
	appTitle          = "REartex"
	appUserModelID    = "REartex.Desktop.App"
	singleMutex       = "Local\\REartexDesktopApp_SingleInstance_v1"
	activateEventName = "Local\\REartexDesktopApp_Activate_v1"

	pgAddr      = "127.0.0.1:5433"
	backendAddr = "127.0.0.1:8787"
	proxyAddr   = "127.0.0.1:8788"
	baseURL     = "http://127.0.0.1:8787"
	healthURL   = baseURL + "/api/health"
	startURL    = baseURL + "/function/tasks"

	createNoWindow              = 0x08000000
	createNewProcessGroup       = 0x00000200
	ctrlBreakEvent              = 1
	dwmwaUseImmersiveDarkMode   = 20
	dwmwaWindowCornerPreference = 33
	dwmwaBorderColor            = 34
	dwmwaCaptionColor           = 35
	dwmwcpRound                 = 2
	smCxScreen                  = 0
	smCyScreen                  = 1
	smCxIcon                    = 11
	smCyIcon                    = 12
	smCxFrame                   = 32
	smCyFrame                   = 33
	smCxSmIcon                  = 49
	smCySmIcon                  = 50
	smCxPaddedBorder            = 92
	wmSize                      = 0x0005
	wmClose                     = 0x0010
	wmSetIcon                   = 0x0080
	wmNCCalcSize                = 0x0083
	wmNCActivate                = 0x0086
	wmNCLButtonDown             = 0x00A1
	wmAppCommand                = 0x0319
	appCmdBrowserBackward       = 1
	appCmdBrowserForward        = 2
	htCaption                   = 2
	sizeMaximized               = 2
	iconSmall                   = 0
	iconBig                     = 1
	imageIcon                   = 1
	lrShared                    = 0x00008000
	swMaximize                  = 3
	swShow                      = 5
	swMinimize                  = 6
	swRestore                   = 9
	swpNoSize                   = 0x0001
	swpNoMove                   = 0x0002
	swpNoZOrder                 = 0x0004
	swpNoActivate               = 0x0010
	swpFrameChanged             = 0x0020
	monitorDefaultToNearest     = 2
	vkLButton                   = 0x01
	gwlpWndProc                 = ^uintptr(3) // -4
	mbYesNo                     = 0x00000004
	mbIconWarning               = 0x00000030
	mbDefButton2                = 0x00000100
	mbSetForeground             = 0x00010000
	idYes                       = 6
	attachParentProcess         = ^uintptr(0)
)

type winRect struct {
	Left, Top, Right, Bottom int32
}

type ncCalcSizeParams struct {
	Rgrc  [3]winRect
	Lppos uintptr
}

type dwmMargins struct {
	CxLeftWidth    int32
	CxRightWidth   int32
	CyTopHeight    int32
	CyBottomHeight int32
}

type monitorInfo struct {
	CbSize    uint32
	RcMonitor winRect
	RcWork    winRect
	DwFlags   uint32
}

var (
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procSetAppUserModelID      = shell32.NewProc("SetCurrentProcessExplicitAppUserModelID")
	procDwmSetWindowAttr       = dwmapi.NewProc("DwmSetWindowAttribute")
	procDwmExtendFrame         = dwmapi.NewProc("DwmExtendFrameIntoClientArea")
	procGetSystemMetrics       = user32.NewProc("GetSystemMetrics")
	procGetSystemMetricsForDpi = user32.NewProc("GetSystemMetricsForDpi")
	procGetDpiForSystem        = user32.NewProc("GetDpiForSystem")
	procGetDpiForWindow        = user32.NewProc("GetDpiForWindow")
	procFindWindowW            = user32.NewProc("FindWindowW")
	procShowWindow             = user32.NewProc("ShowWindow")
	procSetForegroundWindow    = user32.NewProc("SetForegroundWindow")
	procAllowSetForegroundWin  = user32.NewProc("AllowSetForegroundWindow")
	procMessageBoxW            = user32.NewProc("MessageBoxW")
	procIsIconic               = user32.NewProc("IsIconic")
	procIsZoomed               = user32.NewProc("IsZoomed")
	procIsWindow               = user32.NewProc("IsWindow")
	procLoadImageW             = user32.NewProc("LoadImageW")
	procSendMessageW           = user32.NewProc("SendMessageW")
	procPostMessageW           = user32.NewProc("PostMessageW")
	procReleaseCapture         = user32.NewProc("ReleaseCapture")
	procGetAsyncKeyState       = user32.NewProc("GetAsyncKeyState")
	procSetWindowLongPtrW      = user32.NewProc("SetWindowLongPtrW")
	procCallWindowProcW        = user32.NewProc("CallWindowProcW")
	procSetWindowPos           = user32.NewProc("SetWindowPos")
	procMonitorFromWindow      = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfoW        = user32.NewProc("GetMonitorInfoW")
	procGenerateConsoleCtrlEvt = kernel32.NewProc("GenerateConsoleCtrlEvent")
	procAttachConsole          = kernel32.NewProc("AttachConsole")

	framelessOrigWndProc uintptr
	framelessCallback    uintptr
	framelessWebview     webview2.WebView
	framelessLastMax     bool
	framelessHasLastMax  bool

	appController desktopController
)

type desktopStatePayload struct {
	CloseBehavior CloseBehavior `json:"closeBehavior"`
	TrayAvailable bool          `json:"trayAvailable"`
	ExitScope     ExitScope     `json:"exitScope"`
	LastRoute     *SavedRoute   `json:"lastRoute,omitempty"`
}

type desktopController struct {
	mu             sync.Mutex
	rootDir        string
	hwnd           uintptr
	wv             webview2.WebView
	sm             *serviceManager
	prefs          DesktopPreferences
	trayAvailable  bool
	appLoaded      bool
	exiting        bool
	exitPromptOpen bool
	exitPromptSeq  int
	exitMountedCh  chan int
	booting        bool
}

func (c *desktopController) init(rootDir string, sm *serviceManager) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rootDir = rootDir
	c.sm = sm
	c.prefs = loadDesktopPreferences(rootDir)
}

func (c *desktopController) attachWindow(hwnd uintptr, w webview2.WebView, trayAvail bool) {
	c.mu.Lock()
	c.hwnd = hwnd
	c.wv = w
	c.trayAvailable = trayAvail
	c.mu.Unlock()
}

func (c *desktopController) exitScope() ExitScope {
	c.mu.Lock()
	sm := c.sm
	c.mu.Unlock()
	if sm != nil && sm.willStopBackendOnExit() {
		return ExitScopeApp
	}
	return ExitScopeDesktop
}

func (c *desktopController) snapshotState() desktopStatePayload {
	c.mu.Lock()
	prefs := c.prefs
	trayAvail := c.trayAvailable
	sm := c.sm
	c.mu.Unlock()

	scope := ExitScopeDesktop
	if sm != nil && sm.willStopBackendOnExit() {
		scope = ExitScopeApp
	}
	return desktopStatePayload{
		CloseBehavior: normalizeCloseBehavior(string(prefs.CloseBehavior)),
		TrayAvailable: trayAvail,
		ExitScope:     scope,
		LastRoute:     prefs.LastRoute,
	}
}

func (c *desktopController) pushStateToWeb() {
	c.mu.Lock()
	w := c.wv
	c.mu.Unlock()
	if w == nil {
		return
	}
	b, err := json.Marshal(c.snapshotState())
	if err != nil {
		return
	}
	script := "window.__reartexApplyDesktopState && window.__reartexApplyDesktopState(" + string(b) + ")"
	w.Dispatch(func() {
		w.Eval(script)
	})
}

func (c *desktopController) setTrayAvailable(avail bool) {
	c.mu.Lock()
	changed := c.trayAvailable != avail
	c.trayAvailable = avail
	c.mu.Unlock()
	if changed {
		c.pushStateToWeb()
	}
}

func (c *desktopController) setAppLoaded(loaded bool) {
	c.mu.Lock()
	c.appLoaded = loaded
	c.mu.Unlock()
	c.pushStateToWeb()
}

func (c *desktopController) isAppLoaded() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.appLoaded
}

func (c *desktopController) setCloseBehavior(raw string) desktopStatePayload {
	behavior := normalizeCloseBehavior(raw)
	c.mu.Lock()
	c.prefs.CloseBehavior = behavior
	rootDir := c.rootDir
	prefsCopy := c.prefs
	c.mu.Unlock()
	_ = saveDesktopPreferences(rootDir, prefsCopy)
	c.pushStateToWeb()
	return c.snapshotState()
}

func (c *desktopController) saveLastRoute(user, path string) {
	user = strings.TrimSpace(user)
	path = SanitizeSavedRoutePath(path)
	if user == "" || path == "" {
		return
	}
	c.mu.Lock()
	if c.prefs.LastRoute != nil && c.prefs.LastRoute.User == user && c.prefs.LastRoute.Path == path {
		c.mu.Unlock()
		return
	}
	c.prefs.LastRoute = &SavedRoute{
		User:      user,
		Path:      path,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	rootDir := c.rootDir
	prefsCopy := c.prefs
	c.mu.Unlock()
	_ = saveDesktopPreferences(rootDir, prefsCopy)
}

func (c *desktopController) clearLastRoute() {
	c.mu.Lock()
	if c.prefs.LastRoute == nil {
		c.mu.Unlock()
		return
	}
	c.prefs.LastRoute = nil
	rootDir := c.rootDir
	prefsCopy := c.prefs
	c.mu.Unlock()
	_ = saveDesktopPreferences(rootDir, prefsCopy)
}

func (c *desktopController) openApplicationPreferences() {
	c.mu.Lock()
	w := c.wv
	loaded := c.appLoaded
	c.mu.Unlock()
	if w == nil || !loaded {
		return
	}
	w.Dispatch(func() {
		w.Eval("window.__reartexOpenAppPreferences && window.__reartexOpenAppPreferences()")
	})
}

// handleWindowClose runs on the Win32 UI thread inside WM_CLOSE.
// Returns true if WM_CLOSE is handled (window should NOT be destroyed yet).
func (c *desktopController) handleWindowClose(hwnd uintptr) bool {
	c.mu.Lock()
	appLoaded := c.appLoaded
	behavior := c.prefs.CloseBehavior
	exiting := c.exiting
	c.mu.Unlock()

	if exiting {
		return false
	}

	trayOK := appTray.ensure()
	c.setTrayAvailable(trayOK)
	action := DecideCloseAction(appLoaded, behavior, trayOK)
	switch action {
	case ActionExitDirect:
		c.mu.Lock()
		c.exiting = true
		c.mu.Unlock()
		appTray.exiting = true
		appTray.remove()
		return false
	case ActionHideToTray:
		procShowWindow.Call(hwnd, swHide)
		appTray.startHiddenWatch(hwnd)
		return true
	case ActionMinimizeTaskbar:
		procShowWindow.Call(hwnd, swMinimize)
		return true
	case ActionConfirmExit:
		c.requestExit("window_close")
		return true
	default:
		return false
	}
}

func (c *desktopController) requestExit(source string) {
	c.mu.Lock()
	if c.exiting {
		c.mu.Unlock()
		return
	}
	if !c.appLoaded {
		c.mu.Unlock()
		c.performConfirmedExit()
		return
	}
	if c.exitPromptOpen {
		hwnd := c.hwnd
		w := c.wv
		c.mu.Unlock()
		if w != nil && hwnd != 0 {
			w.Dispatch(func() { showMainWindow(hwnd) })
		}
		return
	}
	c.exitPromptOpen = true
	c.exitPromptSeq++
	seq := c.exitPromptSeq
	mountedCh := make(chan int, 1)
	c.exitMountedCh = mountedCh
	hwnd := c.hwnd
	w := c.wv
	behavior := c.prefs.CloseBehavior
	scope := ExitScopeDesktop
	if c.sm != nil && c.sm.willStopBackendOnExit() {
		scope = ExitScopeApp
	}
	c.mu.Unlock()

	go func() {
		if w != nil && hwnd != 0 {
			w.Dispatch(func() {
				showMainWindow(hwnd)
				payload, _ := json.Marshal(map[string]any{
					"seq":           seq,
					"source":        source,
					"scope":         scope,
					"closeBehavior": behavior,
				})
				w.Eval("window.__reartexBeginExitFlow && window.__reartexBeginExitFlow(" + string(payload) + ")")
			})
		}

		// If the web UI does not acknowledge mounting the exit modal (e.g., blank or
		// crashed renderer), fall back to a native Win32 confirmation dialog with
		// Cancel/No focused by default so exit never stalls or loses safety.
		select {
		case <-mountedCh:
			return
		case <-time.After(650 * time.Millisecond):
		}

		c.mu.Lock()
		stillWaiting := c.exitPromptOpen && c.exitPromptSeq == seq && !c.exiting
		c.mu.Unlock()
		if !stillWaiting {
			return
		}

		title := ExitActionLabel(scope) + "?"
		var msg string
		if scope == ExitScopeApp {
			msg = "Exiting REartex stops the local server (http://127.0.0.1:8787), interrupts any active tasks or solver jobs, and disconnects open web browser sessions. Unsaved drafts in this window will also be discarded.\n\nDo you want to exit REartex?"
		} else {
			msg = "Closing the REartex desktop window may discard unsaved drafts in this window. The local REartex service and any open web browser sessions will continue running.\n\nDo you want to exit desktop?"
		}
		titlePtr, _ := windows.UTF16PtrFromString(title)
		msgPtr, _ := windows.UTF16PtrFromString(msg)
		res, _, _ := procMessageBoxW.Call(
			hwnd,
			uintptr(unsafe.Pointer(msgPtr)),
			uintptr(unsafe.Pointer(titlePtr)),
			mbYesNo|mbIconWarning|mbDefButton2|mbSetForeground,
		)
		if res == idYes {
			c.performConfirmedExit()
		} else {
			c.resolveExit(seq, false)
		}
	}()
}

func (c *desktopController) ackExitDialogMounted(seq int) {
	c.mu.Lock()
	if c.exitPromptSeq == seq && c.exitMountedCh != nil {
		select {
		case c.exitMountedCh <- seq:
		default:
		}
	}
	c.mu.Unlock()
}

func (c *desktopController) resolveExit(seq int, confirmed bool) {
	c.mu.Lock()
	if seq != 0 && c.exitPromptSeq != seq {
		c.mu.Unlock()
		return
	}
	if !confirmed {
		c.exitPromptOpen = false
		c.mu.Unlock()
		return
	}
	c.mu.Unlock()
	c.performConfirmedExit()
}

func (c *desktopController) performConfirmedExit() {
	c.mu.Lock()
	if c.exiting {
		c.mu.Unlock()
		return
	}
	c.exiting = true
	c.exitPromptOpen = false
	hwnd := c.hwnd
	w := c.wv
	c.mu.Unlock()

	if w != nil && hwnd != 0 {
		w.Dispatch(func() {
			appTray.exiting = true
			appTray.remove()
			procPostMessageW.Call(hwnd, wmClose, 0, 0)
		})
	}
}

type serviceManager struct {
	mu             sync.Mutex
	rootDir        string
	pgBinDir       string
	pgDataDir      string
	logFilePath    string
	startedPG      bool
	startedBackend bool
	backendCmd     *exec.Cmd
	backendExited  chan error
	backendLogFile *os.File
}

func newServiceManager(rootDir string) *serviceManager {
	return &serviceManager{
		rootDir:     rootDir,
		pgBinDir:    findPostgresBinDir(rootDir),
		pgDataDir:   filepath.Join(rootDir, "data", "pgdata"),
		logFilePath: filepath.Join(rootDir, "data", "logs", "desktop-backend.log"),
	}
}

func (sm *serviceManager) willStopBackendOnExit() bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	return sm.startedBackend && !desktopKeepBackendOnClose()
}

func findPostgresBinDir(rootDir string) string {
	candidates := []string{
		os.Getenv("ARTEX_PG_BIN"),
		filepath.Join(rootDir, "pgsql", "bin"),
		`D:\Tools\pgsql\bin`,
		`C:\Program Files\PostgreSQL\16\bin`,
		`C:\Program Files\PostgreSQL\17\bin`,
	}
	for _, dir := range candidates {
		if dir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "postgres.exe")); err == nil {
			return dir
		}
	}
	if p, err := exec.LookPath("postgres.exe"); err == nil {
		return filepath.Dir(p)
	}
	return ""
}

func isTCPReady(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func isBackendHealthy(timeout time.Duration) bool {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(healthURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func readLogTail(path string, maxLines int) string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func (sm *serviceManager) ensureStarted(ctx context.Context, onStatus func(string)) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Fast path: backend is already running & healthy (independent server process)
	if isBackendHealthy(600 * time.Millisecond) {
		onStatus("Connecting to REartex engine…")
		return nil
	}

	// Step 1: Ensure PostgreSQL on 127.0.0.1:5433
	if !isTCPReady(pgAddr, 400*time.Millisecond) {
		if sm.pgBinDir == "" {
			return fmt.Errorf("PostgreSQL is not running on %s and postgres.exe could not be located.\n\nStart PostgreSQL on port 5433 or set ARTEX_PG_BIN to the PostgreSQL bin directory, then click Retry.", pgAddr)
		}
		if _, err := os.Stat(sm.pgDataDir); err != nil {
			return fmt.Errorf("PostgreSQL data directory was not found at:\n%s\n\nInitialize or point REartex at your PostgreSQL cluster, then click Retry.", sm.pgDataDir)
		}
		onStatus("Starting PostgreSQL database…")
		pgExe := filepath.Join(sm.pgBinDir, "postgres.exe")
		cmd := exec.Command(pgExe, "-D", sm.pgDataDir)
		cmd.Dir = sm.rootDir
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: createNoWindow,
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("Failed to start PostgreSQL (%s):\n%v", pgExe, err)
		}
		sm.startedPG = true

		pgReadyExe := filepath.Join(sm.pgBinDir, "pg_isready.exe")
		hasPGIsReady := false
		if _, stErr := os.Stat(pgReadyExe); stErr == nil {
			hasPGIsReady = true
		}
		isPGAccepting := func() bool {
			if !isTCPReady(pgAddr, 350*time.Millisecond) {
				return false
			}
			if !hasPGIsReady {
				return true
			}
			c := exec.Command(pgReadyExe, "-h", "127.0.0.1", "-p", "5433", "-U", "artex", "-d", "artex")
			c.SysProcAttr = &syscall.SysProcAttr{
				HideWindow:    true,
				CreationFlags: createNoWindow,
			}
			return c.Run() == nil
		}

		deadline := time.Now().Add(18 * time.Second)
		for !isPGAccepting() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("Timed out waiting for PostgreSQL on %s.\n\nVerify your PostgreSQL service and data directory (%s), then click Retry.", pgAddr, sm.pgDataDir)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	// Step 2: Launch embedded REartex server from THIS single binary (`REartex.exe --server`)
	// in its own process group so a desktop UI crash never interrupts active backend jobs or web sessions.
	if !isBackendHealthy(600 * time.Millisecond) {
		selfExe, err := os.Executable()
		if err != nil || selfExe == "" {
			return fmt.Errorf("Could not resolve REartex executable path: %v", err)
		}
		onStatus("Starting REartex backend engine…")

		_ = os.MkdirAll(filepath.Dir(sm.logFilePath), 0o755)
		if sm.backendLogFile != nil {
			_ = sm.backendLogFile.Close()
			sm.backendLogFile = nil
		}
		logFile, err := os.OpenFile(sm.logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = fmt.Fprintf(logFile, "\n--- REartex desktop launch %s (single-binary --server) ---\n", time.Now().Format(time.RFC3339))
		}

		cmd := exec.Command(selfExe, "--server", "-addr", backendAddr, "-proxy", proxyAddr)
		cmd.Dir = sm.rootDir
		cmd.Env = buildBackendEnv()
		if logFile != nil {
			cmd.Stdout = logFile
			cmd.Stderr = logFile
			sm.backendLogFile = logFile
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: createNoWindow | createNewProcessGroup,
		}
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("Failed to launch REartex backend (%s --server):\n%v", selfExe, err)
		}
		sm.backendCmd = cmd
		sm.startedBackend = true

		exited := make(chan error, 1)
		sm.backendExited = exited
		go func() { exited <- cmd.Wait() }()

		deadline := time.Now().Add(25 * time.Second)
		for !isBackendHealthy(500 * time.Millisecond) {
			select {
			case err := <-exited:
				sm.startedBackend = false
				detail := readLogTail(sm.logFilePath, 14)
				if detail != "" {
					return fmt.Errorf("REartex backend exited before becoming ready (%v).\n\nLog file: %s\n\nRecent log output:\n%s", err, sm.logFilePath, detail)
				}
				return fmt.Errorf("REartex backend exited before becoming ready (%v).\n\nCheck log: %s", err, sm.logFilePath)
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("Timed out waiting for REartex backend on %s.\n\nCheck log: %s", backendAddr, sm.logFilePath)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	onStatus("Opening REartex workspace…")
	return nil
}

func buildBackendEnv() []string {
	env := os.Environ()
	hasKey := func(k string) bool {
		prefix := strings.ToUpper(k) + "="
		for _, kv := range env {
			if strings.HasPrefix(strings.ToUpper(kv), prefix) {
				return true
			}
		}
		return false
	}
	addDirIfExists := func(k string, paths ...string) {
		if hasKey(k) {
			return
		}
		var found []string
		for _, p := range paths {
			if _, err := os.Stat(p); err == nil {
				found = append(found, p)
			}
		}
		if len(found) > 0 {
			env = append(env, k+"="+strings.Join(found, ";"))
		}
	}
	addDirIfExists("ARTEX_TOOLS_DIR", `D:\Tools`, `C:\Program Files\LLVM\bin`)
	addDirIfExists("GHIDRA_INSTALL_DIR", `D:\Tools\ghidra_11.2.1_PUBLIC`)
	addDirIfExists("IDA_DIR", `D:\Tools\ida94`)
	addDirIfExists("DNSPY_DIR", `D:\Tools\dnSpy`)
	addDirIfExists("JADX_DIR", `D:\Tools\jadx`)
	return env
}

func desktopKeepBackendOnClose() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("ARTEX_DESKTOP_SHUTDOWN_POLICY")), "keep") {
		return true
	}
	v := strings.TrimSpace(os.Getenv("ARTEX_DESKTOP_KEEP_BACKEND"))
	return v == "1" || strings.EqualFold(v, "true")
}

func (sm *serviceManager) shutdown() {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if desktopKeepBackendOnClose() {
		if sm.backendLogFile != nil {
			_, _ = fmt.Fprintf(sm.backendLogFile, "--- REartex desktop window closed %s: keeping background engine running (ARTEX_DESKTOP_KEEP_BACKEND) ---\n", time.Now().Format(time.RFC3339))
			_ = sm.backendLogFile.Close()
			sm.backendLogFile = nil
		}
		return
	}

	if sm.startedBackend && sm.backendCmd != nil && sm.backendCmd.Process != nil {
		pid := sm.backendCmd.Process.Pid
		if sm.backendLogFile != nil {
			_, _ = fmt.Fprintf(sm.backendLogFile, "--- REartex desktop graceful shutdown %s (pid=%d) ---\n", time.Now().Format(time.RFC3339), pid)
		}
		r1, _, _ := procGenerateConsoleCtrlEvt.Call(uintptr(ctrlBreakEvent), uintptr(pid))
		graceful := false
		if r1 != 0 && sm.backendExited != nil {
			select {
			case <-sm.backendExited:
				graceful = true
			case <-time.After(12 * time.Second):
			}
		}
		if !graceful {
			if sm.backendLogFile != nil {
				_, _ = fmt.Fprintf(sm.backendLogFile, "--- REartex desktop shutdown fallback: terminating pid=%d after grace window ---\n", pid)
			}
			_ = sm.backendCmd.Process.Kill()
			if sm.backendExited != nil {
				select {
				case <-sm.backendExited:
				case <-time.After(2 * time.Second):
				}
			}
		}
		sm.startedBackend = false
	}
	if sm.backendLogFile != nil {
		_ = sm.backendLogFile.Close()
		sm.backendLogFile = nil
	}
	if sm.startedPG && sm.pgBinDir != "" {
		pgCtl := filepath.Join(sm.pgBinDir, "pg_ctl.exe")
		if _, err := os.Stat(pgCtl); err == nil {
			cmd := exec.Command(pgCtl, "-D", sm.pgDataDir, "-m", "fast", "stop")
			cmd.SysProcAttr = &syscall.SysProcAttr{
				HideWindow:    true,
				CreationFlags: createNoWindow,
			}
			_ = cmd.Run()
		}
		sm.startedPG = false
	}
}

// acquireSingleInstance enforces strictly one desktop window per session.
// Secondary launches during cold startup signal the activation event (waiting up
// to 3s for the primary instance to register it) so rapid double-clicks never
// open a second blank window.
func acquireSingleInstance() (windows.Handle, windows.Handle, bool) {
	namePtr, err := windows.UTF16PtrFromString(singleMutex)
	if err != nil {
		return 0, 0, false
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		_, _, _ = procAllowSetForegroundWin.Call(^uintptr(0))
		evPtr, _ := windows.UTF16PtrFromString(activateEventName)
		for attempt := 0; attempt < 30; attempt++ {
			ev, openErr := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, evPtr)
			if openErr == nil && ev != 0 {
				_ = windows.SetEvent(ev)
				_ = windows.CloseHandle(ev)
				if h != 0 {
					_ = windows.CloseHandle(h)
				}
				return 0, 0, true
			}
			time.Sleep(100 * time.Millisecond)
		}
		// Fallback for an older instance without the activation event.
		titlePtr, _ := windows.UTF16PtrFromString(appTitle)
		if hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr))); hwnd != 0 {
			if valid, _, _ := procIsWindow.Call(hwnd); valid != 0 {
				showMainWindow(hwnd)
				if h != 0 {
					_ = windows.CloseHandle(h)
				}
				return 0, 0, true
			}
		}
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		return 0, 0, true
	}

	evPtr, _ := windows.UTF16PtrFromString(activateEventName)
	ev, _ := windows.CreateEvent(nil, 0, 0, evPtr)
	return h, ev, false
}

func startActivationWatcher(ctx context.Context, ev windows.Handle, hwndPtr *atomic.Uintptr, pending *atomic.Bool) {
	if ev == 0 {
		return
	}
	go func() {
		for {
			if ctx.Err() != nil {
				return
			}
			res, _ := windows.WaitForSingleObject(ev, 400)
			if res == windows.WAIT_OBJECT_0 {
				if h := hwndPtr.Load(); h != 0 {
					procPostMessageW.Call(h, wmActivateApp, 0, 0)
				} else {
					pending.Store(true)
				}
			}
		}
	}()
}

func setAppUserModelID() {
	idPtr, err := windows.UTF16PtrFromString(appUserModelID)
	if err == nil {
		_, _, _ = procSetAppUserModelID.Call(uintptr(unsafe.Pointer(idPtr)))
	}
}

func computeWindowSize() (uint, uint) {
	sw, _, _ := procGetSystemMetrics.Call(smCxScreen)
	sh, _, _ := procGetSystemMetrics.Call(smCyScreen)
	screenW := int(sw)
	screenH := int(sh)
	if screenW <= 0 {
		screenW = 1920
	}
	if screenH <= 0 {
		screenH = 1080
	}

	dpi := 96
	if procGetDpiForSystem.Find() == nil {
		if d, _, _ := procGetDpiForSystem.Call(); d >= 96 && d <= 480 {
			dpi = int(d)
		}
	}

	w := 1500 * dpi / 96
	h := 920 * dpi / 96
	maxW := screenW * 92 / 100
	maxH := screenH * 88 / 100
	if w > maxW {
		w = maxW
	}
	if h > maxH {
		h = maxH
	}
	minW := 960 * dpi / 96
	minH := 640 * dpi / 96
	if w < minW {
		w = min(minW, screenW)
	}
	if h < minH {
		h = min(minH, screenH)
	}
	return uint(w), uint(h)
}

func rgbToColorRef(r, g, b int) uint32 {
	if r < 0 {
		r = 0
	} else if r > 255 {
		r = 255
	}
	if g < 0 {
		g = 0
	} else if g > 255 {
		g = 255
	}
	if b < 0 {
		b = 0
	} else if b > 255 {
		b = 255
	}
	return uint32(r) | (uint32(g) << 8) | (uint32(b) << 16)
}

func applyWindowTheme(hwnd uintptr, isDark bool, captionColor uint32) {
	if hwnd == 0 {
		return
	}
	var dark int32
	if isDark {
		dark = 1
	}
	_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&dark)), unsafe.Sizeof(dark))
	_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaCaptionColor, uintptr(unsafe.Pointer(&captionColor)), unsafe.Sizeof(captionColor))

	borderColor := rgbToColorRef(0xd4, 0xd4, 0xd8)
	if isDark {
		borderColor = rgbToColorRef(0x2e, 0x2e, 0x36)
	}
	_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaBorderColor, uintptr(unsafe.Pointer(&borderColor)), unsafe.Sizeof(borderColor))
}

func applyNativeWindowPolish(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	applyWindowTheme(hwnd, true, rgbToColorRef(0x0d, 0x0d, 0x13))

	var cornerPref uint32 = dwmwcpRound
	_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaWindowCornerPreference, uintptr(unsafe.Pointer(&cornerPref)), unsafe.Sizeof(cornerPref))

	margins := dwmMargins{CyTopHeight: 1}
	_, _, _ = procDwmExtendFrame.Call(hwnd, uintptr(unsafe.Pointer(&margins)))

	var hinst windows.Handle
	if windows.GetModuleHandleEx(0, nil, &hinst) == nil {
		dpi := uintptr(96)
		if procGetDpiForWindow.Find() == nil {
			if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 && d <= 480 {
				dpi = d
			}
		}
		getMetric := func(idx uintptr) uintptr {
			if procGetSystemMetricsForDpi.Find() == nil {
				if v, _, _ := procGetSystemMetricsForDpi.Call(idx, dpi); v > 0 {
					return v
				}
			}
			v, _, _ := procGetSystemMetrics.Call(idx)
			return v
		}
		bigW, bigH := getMetric(smCxIcon), getMetric(smCyIcon)
		if hBigIcon, _, _ := procLoadImageW.Call(uintptr(hinst), uintptr(1), imageIcon, bigW, bigH, lrShared); hBigIcon != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hBigIcon)
		}
		smW, smH := getMetric(smCxSmIcon), getMetric(smCySmIcon)
		if hSmIcon, _, _ := procLoadImageW.Call(uintptr(hinst), uintptr(1), imageIcon, smW, smH, lrShared); hSmIcon != 0 {
			_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hSmIcon)
		}
	}
}

func getVerticalFrameThickness(hwnd uintptr) int32 {
	dpi := uintptr(96)
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 && d <= 480 {
			dpi = d
		}
	}
	if procGetSystemMetricsForDpi.Find() == nil {
		cy, _, _ := procGetSystemMetricsForDpi.Call(smCyFrame, dpi)
		pad, _, _ := procGetSystemMetricsForDpi.Call(smCxPaddedBorder, dpi)
		if cy+pad > 0 {
			return int32(cy + pad)
		}
	}
	cy, _, _ := procGetSystemMetrics.Call(smCyFrame)
	pad, _, _ := procGetSystemMetrics.Call(smCxPaddedBorder)
	return int32(cy + pad)
}

func getMonitorWorkTop(hwnd uintptr) (int32, bool) {
	hMon, _, _ := procMonitorFromWindow.Call(hwnd, monitorDefaultToNearest)
	if hMon == 0 {
		return 0, false
	}
	var mi monitorInfo
	mi.CbSize = uint32(unsafe.Sizeof(mi))
	ok, _, _ := procGetMonitorInfoW.Call(hMon, uintptr(unsafe.Pointer(&mi)))
	if ok == 0 {
		return 0, false
	}
	return mi.RcWork.Top, true
}

func notifyWindowMaximized(isMax bool) {
	if framelessHasLastMax && framelessLastMax == isMax {
		return
	}
	framelessHasLastMax = true
	framelessLastMax = isMax
	w := framelessWebview
	if w == nil {
		return
	}
	val := "false"
	if isMax {
		val = "true"
	}
	w.Dispatch(func() {
		w.Eval("window.__reartexSetMaximizedState && window.__reartexSetMaximizedState(" + val + ")")
	})
}

func framelessWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	if appTray.handle(hwnd, msg, wParam, lParam) {
		return 0
	}
	switch msg {
	case wmNCCalcSize:
		if wParam != 0 && lParam != 0 {
			params := (*ncCalcSizeParams)(*(*unsafe.Pointer)(unsafe.Pointer(&lParam)))
			origTop := params.Rgrc[0].Top
			res, _, _ := procCallWindowProcW.Call(framelessOrigWndProc, hwnd, msg, wParam, lParam)
			zoomed, _, _ := procIsZoomed.Call(hwnd)
			if zoomed != 0 {
				top := origTop + getVerticalFrameThickness(hwnd)
				if workTop, ok := getMonitorWorkTop(hwnd); ok {
					top = workTop
				}
				params.Rgrc[0].Top = top
			} else {
				params.Rgrc[0].Top = origTop
			}
			return res
		}
	case wmNCActivate:
		res, _, _ := procCallWindowProcW.Call(framelessOrigWndProc, hwnd, msg, wParam, ^uintptr(0))
		return res
	case wmSize:
		res, _, _ := procCallWindowProcW.Call(framelessOrigWndProc, hwnd, msg, wParam, lParam)
		notifyWindowMaximized(wParam == sizeMaximized)
		return res
	case wmAppCommand:
		cmd := (lParam >> 16) & 0x0FFF
		if cmd == appCmdBrowserBackward || cmd == appCmdBrowserForward {
			dir := "back"
			if cmd == appCmdBrowserForward {
				dir = "forward"
			}
			if w := framelessWebview; w != nil {
				w.Dispatch(func() {
					w.Eval("window.__reartexDispatchAppNav && window.__reartexDispatchAppNav('" + dir + "')")
				})
				return 1
			}
		}
	}
	res, _, _ := procCallWindowProcW.Call(framelessOrigWndProc, hwnd, msg, wParam, lParam)
	return res
}

func installFramelessChrome(hwnd uintptr, w webview2.WebView) {
	if hwnd == 0 {
		return
	}
	framelessWebview = w
	framelessCallback = windows.NewCallback(framelessWndProc)
	framelessOrigWndProc, _, _ = procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, framelessCallback)
	_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChanged)
}

func bindWindowControls(hwnd uintptr, w webview2.WebView) {
	_ = w.Bind("__reartexWinStartDrag", func() {
		w.Dispatch(func() {
			state, _, _ := procGetAsyncKeyState.Call(vkLButton)
			if state&0x8000 == 0 {
				return
			}
			_, _, _ = procReleaseCapture.Call()
			_, _, _ = procSendMessageW.Call(hwnd, wmNCLButtonDown, htCaption, 0)
		})
	})
	_ = w.Bind("__reartexWinMinimize", func() {
		w.Dispatch(func() {
			_, _, _ = procShowWindow.Call(hwnd, swMinimize)
		})
	})
	_ = w.Bind("__reartexWinToggleMaximize", func() {
		w.Dispatch(func() {
			zoomed, _, _ := procIsZoomed.Call(hwnd)
			if zoomed != 0 {
				_, _, _ = procShowWindow.Call(hwnd, swRestore)
			} else {
				_, _, _ = procShowWindow.Call(hwnd, swMaximize)
			}
		})
	})
	_ = w.Bind("__reartexWinClose", func() {
		w.Dispatch(func() {
			_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
		})
	})
	_ = w.Bind("__reartexWinIsMaximized", func() bool {
		zoomed, _, _ := procIsZoomed.Call(hwnd)
		return zoomed != 0
	})
	_ = w.Bind("__reartexSyncTheme", func(isDark bool, r, g, b int) {
		colorRef := rgbToColorRef(r, g, b)
		w.Dispatch(func() {
			applyWindowTheme(hwnd, isDark, colorRef)
		})
	})
	_ = w.Bind("__reartexGetDesktopState", func() desktopStatePayload {
		return appController.snapshotState()
	})
	_ = w.Bind("__reartexSetCloseBehavior", func(behavior string) desktopStatePayload {
		return appController.setCloseBehavior(behavior)
	})
	_ = w.Bind("__reartexSaveLastRoute", func(user, path string) {
		appController.saveLastRoute(user, path)
	})
	_ = w.Bind("__reartexClearLastRoute", func() {
		appController.clearLastRoute()
	})
	_ = w.Bind("__reartexOpenInBrowser", func(path string) {
		safe := SanitizeSavedRoutePath(path)
		if safe == "" {
			openURLInBrowser(startURL)
			return
		}
		openURLInBrowser(baseURL + safe)
	})
	_ = w.Bind("__reartexOpenExternalURL", func(rawURL string) {
		if safe := SanitizeExternalBrowserURL(rawURL); safe != "" {
			openURLInBrowser(safe)
		}
	})
	_ = w.Bind("__reartexRequestExit", func(source string) {
		if strings.TrimSpace(source) == "" {
			source = "window_close"
		}
		appController.requestExit(source)
	})
	_ = w.Bind("__reartexExitDialogMounted", func(seq int) {
		appController.ackExitDialogMounted(seq)
	})
	_ = w.Bind("__reartexResolveExit", func(seq int, confirmed bool) {
		appController.resolveExit(seq, confirmed)
	})
}

// desktopInitScript bridges native frameless window controls, desktop preferences,
// exit confirmation events, tray Settings navigation, and dynamic theme sync.
const desktopInitScript = `
(function() {
  if (window.__reartexDesktopInit) return;
  window.__reartexDesktopInit = true;
  window.__ARTEX_DESKTOP__ = true;
  window.__reartexMaximized = false;

  if (document.documentElement) {
    document.documentElement.dataset.reartexDesktop = 'true';
  }
  try {
    window.dispatchEvent(new CustomEvent('reartex-desktop-ready'));
  } catch (_) {}

  window.__reartexApplyDesktopState = function(state) {
    if (!state || typeof state !== 'object') return;
    window.__reartexDesktopState = state;
    try {
      window.dispatchEvent(new CustomEvent('reartex-desktop-state', { detail: state }));
    } catch (_) {}
  };

  window.__reartexBeginExitFlow = function(payload) {
    window.__reartexPendingExitRequest = payload || null;
    try {
      window.dispatchEvent(new CustomEvent('reartex-desktop-exit-request', { detail: payload }));
    } catch (_) {}
  };

  window.__reartexOpenAppPreferences = function() {
    window.__reartexPendingOpenAppPrefs = true;
    try {
      window.dispatchEvent(new CustomEvent('reartex-open-app-preferences'));
    } catch (_) {}
  };

  window.__reartexSetMaximizedState = function(maximized) {
    window.__reartexMaximized = !!maximized;
    try {
      window.dispatchEvent(new CustomEvent('reartex-window-state', { detail: { maximized: !!maximized } }));
    } catch (_) {}
  };

  if (typeof window.__reartexWinIsMaximized === 'function') {
    window.__reartexWinIsMaximized().then(function(m) {
      window.__reartexSetMaximizedState(!!m);
    }).catch(function() {});
  }
  if (typeof window.__reartexGetDesktopState === 'function') {
    window.__reartexGetDesktopState().then(function(st) {
      window.__reartexApplyDesktopState(st);
    }).catch(function() {});
  }

  var colorCanvas = null;
  var lastThemeKey = '';
  function resolveRGB(cssColor) {
    try {
      if (!colorCanvas) {
        colorCanvas = document.createElement('canvas');
        colorCanvas.width = 1;
        colorCanvas.height = 1;
      }
      var ctx = colorCanvas.getContext('2d', { willReadFrequently: true });
      if (!ctx) return null;
      ctx.clearRect(0, 0, 1, 1);
      ctx.fillStyle = cssColor;
      ctx.fillRect(0, 0, 1, 1);
      var d = ctx.getImageData(0, 0, 1, 1).data;
      if (!d || d[3] === 0) return null;
      return [d[0], d[1], d[2]];
    } catch (_) {
      return null;
    }
  }

  function syncDesktopTheme() {
    if (typeof window.__reartexSyncTheme !== 'function') return;
    var root = document.documentElement;
    var body = document.body;
    var hasDarkClass = !!(root && root.classList.contains('dark'));
    var bg = body ? getComputedStyle(body).backgroundColor : '';
    var rgb = bg ? resolveRGB(bg) : null;
    if (!rgb) {
      rgb = hasDarkClass ? [13, 13, 19] : [255, 255, 255];
    }
    var lum = 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
    var isDark = hasDarkClass || lum < 128;
    var key = (isDark ? '1:' : '0:') + rgb.join(',');
    if (key === lastThemeKey) return;
    lastThemeKey = key;
    try {
      window.__reartexSyncTheme(isDark, rgb[0], rgb[1], rgb[2]);
    } catch (_) {}
  }

  var syncScheduled = false;
  function scheduleThemeSync() {
    if (syncScheduled) return;
    syncScheduled = true;
    requestAnimationFrame(function() {
      syncScheduled = false;
      syncDesktopTheme();
    });
  }

  function startThemeObserver() {
    if (document.documentElement) {
      document.documentElement.dataset.reartexDesktop = 'true';
      try {
        new MutationObserver(scheduleThemeSync).observe(document.documentElement, {
          attributes: true,
          attributeFilter: ['class', 'style', 'data-theme-mode', 'data-theme-preset']
        });
      } catch (_) {}
    }
    if (document.body) {
      try {
        new MutationObserver(scheduleThemeSync).observe(document.body, {
          attributes: true,
          attributeFilter: ['class', 'style']
        });
      } catch (_) {}
    }
    try {
      var mq = window.matchMedia('(prefers-color-scheme: dark)');
      if (mq && mq.addEventListener) mq.addEventListener('change', scheduleThemeSync);
    } catch (_) {}
    syncDesktopTheme();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', startThemeObserver, { once: true });
  } else {
    startThemeObserver();
  }
  window.addEventListener('load', scheduleThemeSync);

  function isSplashDocument() {
    var proto = window.location && window.location.protocol;
    return proto !== 'http:' && proto !== 'https:';
  }

  window.__reartexDispatchAppNav = function(dir) {
    if (isSplashDocument()) return true;
    if (typeof window.__reartexHandleAppNav === 'function') {
      window.__reartexHandleAppNav(dir);
      return true;
    }
    if (dir === 'back') {
      if (window.history.length > 1) window.history.back();
    } else if (dir === 'forward') {
      window.history.forward();
    }
    return false;
  };

  var blockMouseSideNav = function(e) {
    if (e.button !== 3 && e.button !== 4) return;
    if (isSplashDocument()) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (typeof window.__reartexHasNavHandlers === 'function' && window.__reartexHasNavHandlers()) {
      e.preventDefault();
      e.stopPropagation();
      if (e.type === 'mouseup') {
        window.__reartexDispatchAppNav(e.button === 3 ? 'back' : 'forward');
      }
    }
  };
  window.addEventListener('mousedown', blockMouseSideNav, true);
  window.addEventListener('mouseup', blockMouseSideNav, true);
  window.addEventListener('auxclick', blockMouseSideNav, true);

  function resolveExternalHTTPURL(rawHref) {
    if (!rawHref || typeof rawHref !== 'string') return '';
    var trimmed = rawHref.trim();
    if (!trimmed || trimmed.charAt(0) === '#') return '';
    try {
      var parsed = new URL(trimmed, window.location.href);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
      if (parsed.origin === window.location.origin) return '';
      return parsed.href;
    } catch (_) {
      return '';
    }
  }

  function interceptExternalLink(e) {
    if (e.defaultPrevented) return;
    if (e.type === 'click' && e.button !== 0) return;
    if (e.type === 'auxclick' && e.button !== 1) return;
    var el = e.target && e.target.nodeType === 1 ? e.target : (e.target && e.target.parentElement);
    var anchor = el && el.closest ? el.closest('a[href]') : null;
    if (!anchor || anchor.hasAttribute('download')) return;
    var ext = resolveExternalHTTPURL(anchor.getAttribute('href') || anchor.href);
    if (!ext) return;
    if (typeof window.__reartexOpenExternalURL === 'function') {
      e.preventDefault();
      e.stopPropagation();
      try { window.__reartexOpenExternalURL(ext); } catch (_) {}
    }
  }
  document.addEventListener('click', interceptExternalLink, true);
  document.addEventListener('auxclick', interceptExternalLink, true);

  var origWindowOpen = window.open;
  window.open = function(url, target, features) {
    var ext = resolveExternalHTTPURL(typeof url === 'string' ? url : (url ? String(url) : ''));
    if (ext && typeof window.__reartexOpenExternalURL === 'function') {
      try { window.__reartexOpenExternalURL(ext); } catch (_) {}
      return null;
    }
    return origWindowOpen ? origWindowOpen.apply(window, arguments) : null;
  };

  window.addEventListener('keydown', function(e) {
    if (e.ctrlKey && e.shiftKey && (e.key === 'R' || e.key === 'r')) {
      return;
    }
    if (e.key === 'F5') {
      e.preventDefault();
      return;
    }
    if (e.altKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
      e.preventDefault();
      window.__reartexDispatchAppNav(e.key === 'ArrowLeft' ? 'back' : 'forward');
      return;
    }
    if (e.ctrlKey && !e.shiftKey && !e.altKey && (e.key === 'p' || e.key === 'P' || e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      return;
    }
  }, false);
})();
`

func attachParentConsoleIfNeeded() {
	if _, err := os.Stdout.Stat(); err == nil {
		return
	}
	if r1, _, _ := procAttachConsole.Call(attachParentProcess); r1 != 0 {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
			os.Stderr = f
		}
	}
}

func resolveRootDir() string {
	exePath, _ := os.Executable()
	return ResolveAppRootDir(exePath, os.Stat)
}

func main() {
	// 1. Exec shim / MCP drop mode.
	server.RunExecShimIfRequested(os.Args)

	// 2. Single-binary headless server mode (`REartex.exe --server ...` or server CLI flags).
	if isServer, serverArgs := ParseServerModeArgs(os.Args[1:]); isServer {
		attachParentConsoleIfNeeded()
		server.SealProcessEnv()
		os.Exit(appserver.Run(version, serverArgs))
	}

	// 3. Desktop GUI mode: lock Win32 STA UI thread ONLY for GUI mode.
	runtime.LockOSThread()
	setAppUserModelID()

	mutexHandle, activateEvent, alreadyOpen := acquireSingleInstance()
	if alreadyOpen {
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	var hwndAtomic atomic.Uintptr
	var pendingActivate atomic.Bool
	startActivationWatcher(ctx, activateEvent, &hwndAtomic, &pendingActivate)

	rootDir := resolveRootDir()
	sm := newServiceManager(rootDir)
	appController.init(rootDir, sm)

	profileDir := filepath.Join(rootDir, "data", "webview2_profile")
	_ = os.MkdirAll(profileDir, 0o755)

	winW, winH := computeWindowSize()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     true,
		DataPath:  profileDir,
		AutoFocus: true,
		WindowOptions: webview2.WindowOptions{
			Title:  appTitle,
			Width:  winW,
			Height: winH,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		cancel()
		if activateEvent != 0 {
			_ = windows.CloseHandle(activateEvent)
		}
		if mutexHandle != 0 {
			_ = windows.CloseHandle(mutexHandle)
		}
		return
	}

	hwnd := uintptr(w.Window())
	hwndAtomic.Store(hwnd)
	applyNativeWindowPolish(hwnd)
	installFramelessChrome(hwnd, w)
	trayAvail := appTray.install(hwnd)
	appController.attachWindow(hwnd, w, trayAvail)
	if pendingActivate.Swap(false) {
		showMainWindow(hwnd)
	}

	bridgeReady := make(chan struct{})
	var bridgeReadyOnce sync.Once
	_ = w.Bind("__reartexSplashReady", func() string {
		bridgeReadyOnce.Do(func() { close(bridgeReady) })
		return SplashRecoveryURL(appController.isAppLoaded(), startURL)
	})

	bindWindowControls(hwnd, w)
	w.Init(desktopInitScript)
	w.SetHtml(BuildSplashHTML(logoMarkSVG))

	setSplashStatus := func(msg string) {
		b, _ := json.Marshal(msg)
		w.Dispatch(func() {
			w.Eval("window.__setStatus && window.__setStatus(" + string(b) + ")")
		})
	}
	setSplashError := func(msg string) {
		b, _ := json.Marshal(msg)
		w.Dispatch(func() {
			w.Eval("window.__setError && window.__setError(" + string(b) + ")")
		})
	}

	boot := func() {
		appController.mu.Lock()
		if appController.booting || appController.exiting {
			appController.mu.Unlock()
			return
		}
		appController.booting = true
		appController.mu.Unlock()

		go func() {
			defer func() {
				appController.mu.Lock()
				appController.booting = false
				appController.mu.Unlock()
			}()

			if err := sm.ensureStarted(ctx, setSplashStatus); err != nil {
				if ctx.Err() == nil {
					setSplashError(err.Error())
				}
				return
			}
			splashReady := false
			select {
			case <-bridgeReady:
				splashReady = true
			case <-time.After(1200 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			appController.setAppLoaded(true)
			if splashReady {
				script := BuildSplashTransitionScript(startURL)
				w.Dispatch(func() {
					// Replace the NavigateToString splash entry in place so pressing
					// Mouse Back or Alt+Left from the landing page never returns to splash.
					w.Eval(script)
				})
			} else {
				w.Dispatch(func() {
					w.Navigate(startURL)
				})
			}
			go func() {
				for _, delay := range []time.Duration{450 * time.Millisecond, 1200 * time.Millisecond} {
					select {
					case <-time.After(delay):
						w.Dispatch(func() {
							w.Eval(desktopInitScript)
							w.Eval("window.dispatchEvent(new CustomEvent('reartex-desktop-ready'))")
						})
						appController.pushStateToWeb()
					case <-ctx.Done():
						return
					}
				}
			}()
		}()
	}

	_ = w.Bind("reartexRetry", func() {
		setSplashStatus("Retrying startup…")
		boot()
	})

	boot()
	w.Run()
	appTray.remove()

	cancel()
	sm.shutdown()
	if activateEvent != 0 {
		_ = windows.CloseHandle(activateEvent)
	}
	if mutexHandle != 0 {
		_ = windows.CloseHandle(mutexHandle)
	}
	os.Exit(0)
}
