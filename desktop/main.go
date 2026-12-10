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
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"
)

//go:embed assets/logo-mark.svg
var logoMarkSVG string

const (
	appTitle       = "REartex"
	appUserModelID = "REartex.Desktop.App"
	singleMutex    = "Local\\REartexDesktopApp_SingleInstance_v1"

	pgAddr      = "127.0.0.1:5433"
	backendAddr = "127.0.0.1:8787"
	proxyAddr   = "127.0.0.1:8788"
	healthURL   = "http://127.0.0.1:8787/api/health"
	startURL    = "http://127.0.0.1:8787/function/tasks"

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

	framelessOrigWndProc uintptr
	framelessCallback    uintptr
	framelessWebview     webview2.WebView
	framelessLastMax     bool
	framelessHasLastMax  bool
)

func init() {
	// Win32 UI message loop and WebView2 COM STA strictly require OS thread affinity.
	runtime.LockOSThread()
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

func findPostgresBinDir(rootDir string) string {
	candidates := []string{
		os.Getenv("ARTEX_PG_BIN"),
		filepath.Join(rootDir, "pgsql", "bin"),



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

func (sm *serviceManager) ensureStarted(ctx context.Context, onStatus func(string)) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	// Fast path: backend is already running & healthy
	if isBackendHealthy(600 * time.Millisecond) {
		onStatus("Connecting to REartex engine…")
		return nil
	}

	// Step 1: Ensure PostgreSQL on 127.0.0.1:5433
	if !isTCPReady(pgAddr, 400*time.Millisecond) {
		if sm.pgBinDir == "" {
			return fmt.Errorf("PostgreSQL is not running on %s and postgres.exe could not be located (set ARTEX_PG_BIN or start PostgreSQL manually)", pgAddr)
		}
		if _, err := os.Stat(sm.pgDataDir); err != nil {
			return fmt.Errorf("PostgreSQL data directory not found at %s", sm.pgDataDir)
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
			return fmt.Errorf("failed to start PostgreSQL (%s): %w", pgExe, err)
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
				return fmt.Errorf("timed out waiting for PostgreSQL on %s", pgAddr)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	// Step 2: Ensure artex.exe backend on 127.0.0.1:8787
	if !isBackendHealthy(600 * time.Millisecond) {
		artexExe := filepath.Join(sm.rootDir, "artex.exe")
		if _, err := os.Stat(artexExe); err != nil {
			return fmt.Errorf("backend binary not found at %s", artexExe)
		}
		onStatus("Starting REartex backend engine…")

		_ = os.MkdirAll(filepath.Dir(sm.logFilePath), 0o755)
		logFile, err := os.OpenFile(sm.logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = fmt.Fprintf(logFile, "\n--- REartex desktop launch %s ---\n", time.Now().Format(time.RFC3339))
		}

		cmd := exec.Command(artexExe, "-addr", backendAddr, "-proxy", proxyAddr)
		cmd.Dir = sm.rootDir
		cmd.Env = os.Environ()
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
			return fmt.Errorf("failed to launch artex.exe: %w", err)
		}
		sm.backendCmd = cmd
		sm.startedBackend = true

		// Watch exit once so both startup and graceful shutdown share the same Wait channel
		exited := make(chan error, 1)
		sm.backendExited = exited
		go func() { exited <- cmd.Wait() }()

		deadline := time.Now().Add(25 * time.Second)
		for !isBackendHealthy(500 * time.Millisecond) {
			select {
			case err := <-exited:
				return fmt.Errorf("artex.exe exited prematurely (%v). Check log: %s", err, sm.logFilePath)
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("timed out waiting for REartex backend on %s. Check log: %s", backendAddr, sm.logFilePath)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	onStatus("Opening REartex workspace…")
	return nil
}


// desktopShutdownPolicy determines what happens to desktop-launched background services
// when the window closes:
//   - Pre-existing external engines (!sm.startedBackend) are NEVER stopped (independent lifecycle).
//   - If ARTEX_DESKTOP_KEEP_BACKEND=1 or ARTEX_DESKTOP_SHUTDOWN_POLICY=keep, desktop-launched
//     services stay running in the background so long-running RE tasks survive window close.
//   - Default ("graceful"): delivers CTRL_BREAK_EVENT to artex.exe's process group so its
//     httpSrv.Shutdown + task drain + DB flush complete cleanly (12s grace), falling back to
//     Process.Kill only if the engine hangs, and then stops PostgreSQL via pg_ctl -m fast stop.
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
		// Trigger artex.exe's graceful signal.NotifyContext(os.Interrupt) drain via CTRL_BREAK_EVENT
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

func focusExistingInstance() (windows.Handle, bool) {
	namePtr, err := windows.UTF16PtrFromString(singleMutex)
	if err != nil {
		return 0, false
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		titlePtr, _ := windows.UTF16PtrFromString(appTitle)
		// Retry briefly in case the first instance is still creating its window.
		for attempt := 0; attempt < 4; attempt++ {
			hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
			if hwnd != 0 {
				valid, _, _ := procIsWindow.Call(hwnd)
				if valid != 0 {
					iconic, _, _ := procIsIconic.Call(hwnd)
					if iconic != 0 {
						_, _, _ = procShowWindow.Call(hwnd, swRestore)
					} else {
						_, _, _ = procShowWindow.Call(hwnd, swShow)
					}
					_, _, _ = procSetForegroundWindow.Call(hwnd)
					if h != 0 {
						_ = windows.CloseHandle(h)
					}
					return 0, true
				}
			}
			time.Sleep(80 * time.Millisecond)
		}
		// Existing mutex holder has no window (zombie process) — do NOT block launching a fresh window.
		return h, false
	}
	return h, false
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

	// Target generous 1500x920 logical px scaled for HiDPI displays, clamped to 92% x 88% of screen.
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
	// Win32 COLORREF is 0x00BBGGRR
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

	// Harmonized subtle 1px Windows 11 outer border: dark #2e2e36, light #d4d4d8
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
	// Initial theme matches the dark splash screen; web pages sync dynamically via __reartexSyncTheme.
	applyWindowTheme(hwnd, true, rgbToColorRef(0x0d, 0x0d, 0x13))

	// Native Windows 11 rounded corners + 1px DWM glass frame extension to keep native drop shadow.
	var cornerPref uint32 = dwmwcpRound
	_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaWindowCornerPreference, uintptr(unsafe.Pointer(&cornerPref)), unsafe.Sizeof(cornerPref))

	margins := dwmMargins{CyTopHeight: 1}
	_, _, _ = procDwmExtendFrame.Call(hwnd, uintptr(unsafe.Pointer(&margins)))

	// Explicitly set crisp high-DPI big (taskbar/Alt+Tab) and small icons from embedded resource ID 1.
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
	switch msg {
	case wmNCCalcSize:
		if wParam != 0 && lParam != 0 {
			params := (*ncCalcSizeParams)(*(*unsafe.Pointer)(unsafe.Pointer(&lParam)))
			origTop := params.Rgrc[0].Top
			// Let the default WndProc compute native invisible side/bottom resize borders.
			res, _, _ := procCallWindowProcW.Call(framelessOrigWndProc, hwnd, msg, wParam, lParam)
			zoomed, _, _ := procIsZoomed.Call(hwnd)
			if zoomed != 0 {
				top := origTop + getVerticalFrameThickness(hwnd)
				if workTop, ok := getMonitorWorkTop(hwnd); ok {
					top = workTop
				}
				params.Rgrc[0].Top = top
			} else {
				// Reclaim the entire top OS caption bar seamlessly.
				params.Rgrc[0].Top = origTop
			}
			return res
		}
	case wmNCActivate:
		// Pass lParam=-1 so DefWindowProc updates activation state without repainting a classic titlebar.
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
	// Force immediate WM_NCCALCSIZE + WM_SIZE so WebView2 expands into the reclaimed top bar.
	_, _, _ = procSetWindowPos.Call(hwnd, 0, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoZOrder|swpNoActivate|swpFrameChanged)
}

func bindWindowControls(hwnd uintptr, w webview2.WebView) {
	_ = w.Bind("__reartexWinStartDrag", func() {
		w.Dispatch(func() {
			// Guard against quick click/double-click where left button was already released.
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
}

func buildSplashHTML() string {
	return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>REartex</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: 100%;
    height: 100%;
    background: #0d0d13;
    color: #f4f4f5;
    font-family: "Segoe UI Variable", "Segoe UI", system-ui, -apple-system, sans-serif;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    user-select: none;
  }
  .titlebar {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    height: 40px;
    display: flex;
    align-items: stretch;
    justify-content: flex-end;
    z-index: 20;
  }
  .drag-zone {
    flex: 1;
    height: 100%;
  }
  .win-btn {
    width: 44px;
    height: 40px;
    border: none;
    background: transparent;
    color: #a1a1aa;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: default;
    transition: background-color 120ms ease, color 120ms ease;
  }
  .win-btn:hover {
    background: rgba(255, 255, 255, 0.08);
    color: #f4f4f5;
  }
  .win-btn.close:hover {
    background: #e81123;
    color: #ffffff;
  }
  .wrap {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 22px;
    max-width: 460px;
    padding: 32px;
    text-align: center;
  }
  .mark {
    width: 168px;
    height: auto;
    display: flex;
    align-items: center;
    justify-content: center;
    animation: breathe 2.2s ease-in-out infinite;
  }
  .mark svg {
    width: 100%;
    height: auto;
    display: block;
  }
  @keyframes breathe {
    0%, 100% { opacity: 0.92; transform: translateY(0); }
    50% { opacity: 1; transform: translateY(-2px); }
  }
  .brand {
    font-size: 20px;
    font-weight: 500;
    letter-spacing: 0.24em;
    padding-left: 0.24em;
    color: #f4f4f5;
  }
  .brand .re {
    color: #818cf8;
    font-weight: 600;
  }
  .status-row {
    display: flex;
    align-items: center;
    gap: 10px;
    font-size: 13px;
    color: #a1a1aa;
  }
  .spinner {
    width: 14px;
    height: 14px;
    border-radius: 50%;
    border: 2px solid rgba(129, 140, 248, 0.22);
    border-top-color: #818cf8;
    animation: spin 0.75s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  .error-box {
    display: none;
    flex-direction: column;
    gap: 12px;
    padding: 16px 18px;
    border-radius: 10px;
    background: rgba(239, 68, 68, 0.1);
    border: 1px solid rgba(239, 68, 68, 0.35);
    color: #fecaca;
    font-size: 12.5px;
    line-height: 1.5;
    text-align: left;
    user-select: text;
    width: 100%;
    word-break: break-word;
  }
  .retry-btn {
    align-self: flex-start;
    padding: 7px 16px;
    border-radius: 7px;
    border: 1px solid rgba(129, 140, 248, 0.45);
    background: #4f46e5;
    color: #ffffff;
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }
  .retry-btn:hover { background: #6366f1; }
</style>
</head>
<body>
  <div class="titlebar">
    <div class="drag-zone" id="splash-drag"></div>
    <button class="win-btn" type="button" aria-label="Minimize" onclick="window.__reartexWinMinimize && window.__reartexWinMinimize()">
      <svg width="10" height="10" viewBox="0 0 10 10"><path d="M1 5h8" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
    <button class="win-btn" type="button" aria-label="Maximize" onclick="window.__reartexWinToggleMaximize && window.__reartexWinToggleMaximize()">
      <svg width="10" height="10" viewBox="0 0 10 10"><rect x="1.5" y="1.5" width="7" height="7" fill="none" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
    <button class="win-btn close" type="button" aria-label="Close" onclick="window.__reartexWinClose && window.__reartexWinClose()">
      <svg width="10" height="10" viewBox="0 0 10 10"><path d="M1.5 1.5l7 7M8.5 1.5l-7 7" stroke="currentColor" stroke-width="1.1"/></svg>
    </button>
  </div>
  <div class="wrap">
    <div class="mark">` + logoMarkSVG + `</div>
    <div class="brand"><span class="re">RE</span>ARTEX</div>
    <div id="status-row" class="status-row">
      <div class="spinner"></div>
      <span id="status-text">Initializing REartex…</span>
    </div>
    <div id="error-box" class="error-box">
      <div id="error-text"></div>
      <button class="retry-btn" onclick="window.reartexRetry && window.reartexRetry()">Retry</button>
    </div>
  </div>
  <script>
    (function() {
      var drag = document.getElementById('splash-drag');
      if (drag) {
        drag.addEventListener('mousedown', function(e) {
          if (e.button === 0 && e.detail === 1 && window.__reartexWinStartDrag) {
            window.__reartexWinStartDrag();
          }
        });
        drag.addEventListener('dblclick', function() {
          if (window.__reartexWinToggleMaximize) window.__reartexWinToggleMaximize();
        });
      }
      var notifyReady = function() {
        if (window.__ARTEX_DESKTOP__ && typeof window.__reartexWinClose === 'function' && typeof window.__reartexSplashReady === 'function') {
          window.__reartexSplashReady();
          return true;
        }
        return false;
      };
      if (!notifyReady()) {
        var tries = 0;
        var timer = setInterval(function() {
          if (notifyReady() || ++tries > 40) clearInterval(timer);
        }, 15);
      }
    })();
    window.__setStatus = function(msg) {
      document.getElementById('status-row').style.display = 'flex';
      document.getElementById('error-box').style.display = 'none';
      document.getElementById('status-text').textContent = msg;
    };
    window.__setError = function(msg) {
      document.getElementById('status-row').style.display = 'none';
      document.getElementById('error-box').style.display = 'flex';
      document.getElementById('error-text').textContent = msg;
    };
  </script>
</body>
</html>`
}

// desktopInitScript bridges native frameless window controls & dynamic theme sync to the web UI,
// and prevents browser-only shortcuts (like F5 reload or Alt+Left/Right history back) from
// disrupting the IDA-style Reverse Engineering IDE while preserving Ctrl+C/V/X/A/Z and Ctrl+Shift+R.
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

  window.__reartexDispatchAppNav = function(dir) {
    if (typeof window.__reartexHandleAppNav === 'function') {
      window.__reartexHandleAppNav(dir);
      return true;
    }
    if (dir === 'back') window.history.back();
    else if (dir === 'forward') window.history.forward();
    return false;
  };

  var blockMouseSideNav = function(e) {
    if (e.button !== 3 && e.button !== 4) return;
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

  window.addEventListener('keydown', function(e) {
    // Allow intentional hard reload with Ctrl+Shift+R
    if (e.ctrlKey && e.shiftKey && (e.key === 'R' || e.key === 'r')) {
      return;
    }
    // Prevent native F5 page refresh so RE IDE can handle F5 (Decompile) cleanly
    if (e.key === 'F5') {
      e.preventDefault();
      return;
    }
    // Route Alt+Left / Alt+Right globally through REartex's 3-tier navigation stack
    if (e.altKey && (e.key === 'ArrowLeft' || e.key === 'ArrowRight')) {
      e.preventDefault();
      window.__reartexDispatchAppNav(e.key === 'ArrowLeft' ? 'back' : 'forward');
      return;
    }
    // Prevent native browser print / save-page dialogs
    if (e.ctrlKey && !e.shiftKey && !e.altKey && (e.key === 'p' || e.key === 'P' || e.key === 's' || e.key === 'S')) {
      e.preventDefault();
      return;
    }
  }, false);
})();
`

func resolveRootDir() string {
	exePath, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exePath)
		if _, err := os.Stat(filepath.Join(dir, "artex.exe")); err == nil {
			return dir
		}
		// Fallback: if running from desktop/ subdirectory during development
		parent := filepath.Dir(dir)
		if _, err := os.Stat(filepath.Join(parent, "artex.exe")); err == nil {
			return parent
		}
		return dir
	}
	wd, _ := os.Getwd()
	return wd
}

func main() {
	setAppUserModelID()
	mutexHandle, alreadyOpen := focusExistingInstance()
	if alreadyOpen {
		return
	}

	rootDir := resolveRootDir()
	profileDir := filepath.Join(rootDir, "data", "webview2_profile")
	_ = os.MkdirAll(profileDir, 0o755)

	winW, winH := computeWindowSize()

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     true, // preserves standard Copy/Paste right-click menu & F12 DevTools if needed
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
		if mutexHandle != 0 {
			_ = windows.CloseHandle(mutexHandle)
		}
		return
	}

	hwnd := uintptr(w.Window())
	applyNativeWindowPolish(hwnd)
	installFramelessChrome(hwnd, w)

	bridgeReady := make(chan struct{})
	var bridgeReadyOnce sync.Once
	_ = w.Bind("__reartexSplashReady", func() {
		bridgeReadyOnce.Do(func() { close(bridgeReady) })
	})

	bindWindowControls(hwnd, w)
	w.Init(desktopInitScript)
	w.SetHtml(buildSplashHTML())

	sm := newServiceManager(rootDir)

	ctx, cancel := context.WithCancel(context.Background())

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

	var boot func()
	boot = func() {
		go func() {
			if err := sm.ensureStarted(ctx, setSplashStatus); err != nil {
				if ctx.Err() == nil {
					setSplashError(err.Error())
				}
				return
			}
			// Wait until WebView2 finishes registering all AddScriptToExecuteOnDocumentCreated
			// IPC bindings before triggering the first HTTP navigation (prevents fast-path race).
			select {
			case <-bridgeReady:
			case <-time.After(350 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			w.Dispatch(func() {
				w.Navigate(startURL)
			})
			// Belt-and-suspenders re-notify in case React hydrated slightly before script registration.
			go func() {
				for _, delay := range []time.Duration{450 * time.Millisecond, 1200 * time.Millisecond} {
					select {
					case <-time.After(delay):
						w.Dispatch(func() {
							w.Eval(desktopInitScript)
							w.Eval("window.dispatchEvent(new CustomEvent('reartex-desktop-ready'))")
						})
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

	// Clean, immediate shutdown so WebView2 COM threads never leave a ghost REartex.exe process.
	cancel()
	sm.shutdown()
	if mutexHandle != 0 {
		_ = windows.CloseHandle(mutexHandle)
	}
	os.Exit(0)
}
