package main

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The tray and the window subclass both run on the WebView UI thread.
const (
	wmTray            = 0x8000 + 117
	wmActivateApp     = 0x8000 + 118
	wmTimer           = 0x0113
	wmDestroy         = 0x0002
	trayHealthTimerID = 101
	trayID            = 1
	trayOpen          = 1
	trayOpenBrowser   = 2
	traySettings      = 3
	trayExit          = 4
	nimAdd            = 0
	nimModify         = 1
	nimDelete         = 2
	swHide            = 0
	swShowNormal      = 1
)

var (
	appTray         notificationIcon
	notifyIcon      = shell32.NewProc("Shell_NotifyIconW")
	shellExecuteW   = shell32.NewProc("ShellExecuteW")
	registerMessage = user32.NewProc("RegisterWindowMessageW")
	createPopup     = user32.NewProc("CreatePopupMenu")
	appendMenu      = user32.NewProc("AppendMenuW")
	trackPopup      = user32.NewProc("TrackPopupMenu")
	destroyMenu     = user32.NewProc("DestroyMenu")
	cursorPosition  = user32.NewProc("GetCursorPos")
	setTimer        = user32.NewProc("SetTimer")
	killTimer       = user32.NewProc("KillTimer")
	isWindowVisible = user32.NewProc("IsWindowVisible")
)

// NOTIFYICONDATAW. Keep the original callback format (wParam = icon ID).
type notifyIconData struct {
	size                uint32
	window              uintptr
	id, flags, callback uint32
	icon                uintptr
	tip                 [128]uint16
	state, stateMask    uint32
	info                [256]uint16
	version             uint32
	infoTitle           [64]uint16
	infoFlags           uint32
	guid                windows.GUID
	balloonIcon         uintptr
}

type notificationIcon struct {
	data           notifyIconData
	taskbarCreated uintptr
	added, exiting bool
	timerActive    bool
}

func trayDisabledByEnv() bool {
	v := strings.TrimSpace(os.Getenv("ARTEX_DESKTOP_NO_TRAY"))
	return v == "1" || strings.EqualFold(v, "true")
}

func showMainWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	appTray.stopHiddenWatch(hwnd)
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	} else {
		procShowWindow.Call(hwnd, swShow)
	}
	procSetForegroundWindow.Call(hwnd)
}

func openURLInBrowser(rawURL string) {
	verb, err1 := windows.UTF16PtrFromString("open")
	target, err2 := windows.UTF16PtrFromString(rawURL)
	if err1 != nil || err2 != nil {
		return
	}
	_, _, _ = shellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, swShowNormal)
}

func (t *notificationIcon) startHiddenWatch(hwnd uintptr) {
	if hwnd == 0 || t.timerActive {
		return
	}
	if id, _, _ := setTimer.Call(hwnd, trayHealthTimerID, 3000, 0); id != 0 {
		t.timerActive = true
	}
}

func (t *notificationIcon) stopHiddenWatch(hwnd uintptr) {
	if hwnd == 0 || !t.timerActive {
		return
	}
	killTimer.Call(hwnd, trayHealthTimerID)
	t.timerActive = false
}

func (t *notificationIcon) install(hwnd uintptr) bool {
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	t.taskbarCreated, _, _ = registerMessage.Call(uintptr(unsafe.Pointer(name)))
	icon, _, _ := procSendMessageW.Call(hwnd, 0x007f, iconSmall, 0) // WM_GETICON
	if icon == 0 {
		icon, _, _ = procSendMessageW.Call(hwnd, 0x007f, iconBig, 0)
	}
	t.data = notifyIconData{
		size:     uint32(unsafe.Sizeof(t.data)),
		window:   hwnd,
		id:       trayID,
		flags:    1 | 2 | 4,
		callback: wmTray,
		icon:     icon,
	}
	tip, _ := windows.UTF16FromString(appTitle)
	copy(t.data.tip[:], tip)
	return t.ensure()
}

func (t *notificationIcon) notify(op uintptr) bool {
	ok, _, _ := notifyIcon.Call(op, uintptr(unsafe.Pointer(&t.data)))
	return ok != 0
}

func (t *notificationIcon) ensure() bool {
	if t.exiting || t.data.icon == 0 || trayDisabledByEnv() {
		t.added = false
		return false
	}
	t.added = (t.added && t.notify(nimModify)) || t.notify(nimAdd)
	return t.added
}

func (t *notificationIcon) remove() {
	t.stopHiddenWatch(t.data.window)
	if t.added {
		t.notify(nimDelete)
		t.added = false
	}
}

func (t *notificationIcon) handle(hwnd, msg, wp, lp uintptr) bool {
	if hwnd != t.data.window {
		return false
	}
	if msg == wmActivateApp {
		showMainWindow(hwnd)
		return true
	}
	if t.exiting {
		if msg == wmDestroy {
			t.remove()
		}
		return false
	}
	switch msg {
	case wmClose:
		return appController.handleWindowClose(hwnd)
	case wmTimer:
		if wp != trayHealthTimerID {
			return false
		}
		vis, _, _ := isWindowVisible.Call(hwnd)
		if vis != 0 {
			t.stopHiddenWatch(hwnd)
			return true
		}
		// If the tray icon vanished while hidden, recover the window immediately
		// so the user is never stranded without a way back.
		if !t.ensure() {
			appController.setTrayAvailable(false)
			showMainWindow(hwnd)
		}
		return true
	case wmTray:
		if wp != trayID {
			return false
		}
		switch lp {
		case 0x0202, 0x0400, 0x0401: // left release, NIN_SELECT, NIN_KEYSELECT
			showMainWindow(hwnd)
		case 0x0205, 0x007b: // right release, WM_CONTEXTMENU
			t.menu(hwnd)
		}
		return true
	case wmDestroy:
		t.remove()
	default:
		if msg != 0 && msg == t.taskbarCreated {
			// Explorer recreates its notification area on restart.
			t.added = false
			ok := t.ensure()
			appController.setTrayAvailable(ok)
			if !ok {
				showMainWindow(hwnd)
			}
		}
	}
	return false
}

func (t *notificationIcon) menu(hwnd uintptr) {
	menu, _, _ := createPopup.Call()
	if menu == 0 {
		showMainWindow(hwnd)
		return
	}
	defer destroyMenu.Call(menu)

	openLbl, _ := windows.UTF16PtrFromString("&Open REartex")
	browserLbl, _ := windows.UTF16PtrFromString("Open in &browser")
	settingsLbl, _ := windows.UTF16PtrFromString("&Settings")
	exitLbl, _ := windows.UTF16PtrFromString(TrayExitMenuLabel(appController.exitScope()))

	appendMenu.Call(menu, 0, trayOpen, uintptr(unsafe.Pointer(openLbl)))
	appendMenu.Call(menu, 0, trayOpenBrowser, uintptr(unsafe.Pointer(browserLbl)))
	appendMenu.Call(menu, 0, traySettings, uintptr(unsafe.Pointer(settingsLbl)))
	appendMenu.Call(menu, 0x800, 0, 0) // MF_SEPARATOR
	appendMenu.Call(menu, 0, trayExit, uintptr(unsafe.Pointer(exitLbl)))

	var pt struct{ x, y int32 }
	cursorPosition.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON
	cmd, _, _ := trackPopup.Call(menu, 0x182, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	procPostMessageW.Call(hwnd, 0, 0, 0)
	switch cmd {
	case trayOpen:
		showMainWindow(hwnd)
	case trayOpenBrowser:
		openURLInBrowser(startURL)
	case traySettings:
		showMainWindow(hwnd)
		appController.openApplicationPreferences()
	case trayExit:
		// Never remove the tray icon or set exiting=true until exit is confirmed.
		appController.requestExit("tray")
	}
}
