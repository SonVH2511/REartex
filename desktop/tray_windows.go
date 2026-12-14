package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// The tray and the window subclass both run on the WebView UI thread.
const (
	wmTray    = 0x8000 + 117
	trayID    = 1
	trayOpen  = 1
	trayExit  = 2
	nimAdd    = 0
	nimModify = 1
	nimDelete = 2
)

var (
	appTray         notificationIcon
	notifyIcon      = shell32.NewProc("Shell_NotifyIconW")
	registerMessage = user32.NewProc("RegisterWindowMessageW")
	createPopup     = user32.NewProc("CreatePopupMenu")
	appendMenu      = user32.NewProc("AppendMenuW")
	trackPopup      = user32.NewProc("TrackPopupMenu")
	destroyMenu     = user32.NewProc("DestroyMenu")
	cursorPosition  = user32.NewProc("GetCursorPos")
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
}

func showMainWindow(hwnd uintptr) {
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	} else {
		procShowWindow.Call(hwnd, swShow)
	}
	procSetForegroundWindow.Call(hwnd)
}

func (t *notificationIcon) install(hwnd uintptr) {
	name, _ := windows.UTF16PtrFromString("TaskbarCreated")
	t.taskbarCreated, _, _ = registerMessage.Call(uintptr(unsafe.Pointer(name)))
	icon, _, _ := procSendMessageW.Call(hwnd, 0x007f, iconSmall, 0) // WM_GETICON
	if icon == 0 {
		icon, _, _ = procSendMessageW.Call(hwnd, 0x007f, iconBig, 0)
	}
	t.data = notifyIconData{size: uint32(unsafe.Sizeof(t.data)), window: hwnd,
		id: trayID, flags: 1 | 2 | 4, callback: wmTray, icon: icon}
	tip, _ := windows.UTF16FromString(appTitle)
	copy(t.data.tip[:], tip)
	t.ensure()
}

func (t *notificationIcon) notify(op uintptr) bool {
	ok, _, _ := notifyIcon.Call(op, uintptr(unsafe.Pointer(&t.data)))
	return ok != 0
}

func (t *notificationIcon) ensure() bool {
	if t.exiting || t.data.icon == 0 {
		return false
	}
	t.added = (t.added && t.notify(nimModify)) || t.notify(nimAdd)
	return t.added
}

func (t *notificationIcon) remove() {
	if t.added {
		t.notify(nimDelete)
		t.added = false
	}
}

func (t *notificationIcon) handle(hwnd, msg, wp, lp uintptr) bool {
	if hwnd != t.data.window || t.exiting {
		return false
	}
	switch msg {
	case wmClose:
		// Never leave the user with a hidden window and no way to restore it.
		if t.ensure() {
			procShowWindow.Call(hwnd, 0) // SW_HIDE
			return true
		}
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
	case 0x0002: // WM_DESTROY
		t.remove()
	default:
		if msg != 0 && msg == t.taskbarCreated {
			// Explorer recreates its notification area on restart.
			t.added = false
			if !t.ensure() {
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
	open, _ := windows.UTF16PtrFromString("&Open REartex")
	exit, _ := windows.UTF16PtrFromString("E&xit REartex")
	appendMenu.Call(menu, 0, trayOpen, uintptr(unsafe.Pointer(open)))
	appendMenu.Call(menu, 0x800, 0, 0) // MF_SEPARATOR
	appendMenu.Call(menu, 0, trayExit, uintptr(unsafe.Pointer(exit)))
	var pt struct{ x, y int32 }
	cursorPosition.Call(uintptr(unsafe.Pointer(&pt)))
	procSetForegroundWindow.Call(hwnd)
	// TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON
	cmd, _, _ := trackPopup.Call(menu, 0x182, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
	procPostMessageW.Call(hwnd, 0, 0, 0)
	switch cmd {
	case trayOpen:
		showMainWindow(hwnd)
	case trayExit:
		t.exiting = true
		t.remove()
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}
}
