//go:build windows

package re

import (
	"os/exec"
	"syscall"
)

const createNoWindowFlag = 0x08000000

// HideCmdWindow prevents console-subsystem child processes (python, 7z, wsl,
// idat64, llvm-objdump, diec, taskkill, etc.) from flashing visible black
// console windows when launched from a Windows GUI-subsystem server binary
// such as unified REartex.exe (-H=windowsgui).
func HideCmdWindow(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindowFlag
}
