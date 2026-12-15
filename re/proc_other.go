//go:build !windows

package re

import "os/exec"

// HideCmdWindow is a no-op on non-Windows platforms.
func HideCmdWindow(*exec.Cmd) {}
