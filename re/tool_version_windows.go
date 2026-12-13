package re

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dnSpy.Console has no version flag. Read the selected launcher's fixed
// version resource without interpreting the version strings in its help text.
func launcherVersion(path string) (string, error) {
	size, err := windows.GetFileVersionInfoSize(path, nil)
	if err != nil {
		return "", err
	}
	if size == 0 || size > 4<<20 {
		return "", fmt.Errorf("invalid version resource size %d", size)
	}
	data := make([]byte, size)
	block := unsafe.Pointer(&data[0])
	if err = windows.GetFileVersionInfo(path, 0, size, block); err != nil {
		return "", err
	}
	var info *windows.VS_FIXEDFILEINFO
	var length uint32
	if err = windows.VerQueryValue(block, `\`, unsafe.Pointer(&info), &length); err != nil {
		return "", err
	}
	if info == nil || uintptr(length) < unsafe.Sizeof(*info) || info.Signature != 0xfeef04bd {
		return "", fmt.Errorf("invalid executable version resource")
	}
	hi, lo := info.FileVersionMS, info.FileVersionLS
	return fmt.Sprintf("%d.%d.%d.%d", hi>>16, hi&0xffff, lo>>16, lo&0xffff), nil
}
