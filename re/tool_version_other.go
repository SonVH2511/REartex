//go:build !windows

package re

import "errors"

func LauncherVersion(string) (string, error) {
	return "", errors.New("dnSpy.Console file version requires Windows")
}
