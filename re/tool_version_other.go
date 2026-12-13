//go:build !windows

package re

import "errors"

func launcherVersion(string) (string, error) {
	return "", errors.New("dnSpy.Console file version requires Windows")
}
