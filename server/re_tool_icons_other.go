//go:build !windows

package server

import "image"

func nativeToolIcon(string) image.Image { return nil }
