//go:build !windows

package main

import (
	"os"

	"github.com/Autumn-27/artex/internal/appserver"
	"github.com/Autumn-27/artex/server"
)

var version = "1.6.1"

func main() {
	server.RunExecShimIfRequested(os.Args)
	server.SealProcessEnv()
	os.Exit(appserver.Run(version, os.Args[1:]))
}
