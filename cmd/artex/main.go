// Command artex runs the REartex backend: the dual PostgreSQL graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"os"

	"github.com/Autumn-27/artex/internal/appserver"
	"github.com/Autumn-27/artex/server"
)

// Source version from VERSION. An explicit linker version takes precedence.
var version = "1.3.0"

// Aliases preserve cmd/artex unit-test contracts.
type configSnapshot = appserver.ConfigSnapshot

func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	return appserver.ShutdownContext(signalCtx)
}

func main() {
	// Started as the Bash shim or as an MCP drop command: drop the identity and exec
	// the real program. It returns only for an ordinary start.
	server.RunExecShimIfRequested(os.Args)
	// Before any listener or child exists: keep the secrets out of /proc/<pid>/environ.
	server.SealProcessEnv()
	os.Exit(appserver.Run(version, os.Args[1:]))
}
