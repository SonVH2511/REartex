package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	var (
		baseURL = flag.String("url", envOr("ARTEX_URL", "http://127.0.0.1:8787"), "REartex server base URL (env: ARTEX_URL)")
		token   = flag.String("token", os.Getenv("ARTEX_TOKEN"), "Bearer token (env: ARTEX_TOKEN; overrides username/password login)")
		user    = flag.String("user", os.Getenv("ARTEX_USER"), "REartex username for JWT login (env: ARTEX_USER)")
		pass    = flag.String("pass", os.Getenv("ARTEX_PASS"), "REartex password for JWT login (env: ARTEX_PASS)")
	)
	flag.Parse()

	client := NewAPIClient(*baseURL, *token, *user, *pass)
	srv := NewMCPServer(client)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "reartex-mcp error: %v\n", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
