package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"hostrecon/internal/app"
)

func main() {
	// Bound heap growth for large explicit scans. An operator-provided GOGC is
	// respected; the default keeps the 100k-entry path within the RSS target.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(app.Run(ctx, os.Args[1:], app.Options{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}))
}
