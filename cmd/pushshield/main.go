// Command pushshield is the PushShield detection and enforcement engine.
//
// It is normally invoked by the managed Git pre-push hook, and by the VS Code
// extension for on-demand scans. It reads repository content only.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/pushshield/pushshield/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app := cli.NewApp()
	os.Exit(app.Run(ctx, os.Args[1:]))
}
