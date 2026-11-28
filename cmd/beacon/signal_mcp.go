package main

import (
	"context"
	"flag"

	"github.com/CrossTerra/beacon/internal/signalmcp"
)

func (a *app) cmdSignalMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("beacon signal-mcp", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var b signalmcp.Binding
	fs.StringVar(&b.StateDir, "state-dir", "", "absolute Beacon state directory (same-user socket)")
	fs.StringVar(&b.Checkout, "checkout", "", "configured Beacon checkout name")
	fs.StringVar(&b.Model, "model", "", "configured provider/model to propose")
	fs.StringVar(&b.Session, "session", "", "stable pilot session label; choose a unique label per session")
	receipts := fs.String("receipts-dir", "", "absolute, existing private receipt directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || b.StateDir == "" || b.Checkout == "" || b.Model == "" || b.Session == "" || *receipts == "" {
		fs.Usage()
		return exitError{2}
	}
	return signalmcp.Serve(ctx, a.stdin, a.stdout, b, *receipts)
}
