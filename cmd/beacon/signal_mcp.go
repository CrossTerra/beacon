package main

import (
	"context"
	"errors"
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

func hostBindingFlag(fs *flag.FlagSet, name string) *string {
	var path string
	fs.Func(name, "absolute path to the private local session host binding", func(value string) error {
		if value == "" || path != "" {
			return errors.New("specify exactly one nonempty host binding path")
		}
		path = value
		return nil
	})
	return &path
}

func (a *app) cmdLocalSessionHost(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("beacon local-session-host", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	path := hostBindingFlag(fs, "binding")
	readOnly := fs.Bool("read-only", false, "serve only what_needs_me for exactly one pinned Signal thread")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *path == "" {
		fs.Usage()
		return exitError{2}
	}
	return signalmcp.ServeHost(ctx, a.stdin, a.stdout, *path, *readOnly)
}
