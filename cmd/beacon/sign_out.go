package main

import (
	"context"
	"errors"
	"flag"
	"fmt"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/review"
)

func (a *app) cmdSignOut(ctx context.Context, args []string) error {
	fs, path := a.reviewFlags("sign-out")
	all := fs.Bool("all", false, "end all browser sessions")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if !*all || fs.NArg() != 0 {
		return errors.New("use beacon sign-out --all")
	}
	if err := a.refuseRoot(); err != nil {
		return err
	}
	dir, err := localstate.Dir(*path, false)
	if err != nil {
		return err
	}
	// Never edit the file beside a live site: it owns the in-memory set.
	lock, err := approval.LockInstance(dir)
	switch {
	case err == nil:
		defer approval.CloseInstance(dir, lock)
		if err := review.ForgetSessions(dir); err != nil {
			return err
		}
	case errors.Is(err, approval.ErrLocked):
		b, err := actsocket.Call(ctx, dir, approval.Object{"op": "sign-out-all"}, 0)
		if err != nil {
			return err
		}
		reply, err := approval.ParseObject(b)
		if err != nil || len(reply) != 1 || reply["revoked"] != true {
			return errors.New("could not confirm browser sign-out; retry beacon sign-out --all")
		}
	default:
		return err
	}
	_, err = fmt.Fprintln(a.stdout, "Signed out all browsers.")
	return err
}
