package actionexec

import (
	"context"
	"errors"
	"os/user"
	"runtime"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

// CommandPermitHandler approves command.permit proposals from the OpenCode gate (DEC-111). A permit
// performs nothing outside Beacon: its handler records that the person allowed the command, and the
// gate, waiting on the proposal, lets the command run in its own process. It never opens or holds a
// credential and is approved without the write vault.
type CommandPermitHandler struct {
	account, name string
	now           func() time.Time
}

func NewCommandPermitHandler(now func() time.Time) (*CommandPermitHandler, error) {
	u, err := user.Current()
	if err != nil || u.Username == "" {
		return nil, errors.New("could not identify the local account")
	}
	if now == nil {
		now = time.Now
	}
	return &CommandPermitHandler{account: runtime.GOOS + ":user:" + u.Username, name: u.Username, now: now}, nil
}

func (h *CommandPermitHandler) Resolve(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type != approval.CommandPermit || approval.CommandPermit.CheckParams(p.Params) != nil {
		return approval.Resolved{}, approval.ErrTransition
	}
	program, _ := p.Params["program"].(string)
	cwd, _ := p.Params["cwd"].(string)
	return approval.Resolved{
		Binding:      approval.Binding{Account: h.account, Destination: approval.Object{"program": program}},
		AccountLabel: h.name, DestinationLabel: "Runs " + program + " in " + cwd,
	}, nil
}

// Unlock takes no key: permits are approved with a presence assertion, never the write vault.
func (h *CommandPermitHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 0 || !h.matches(f) {
		return keychain.Secret{}, approval.ErrStale
	}
	return keychain.Secret{}, nil
}

func (h *CommandPermitHandler) matches(f *approval.Frozen) bool {
	return f != nil && f.Origin == "" && f.Account == h.account && approval.CommandPermit.CheckParams(f.Params) == nil &&
		len(f.Destination) == 1 && f.Destination["program"] == f.Params["program"]
}

func (h *CommandPermitHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
	if v.Type != approval.CommandPermit || v.WindowSequence != 0 || !token.Empty() || !h.matches(v.Frozen) {
		return approval.ErrTransition
	}
	if ctx.Err() != nil || !j.MayDispatch(v.ID) || !j.ClaimDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Text: "Allowed once."}, h.now())
}
