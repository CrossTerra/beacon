package actionexec

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// RunHandler claims a checkout at approval, then transfers its claim to the reaper's run ticket.
// It does not keep the dispatcher busy for the life of the child or hand a credential to it.
type RunHandler struct {
	settings RunSettings
	journal  *approval.Journal
	sup      *supervisor.Supervisor
	parent   context.Context
	now      func() time.Time
	dir      string
	account  string
	name     string
	env      []string
	localBin string // present only if its whole directory chain was vetted
	// state and beacon, once set, give every run Beacon's OpenCode configuration: the gate and one
	// beacon mcp server (DEC-113).
	state, beacon string

	mu       sync.Mutex
	claims   map[string]*runClaim // by directory identity, not by setting name
	finals   map[string]runFinish // by proposal ID: a loop's own read of its run's outcome
	released chan struct{}        // signalled after any claim is released, for queued runs
	releases atomic.Uint64        // counts released claims, so a queue can tell it missed one
	stopping bool
	graceful bool // the service's own shutdown began stopping runs while supervision was intact
	monitors sync.WaitGroup
	joined   chan struct{}
	failed   chan error
}

type runClaim struct {
	id, checkout string
	pin          *supervisor.Directory // kept until PrepareRun hands it to the reaper
	run          *supervisor.Run
}

func NewRunHandler(ctx context.Context, s RunSettings, state string, j *approval.Journal, sup *supervisor.Supervisor, now func() time.Time) (*RunHandler, error) {
	u, err := user.Current()
	if err != nil {
		return nil, errors.New("could not identify the local run account")
	}
	return NewRunHandlerFor(ctx, s, state, j, sup, now, RunAccount{Username: u.Username, Home: u.HomeDir})
}

// RunAccount is the user name and home directory runs get.
type RunAccount struct{ Username, Home string }

// NewRunHandlerFor gives runs the named account's home instead of the service user's. The service uses
// NewRunHandler; fixtures use this so runs never read the person's own configuration.
func NewRunHandlerFor(ctx context.Context, s RunSettings, state string, j *approval.Journal, sup *supervisor.Supervisor, now func() time.Time, a RunAccount) (*RunHandler, error) {
	u := struct{ Username, HomeDir string }{a.Username, a.Home}
	if u.Username == "" || !absolutePath(u.HomeDir) || strings.ContainsRune(u.HomeDir, ':') {
		return nil, errors.New("could not identify the local run account")
	}
	osName := runtime.GOOS
	if osName == "darwin" {
		osName = "macos"
	}
	// Opt-in preview: use the person's home and OpenCode's own sign-in, but never inherit
	// the service's variables (including loader variables or tokens) or run a profile.
	if err := CheckOpenCode(s.Opencode); err != nil {
		return nil, err
	}
	paths := append(slices.Clone(s.Path), filepath.Dir(s.Opencode))
	var localBin string
	if dir := filepath.Join(u.HomeDir, ".local/bin"); dir != filepath.Dir(s.Opencode) && supervisor.CheckTrustedDirectory(dir) == nil {
		localBin = dir
		paths = append(paths, dir)
	}
	path := strings.Join(append(paths, "/usr/bin", "/bin", "/usr/sbin", "/sbin"), ":")
	return &RunHandler{settings: s, journal: j, dir: filepath.Join(state, "runs"), sup: sup, parent: ctx, now: now,
		account: osName + ":user:" + u.Username, name: u.Username, localBin: localBin,
		env:    []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "LOGNAME=" + u.Username, "PATH=" + path, "LANG=C", "TERM=dumb"},
		claims: make(map[string]*runClaim), finals: make(map[string]runFinish), released: make(chan struct{}, 1),
		joined: make(chan struct{}), failed: make(chan error, 1)}, nil
}

// release frees a directory claim and wakes whatever waits for a checkout. Call with mu held.
func (h *RunHandler) release(id string) {
	delete(h.claims, id)
	h.releases.Add(1)
	select {
	case h.released <- struct{}{}:
	default:
	}
}

// Released is signalled after a checkout claim is released. Releases counts them, so a caller
// that saw a checkout busy can tell whether one was released since.
func (h *RunHandler) Released() <-chan struct{} { return h.released }

func (h *RunHandler) Releases() uint64 { return h.releases.Load() }

// home is the run account's home directory, as its runs get it.
func (h *RunHandler) home() string {
	for _, v := range h.env {
		if home, ok := strings.CutPrefix(v, "HOME="); ok {
			return home
		}
	}
	return ""
}

type runTarget struct {
	checkout Checkout
	worktree string
}

// AllowsWorktree checks owner configuration only. Resolve verifies the directory
// and its Git metadata before that proposal can be approved.
func (h *RunHandler) AllowsWorktree(params approval.Object) bool {
	t, err := h.target(params)
	return err == nil && t.worktree != ""
}

func (h *RunHandler) target(params approval.Object) (runTarget, error) {
	name, worktree := str(params, "checkout"), str(params, "worktree")
	for _, c := range h.settings.Checkouts {
		if c.Name == name {
			if worktree != "" && c.Worktrees == "" {
				return runTarget{}, approval.Refusal{Code: "worktree_root_unconfigured", Detail: "This checkout has no configured worktree root."}
			}
			return runTarget{checkout: c, worktree: worktree}, nil
		}
	}
	return runTarget{}, refusal("unknown_checkout")
}

func (t runTarget) path() string {
	if t.worktree == "" {
		return t.checkout.Path
	}
	return filepath.Join(t.checkout.Worktrees, t.worktree)
}

func (t runTarget) pin() (*supervisor.Directory, error) {
	if t.worktree == "" {
		pin, err := supervisor.PinDirectory(t.checkout.Path)
		if err != nil {
			return nil, refusal("checkout_missing")
		}
		return pin, nil
	}
	pin, err := supervisor.PinWorktree(t.checkout.Path, t.checkout.Worktrees, t.worktree)
	if err != nil {
		return nil, worktreeRefusal(err, "worktree_missing")
	}
	return pin, nil
}

func worktreeRefusal(err error, fallback string) error {
	switch {
	case errors.Is(err, supervisor.ErrNotCheckoutWorktree):
		return approval.Refusal{Code: "not_checkout_worktree", Detail: "This is not a linked worktree of the configured checkout."}
	case errors.Is(err, supervisor.ErrWorktreeOutsideRoot):
		return approval.Refusal{Code: "worktree_outside_root", Detail: "A worktree must be a direct child of its configured root."}
	case errors.Is(err, supervisor.ErrWorktreeSymlink):
		return approval.Refusal{Code: "worktree_symlink", Detail: "The worktree and its root cannot be symbolic links."}
	case errors.Is(err, supervisor.ErrWorktreeBacklink):
		return approval.Refusal{Code: "worktree_backlink_invalid", Detail: "The Git back-link is missing or does not name this worktree."}
	default:
		return refusal(fallback)
	}
}

func checkoutID(pin *supervisor.Directory) string {
	return fmt.Sprintf("vol:%d/inode:%d", pin.Device, pin.Inode)
}

func str(o approval.Object, key string) string { s, _ := o[key].(string); return s }

func (h *RunHandler) ready() bool { return h.parent.Err() == nil && h.sup.Ready() }

// Resolve checks a run for review or approve-all. A checkout in use does not refuse it: the
// resolution says so, and an approved run waits in the queue until the checkout is free.
func (h *RunHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	resolved, err := h.resolveTarget(ctx, p)
	if err != nil {
		return resolved, err
	}
	if holder, busy := h.holder(str(resolved.Destination, "checkout_id"), ""); busy {
		resolved.Busy = &approval.CheckoutBusy{Holder: holder}
		queued := "Checkout in use"
		if runner := h.journal.RunnerID(holder); runner != "" {
			queued += " by " + runner
		}
		resolved.Facts["Checkout use"] = queued + "."
	}
	return resolved, nil
}

// resolve checks a run for approval. A directory claim held by owner, and not yet bound to a
// run, does not make the directory busy: a loop resolves its review child in the reviewer
// worktree it already holds (DEC-104).
func (h *RunHandler) resolve(ctx context.Context, p approval.Proposal, owner string) (approval.Resolved, error) {
	resolved, err := h.resolveTarget(ctx, p)
	if err != nil {
		return resolved, err
	}
	if holder, busy := h.holder(str(resolved.Destination, "checkout_id"), owner); busy {
		_ = resolved.Pin.Close()
		return approval.Resolved{}, approval.CheckoutBusy{Holder: holder}
	}
	return resolved, nil
}

// holder reports the proposal holding a directory claim that makes it busy for owner.
func (h *RunHandler) holder(id, owner string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.claims[id]
	if c == nil || owner != "" && c.id == owner && c.run == nil {
		return "", false
	}
	return c.id, true
}

// resolveTarget makes every check of resolve except whether another run holds the directory.
func (h *RunHandler) resolveTarget(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if !h.ready() || ctx.Err() != nil {
		return approval.Resolved{}, refusal("supervisor_not_ready")
	}
	if p.Type != approval.Run || approval.Run.CheckParams(p.Params) != nil {
		return approval.Resolved{}, approval.Invalid("/params")
	}
	model := str(p.Params, "model")
	target, err := h.target(p.Params)
	if err != nil {
		return approval.Resolved{}, err
	}
	if err := h.checkOpenCode(); err != nil {
		return approval.Resolved{}, err
	}
	if !slices.Contains(h.settings.Models, model) {
		return approval.Resolved{}, refusal("model_unavailable")
	}
	pin, err := target.pin()
	if err != nil {
		return approval.Resolved{}, err
	}
	id := checkoutID(pin)
	branch, err := pin.Branch()
	if err != nil || !pin.MatchesPath() {
		_ = pin.Close()
		return approval.Resolved{}, worktreeRefusal(err, "checkout_changed")
	}
	_, priorModel, ended, err := h.journal.RunContinuation(p.Params, id)
	if err != nil {
		_ = pin.Close()
		return approval.Resolved{}, err
	}
	path, label := pin.Path, target.checkout.Name
	facts := approval.Object{
		"Checkout": target.checkout.Path,
		"Branch":   branch,
		"Runs as":  "opencode run --auto: permissions not denied by OpenCode configuration may be approved. This is not a sandbox.",
	}
	if target.worktree != "" {
		label = "worktree of " + label
		facts["Worktree"] = path
	}
	if previous := str(p.Params, "continue"); previous != "" {
		facts["Continuation"] = fmt.Sprintf("continues %s · %s · ended %s", previous, firstText(priorModel, "model not recorded"), ended.Format(time.RFC3339Nano))
	}
	if executableFile(filepath.Join(path, "bin", "run")) {
		facts["Note"] = "This checkout has its own bin/run. Beacon runs opencode directly, without it."
	}
	return approval.Resolved{Binding: approval.Binding{Account: h.account, Destination: approval.Object{
		"checkout_id": id, "branch": branch,
	}}, AccountLabel: h.name, DestinationLabel: label + " · " + branch + " · " + path, Facts: facts, Pin: pin}, nil
}

// ProposeResumes records one proposal for each run the last restart stopped that still
// qualifies (DEC-89), then marks them all checked. Call once at startup, after RecoverRuns
// and before the proposal socket listens. Nothing here approves or starts a run.
func (h *RunHandler) ProposeResumes(at time.Time) error {
	runs, err := h.journal.InterruptedRuns()
	if err != nil {
		return err
	}
	for _, r := range runs {
		if !h.resumable(r) {
			continue
		}
		if _, err := h.journal.AddResume(r, at); err != nil {
			return err
		}
	}
	return h.journal.MarkResumesChecked(at)
}

// resumable applies the owner's settings and DEC-59/DEC-60's directory checks to an
// interrupted run, as intake and review would for a continue proposal.
func (h *RunHandler) resumable(r approval.InterruptedRun) bool {
	if !h.settings.Continue || !slices.Contains(h.settings.Models, r.Model) {
		return false
	}
	params := approval.Object{"checkout": r.Checkout}
	if r.Worktree != "" {
		params["worktree"] = r.Worktree
	}
	target, err := h.target(params)
	if err != nil {
		return false
	}
	pin, err := target.pin()
	if err != nil {
		return false
	}
	defer pin.Close()
	if _, err := pin.Branch(); err != nil || !pin.MatchesPath() {
		return false
	}
	return checkoutID(pin) == r.CheckoutID
}

func (h *RunHandler) checkOpenCode() error {
	err := CheckOpenCode(h.settings.Opencode)
	if errors.Is(err, ErrOpenCodeMissing) {
		return refusal("opencode_missing")
	}
	if err != nil || h.localBin != "" && supervisor.CheckTrustedDirectory(h.localBin) != nil {
		return approval.Refusal{Code: "opencode_unsafe", Detail: ErrOpenCodeUnsafe.Error()}
	}
	return nil
}

// Unlock is called only after the site's assertion and PRF vault check. There is no provider
// write credential for a run, so the verified key is not kept or handed to the worker.
func (h *RunHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 32 {
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	_, err := h.checkFrozenRun(f)
	return keychain.Secret{}, err
}

func (h *RunHandler) checkFrozenRun(f *approval.Frozen) (runTarget, error) {
	if f == nil || f.Origin != "" || f.Account != h.account || approval.Run.CheckParams(f.Params) != nil ||
		!slices.Contains(h.settings.Models, str(f.Params, "model")) ||
		str(f.Destination, "checkout_id") == "" {
		return runTarget{}, refusal("destination_changed")
	}
	return h.target(f.Params)
}

// Reserve runs before ApproveAll and before a queued run starts. A busy checkout returns
// CheckoutBusy, which queues the run. The returned cleanup releases only an untransferred
// claim (e.g. if ApproveAll fails or the start expires).
func (h *RunHandler) Reserve(f *approval.Frozen, pin *supervisor.Directory) (func(), error) {
	// Window dispatch has no vault key and never calls Unlock. Both approval paths
	// must still validate the same binding and exact model before committing.
	target, err := h.checkFrozenRun(f)
	if err != nil {
		return nil, err
	}
	if !h.ready() {
		return nil, refusal("supervisor_not_ready")
	}
	c := &runClaim{id: f.ID, checkout: str(f.Destination, "checkout_id")}
	if pin == nil || checkoutID(pin) != c.checkout || target.path() != pin.Path || !pin.MatchesCheckout(target.checkout.Path, target.worktree != "") {
		return nil, approval.ErrStale
	}
	if target.worktree != "" {
		if branch, err := pin.Branch(); err != nil || branch != str(f.Destination, "branch") || !pin.MatchesPath() {
			return nil, worktreeRefusal(err, "checkout_changed")
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return nil, approval.ErrStopping
	}
	if held := h.claims[c.checkout]; held != nil {
		return nil, approval.CheckoutBusy{Holder: held.id}
	}
	owned, err := pin.Dup()
	if err != nil {
		return nil, refusal("checkout_missing")
	}
	c.pin = owned
	h.claims[c.checkout] = c
	return func() {
		_ = owned.Close() // no-op if the dispatcher has already handed it to the reaper
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.claims[c.checkout] == c && c.run == nil {
			h.release(c.checkout)
		}
	}, nil
}

// claimDirectory takes the same per-directory claim Reserve takes, without its branch check, for
// a loop's reviewer worktree before its first clean check (DEC-104). No run can start in that
// directory until the returned release, which frees only a claim that was never bound to a run.
func (h *RunHandler) claimDirectory(pin *supervisor.Directory, owner string) (func(), error) {
	if pin == nil || !pin.MatchesPath() {
		return nil, refusal("checkout_changed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return nil, approval.ErrStopping
	}
	id := checkoutID(pin)
	if held := h.claims[id]; held != nil {
		return nil, approval.CheckoutBusy{Holder: held.id}
	}
	owned, err := pin.Dup()
	if err != nil {
		return nil, refusal("checkout_missing")
	}
	c := &runClaim{id: owner, checkout: id, pin: owned}
	h.claims[id] = c
	return func() {
		_ = owned.Close()
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.claims[id] == c && c.run == nil {
			h.release(id)
		}
	}, nil
}

// bindClaim binds a directory claim owner took with claimDirectory to an approved run, with the
// rest of Reserve's checks, without releasing it: no other run can start there in between. The
// claim's release still frees it if the run never launches.
func (h *RunHandler) bindClaim(f *approval.Frozen, pin *supervisor.Directory, owner string) error {
	target, err := h.checkFrozenRun(f)
	if err != nil {
		return err
	}
	if !h.ready() {
		return refusal("supervisor_not_ready")
	}
	id := str(f.Destination, "checkout_id")
	if pin == nil || checkoutID(pin) != id || target.path() != pin.Path || !pin.MatchesCheckout(target.checkout.Path, target.worktree != "") {
		return approval.ErrStale
	}
	if branch, err := pin.Branch(); err != nil || branch != str(f.Destination, "branch") || !pin.MatchesPath() {
		return worktreeRefusal(err, "checkout_changed")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping {
		return approval.ErrStopping
	}
	c := h.claims[id]
	if c == nil || c.id != owner || c.run != nil {
		holder := ""
		if c != nil {
			holder = c.id
		}
		return approval.CheckoutBusy{Holder: holder}
	}
	c.id = f.ID
	return nil
}

// runFinish is a loop's read of its own run's outcome before it is recorded: the uncapped final
// message, parsed in memory, and whether OpenCode named a provider refusal. It returns the event
// to record.
type runFinish func(event approval.RunnerEvent, message string, refused bool) approval.RunnerEvent

// onFinish registers a loop's read of a run's outcome, called once before its finish or failure is
// recorded.
func (h *RunHandler) onFinish(id string, f runFinish) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.finals == nil {
		h.finals = make(map[string]runFinish)
	}
	h.finals[id] = f
}

// finish hands a run's outcome to the loop that registered for it, if any.
func (h *RunHandler) finish(id string, event approval.RunnerEvent, message string, refused bool) approval.RunnerEvent {
	h.mu.Lock()
	f := h.finals[id]
	delete(h.finals, id)
	h.mu.Unlock()
	if f == nil {
		return event
	}
	return f(event, message, refused)
}

func (h *RunHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
	if v.Type != approval.Run || v.Frozen == nil || !token.Empty() || !approval.ValidID(v.RunnerID, "run") {
		return approval.ErrTransition
	}
	if ctx.Err() != nil || !j.MayDispatch(v.ID) || h.parent.Err() != nil {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	fail := func(code string) error {
		return j.FailUnclaimed(v.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: code}, h.now())
	}
	f := v.Frozen
	id := str(f.Destination, "checkout_id")
	h.mu.Lock()
	c := h.claims[id]
	reserved := c != nil && c.id == v.ID && c.run == nil && !h.stopping
	h.mu.Unlock()
	if !reserved || !h.ready() {
		return fail("supervisor_unavailable")
	}
	model := str(f.Params, "model")
	branch := str(f.Destination, "branch")
	if current, err := c.pin.Branch(); err != nil || current != branch || !c.pin.MatchesPath() {
		return fail("checkout_changed")
	}
	if !slices.Contains(h.settings.Models, model) {
		return fail("model_unavailable")
	}
	session, _, _, err := j.RunContinuation(f.Params, checkoutID(c.pin))
	if err != nil {
		var refused approval.Refusal
		if errors.As(err, &refused) {
			return fail(refused.Code)
		}
		return err
	}
	if err := h.checkOpenCode(); err != nil {
		var refused approval.Refusal
		if errors.As(err, &refused) {
			return fail(refused.Code)
		}
		return err
	}
	cmd, err := h.prepare(v.RunnerID, str(f.Params, "prompt"), model, branch, session, c.pin)
	if errors.Is(err, ErrLoginShell) {
		return fail(ErrLoginShell.Code)
	}
	if err != nil {
		return fail("launch_failed")
	}
	r, err := h.sup.PrepareRun(v.RunnerID, cmd)
	_ = c.pin.Close() // a successful prepare passed the held descriptor to the gated child
	clear(cmd.Input)
	cmd.Input, cmd.Dir = nil, nil
	if err != nil {
		cmd.Output.Close()
		switch {
		case errors.Is(err, supervisor.ErrCheckoutChanged):
			return fail("checkout_changed")
		case errors.Is(err, supervisor.ErrStopped):
			return stopBeforeDispatch(j, v.ID, h.now())
		default:
			return fail("launch_failed")
		}
	}
	h.mu.Lock()
	c.run = r
	h.mu.Unlock()
	launched, releaseRequested := false, false
	defer func() {
		h.monitors.Add(1)
		go h.monitor(j, c, cmd.Output, launched, releaseRequested)
	}()
	// PrepareRun registered the group but has given the child neither args nor environment.
	// Record that attribution and consume the one-shot permit before Release can exec.
	if ctx.Err() != nil || !h.ready() {
		_ = r.Stop()
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	permit, err := j.ClaimRunDispatch(v.ID, r.PGID(), h.now())
	if err != nil {
		_ = r.Stop()
		if errors.Is(err, approval.ErrStopping) {
			return stopBeforeDispatch(j, v.ID, h.now())
		}
		return err
	}
	if ctx.Err() != nil || h.parent.Err() != nil {
		_ = r.Stop()
		return j.SetResult(v.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: "stopped"}, h.now())
	}
	releaseRequested = true
	if err := r.ReleaseWithReceipt(permit); err != nil {
		switch {
		case errors.Is(err, supervisor.ErrCheckoutChanged):
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Error: "checkout_changed"}, h.now())
		case errors.Is(err, supervisor.ErrUnsafeExecutable):
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Error: "opencode_unsafe"}, h.now())
		case errors.Is(err, supervisor.ErrStopped), errors.Is(err, supervisor.ErrPrepareTimeout), errors.Is(err, supervisor.ErrLaunch):
			return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Error: "launch_failed"}, h.now())
		default:
			return j.Unknown(v.ID, "launch_unconfirmed", h.now())
		}
	}
	if err := j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply"}, h.now()); err != nil {
		return err
	}
	launched = true
	if h.parent.Err() != nil {
		return nil
	}
	return j.RecordRunner(v.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, h.now())
}

// UseBeaconConfig gives every later run the OpenCode configuration Beacon writes in state, with the gate
// calling this Beacon executable (DEC-113). Call before serving.
func (h *RunHandler) UseBeaconConfig(state, beacon string) { h.state, h.beacon = state, beacon }

// environment is what a launched agent starts with: the fixed run environment or, with login_shell set, the
// person's login shell environment with the configured path entries and OpenCode's directory added (DEC-125).
func (h *RunHandler) environment(ctx context.Context) ([]string, error) {
	if h.settings.LoginShell == "" {
		return slices.Clone(h.env), nil
	}
	env, err := LoginShellEnv(ctx, h.settings.LoginShell, h.home(), h.name)
	if err != nil {
		return nil, ErrLoginShell
	}
	extra := append(slices.Clone(h.settings.Path), filepath.Dir(h.settings.Opencode))
	if h.localBin != "" {
		extra = append(extra, h.localBin)
	}
	return withPath(env, extra...), nil
}

func (h *RunHandler) prepare(id, prompt, model, branch, session string, pin *supervisor.Directory) (supervisor.Command, error) {
	if err := approval.PrivateDir(h.dir); err != nil {
		return supervisor.Command{}, err
	}
	env, err := h.environment(h.parent)
	if err != nil {
		return supervisor.Command{}, err
	}
	if h.beacon != "" {
		// A run whose gate cannot be written does not start: the gate fails closed (DEC-112).
		extra, err := WriteOpenCodeConfig(h.state, h.beacon)
		if err != nil {
			return supervisor.Command{}, err
		}
		env = append(env, extra...)
	}
	dir := filepath.Join(h.dir, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return supervisor.Command{}, err
	}
	const flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	out, err := approval.OpenPrivate(filepath.Join(dir, "output"), flags)
	if err != nil {
		return supervisor.Command{}, err
	}
	stderr, err := approval.OpenPrivate(filepath.Join(dir, "errors"), flags)
	if err != nil {
		out.Close()
		return supervisor.Command{}, err
	}
	args := []string{"run", "--standalone", "--format", "json", "--auto", "--model", model}
	if session != "" {
		args = append(args, "--session", session)
	}
	return supervisor.Command{Path: h.settings.Opencode, Args: args, CheckExecutable: true, TrustedPath: h.localBin,
		ExtraPath: h.settings.Path,
		Env:       env, Dir: pin, Branch: branch, Input: []byte(prompt), Output: &supervisor.OutputFiles{Stdout: out, Stderr: stderr}}, nil
}

// RecoverRunFiles deletes temporary input left by a crash. Call under instance.lock, after the
// sweep, before replayed runs can be marked closed. Keep output files private and local.
func RecoverRunFiles(state string) error {
	dir := filepath.Join(state, "runs")
	if _, err := approval.CheckPrivate(dir, os.ModeDir|0o700); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return errors.New("run directory is not private")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("could not read run directory")
	}
	for _, ent := range entries {
		if !approval.ValidID(ent.Name(), "run") {
			continue
		}
		p := filepath.Join(dir, ent.Name())
		if _, err := approval.CheckPrivate(p, os.ModeDir|0o700); err != nil {
			return errors.New("run directory is not private")
		}
		if err := os.Remove(filepath.Join(p, "prompt")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("could not discard recovered run input")
		}
	}
	return nil
}

func (h *RunHandler) monitor(j *approval.Journal, c *runClaim, output *supervisor.OutputFiles, launched, releaseRequested bool) {
	defer h.monitors.Done()
	defer output.Close()
	r := c.run
	watch := time.NewTicker(2 * time.Second)
	defer watch.Stop()
	leader := r.LeaderDone()
	outcomeRecorded, requestedStop := false, false
	recordLeader := func(exit supervisor.LeaderExit) {
		if launched && !outcomeRecorded {
			outcomeRecorded = true
			event, report := runOutcomeReport(output, exit, h.gracefulStop())
			h.record(j, c.id, h.finish(c.id, event, report.message, report.refused))
		}
	}
	settle := func(confirmed bool) {
		if exit, ok := r.LeaderExit(); ok {
			recordLeader(exit) // the exit and cleanup notifications can both be ready
		} else if launched && !outcomeRecorded {
			outcomeRecorded = true
			h.record(j, c.id, h.finish(c.id, approval.RunnerEvent{Kind: approval.RunnerFailed, Error: "supervisor_ended"}, "", false))
		}
		if !confirmed {
			return // preserve the outcome but don't close or free the checkout
		}
		h.mu.Lock()
		h.release(c.checkout)
		h.mu.Unlock()
		if launched {
			h.record(j, c.id, approval.RunnerEvent{Kind: approval.RunnerClosed})
		}
	}
	for {
		select {
		case <-leader:
			exit, _ := r.LeaderExit()
			recordLeader(exit)
			leader = nil
		case <-r.Done():
			settle(r.CleanupConfirmed())
			return
		case <-h.joined:
			// Close reached its bound. Accept a completion already received, but do not
			// wait forever or claim cleanup when the reaper could not confirm it.
			settle(r.CleanupConfirmed())
			return
		case <-watch.C:
			// A lost release reply is not proof that the target failed to exec.
			// Keep enforcing output bounds without claiming a launch or outcome.
			if releaseRequested && leader != nil && !requestedStop {
				if _, reason := outputSizes(output); reason != "" {
					requestedStop = r.StopWithReason(reason) == nil
				}
			}
		}
	}
}

func outputSizes(output *supervisor.OutputFiles) (sizes [2]int64, reason string) {
	if output == nil {
		return sizes, "output_unavailable"
	}
	var remaining int64 = runOutputLimit
	for i, f := range []*os.File{output.Stdout, output.Stderr} {
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() || st.Size() < 0 {
			return sizes, "output_unavailable"
		}
		if st.Size() > remaining {
			return sizes, "output_too_large"
		}
		sizes[i] = st.Size()
		remaining -= sizes[i]
	}
	return sizes, ""
}

// graceful marks a stop at quit for resumption (DEC-89) only when the service's own shutdown
// began it. A drain after a control-channel failure or reaper loss records the same outcome
// without the mark.
func runOutcome(output *supervisor.OutputFiles, exit supervisor.LeaderExit, graceful bool) approval.RunnerEvent {
	event, _ := runOutcomeReport(output, exit, graceful)
	return event
}

// runOutcomeReport is runOutcome with the report it read, for a loop's own read of the uncapped
// final message.
func runOutcomeReport(output *supervisor.OutputFiles, exit supervisor.LeaderExit, graceful bool) (approval.RunnerEvent, runReport) {
	reason := exit.Reason
	event := approval.RunnerEvent{Kind: approval.RunnerFailed, Error: reason}
	if reason == approval.RunStoppedAtQuit {
		event.Text = "Beacon stopped while the run was working."
		event.Restart = graceful
	}
	if reason == "output_too_large" || reason == "output_unavailable" {
		return event, runReport{}
	}
	sizes, problem := outputSizes(output)
	if problem != "" {
		if reason == "stopped_at_quit" {
			return event, runReport{}
		}
		return approval.RunnerEvent{Kind: approval.RunnerFailed, Error: problem}, runReport{}
	}
	report := readRunReport(output.Stdout, sizes[0])
	event.SpendUSD = report.spendUSD
	event.SessionID = report.sessionID
	switch {
	case reason == "stopped_at_quit":
		// Keep the fixed failure detail; the spend and session ID stay in the local journal.
	case reason != "":
		event.Text = firstText(report.text, report.problem)
	case exit.Code == 0:
		// Catch a burst between ticks (or growth while the report was read). A prefix
		// of an oversized stream cannot establish what the final message was.
		if current, problem := outputSizes(output); problem != "" || current != sizes {
			return approval.RunnerEvent{Kind: approval.RunnerFailed, Error: firstText(problem, "output_changed")}, runReport{}
		}
		event.Kind = approval.RunnerFinished
		event.Text = firstText(report.text, "The run ended without a final message.")
	default:
		event.Error = "exit_" + strconv.Itoa(exit.Code)
		if exit.Code == 130 {
			event.Error = "interrupted"
		} else if exit.Code > 128 {
			event.Error = "signal_" + strconv.Itoa(exit.Code-128)
		}
		event.Text = firstText(report.problem, errorTail(output.Stderr, sizes[1]), report.text)
	}
	return event, report
}

func (h *RunHandler) record(j *approval.Journal, id string, event approval.RunnerEvent) {
	if err := j.RecordRunner(id, event, h.now()); err != nil {
		select {
		case h.failed <- err:
		default:
		}
	}
}

func (h *RunHandler) running(id string) *runClaim {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.stopping || !h.ready() {
		return nil
	}
	for _, c := range h.claims {
		if c.id == id && c.run != nil {
			select {
			case <-c.run.Done():
			case <-c.run.LeaderDone():
			default:
				return c
			}
		}
	}
	return nil
}

func (h *RunHandler) CanStop(id string) bool { return h.running(id) != nil }

func (h *RunHandler) Stop(id string) error {
	if c := h.running(id); c != nil {
		if err := c.run.Stop(); err != nil {
			return refusal("supervisor_unavailable")
		}
		return nil
	}
	return approval.ErrTransition
}

// BeginShutdown is called only by the service's graceful shutdown, before it closes the
// reaper's lifetime pipe. The first call decides whether runs stopped from here on count as
// stopped by that shutdown: not if supervision had already begun ending for another reason.
func (h *RunHandler) BeginShutdown() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.stopping {
		h.graceful = h.sup != nil && h.sup.Ready()
	}
	h.stopping = true
}

func (h *RunHandler) gracefulStop() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.graceful
}

func (h *RunHandler) Failed() <-chan error { return h.failed }

// Join after dispatch has stopped and the supervisor has finished its bounded Close.
func (h *RunHandler) Join() error {
	close(h.joined)
	h.monitors.Wait()
	select {
	case err := <-h.failed:
		return err
	default:
		return nil
	}
}
