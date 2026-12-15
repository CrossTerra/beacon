package actionexec

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// The review loop engine (phase 17). The journal is the state machine: each transition is a
// frame committed before its effect. A loop advances through prepare, which creates and checks its
// worktrees, then its rounds (review_loop_rounds.go). Gates are faked at a fixed pass in this
// build, which makes no merge: an include loop holds once its head is approved.

// loopIdentity is what the GitHub identities a loop statement binds read now.
type loopIdentity struct {
	origin       string
	readAccount  int64
	writeAccount int64
	repoNode     string
	prNode       string // empty when the statement has no PR yet
	head         string // the pull request's head SHA, read with the identities
}

// loopStop is a fixed stop reason, with Beacon's code only for run_failed.
type loopStop struct{ reason, code string }

func (s loopStop) stopped() bool { return s.reason != "" }

var (
	// errLoopGone means the loop's grant is no longer live (cancelled, ended or needing
	// reapproval): the engine stops without recording anything.
	errLoopGone = errors.New("loop is not running under this grant")
	// errLoopPaused means a read the engine needs is unavailable until the deadline; the loop
	// stays where it is and ends at its deadline unless a later advance gets further.
	errLoopPaused = errors.New("loop paused on an unavailable read")
)

const loopReadRetry = 30 * time.Second

// loopEngine holds what a running engine needs beyond the intake handler.
type loopEngine struct {
	journal    *approval.Journal
	git        gitRunner
	identities func(context.Context, approval.Object) (loopIdentity, error)
	configured func() (origin string, writeAccount int64) // the GitHub binding the settings hold now
	wait       func(context.Context, time.Duration) bool
	stopRun    func(id string) error
	launch     func(context.Context, approval.View) error // launches a started run child
	// gates is the gate read before a gate verdict is accepted; nil is the fixed pass this build
	// fakes.
	gates func(ctx context.Context, head string) (loopStop, error)

	now      func() time.Time
	shutdown chan struct{} // closed when the service begins shutting down
	stopOnce sync.Once

	mu      sync.Mutex
	workers map[string]context.CancelFunc
	holds   map[string]*reviewerHold
	tokens  map[string]*heldToken // the write token of a loop still to create its pull request
	group   sync.WaitGroup
}

// EnableEngine lets the handler advance approved loops, with Git run by the reaper.
func (h *ReviewLoopHandler) EnableEngine(j *approval.Journal, sup *supervisor.Supervisor, state, home, user string) {
	h.engine(j, newReaperGit(sup, h.runs.settings.Git, home, user, state, h.now))
}

func (h *ReviewLoopHandler) engine(j *approval.Journal, git gitRunner) {
	h.loop = &loopEngine{journal: j, git: git, identities: h.github.identities, stopRun: h.runs.Stop,
		configured: func() (string, int64) { return h.github.h.binding.Origin, h.github.h.user },
		wait: func(ctx context.Context, d time.Duration) bool {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return false
			case <-t.C:
				return true
			}
		}, workers: map[string]context.CancelFunc{}, holds: map[string]*reviewerHold{}, tokens: map[string]*heldToken{}, now: h.now, shutdown: make(chan struct{})}
	h.loop.launch = func(ctx context.Context, v approval.View) error { return h.runs.Run(ctx, j, v, keychain.Secret{}) }
	h.intakeGit = git // the read-only partial-clone check is the only Git intake runs
	j.SetActiveLoopLimit(h.runs.settings.ActiveLoopLimit())
}

// StartLoop advances an approved loop in the background. A loop that will create its pull request
// receives the GitHub write token its assertion unsealed and holds it in a locked page only until
// that create attempt; the caller clears its own copy.
func (h *ReviewLoopHandler) StartLoop(ctx context.Context, id string, write keychain.Secret) {
	e := h.loop
	if e == nil {
		return
	}
	if v, _, err := e.journal.Get(id, h.now()); err == nil && v.Status == approval.LoopRunning && v.Frozen != nil {
		e.holdToken(id, v.Frozen.Version, write, v.ExpiresAt)
	}
	ctx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	if e.workers[id] != nil {
		e.mu.Unlock()
		cancel()
		return
	}
	e.workers[id] = cancel
	e.group.Add(1)
	e.mu.Unlock()
	go func() {
		defer e.group.Done()
		defer func() {
			e.mu.Lock()
			delete(e.workers, id)
			e.mu.Unlock()
			cancel()
		}()
		_ = h.Advance(ctx, id)
	}()
}

// BeginShutdown is called when the service begins shutting down, before its journal shuts down:
// every loop's write token is erased at once, and none is installed or copied after it.
func (h *ReviewLoopHandler) BeginShutdown() {
	if h.loop != nil {
		h.loop.stopOnce.Do(func() { close(h.loop.shutdown) })
		h.loop.mu.Lock()
		ids := slices.Collect(maps.Keys(h.loop.tokens))
		h.loop.mu.Unlock()
		for _, id := range ids {
			h.loop.dropToken(id)
		}
	}
}

// Wait returns once every background advance has returned, and erases any write token left.
func (h *ReviewLoopHandler) Wait() {
	if h.loop != nil {
		h.loop.group.Wait()
		h.loop.mu.Lock()
		ids := slices.Collect(maps.Keys(h.loop.tokens))
		h.loop.mu.Unlock()
		for _, id := range ids {
			h.loop.dropToken(id)
		}
	}
}

// Cancel is Cancel loop: it ends the loop as declined under the journal lock child claims take,
// stops any run a child launched, and releases the reviewer claim the loop holds.
func (h *ReviewLoopHandler) Cancel(id string) error {
	e := h.loop
	if e == nil {
		return approval.ErrTransition
	}
	cancelled, err := e.journal.CancelLoop(id, h.now())
	if err != nil {
		return err
	}
	// Erase the write token before waiting on any stop reply; an install racing this cancel either
	// happened first and is erased here, or sees the loop ended and refuses.
	e.dropToken(id)
	for _, run := range cancelled.Runs {
		_ = e.stopRun(run)
	}
	e.mu.Lock()
	hold, stop := e.holds[id], e.workers[id]
	delete(e.holds, id)
	e.mu.Unlock()
	hold.release()
	if stop != nil {
		stop()
	}
	return nil
}

// loopRun is one advance of one loop under one grant.
type loopRun struct {
	h        *ReviewLoopHandler
	e        *loopEngine
	id       string
	grant    int64
	f        *approval.Frozen
	state    *approval.LoopState
	checkout Checkout
	creating string       // the role whose worktree this advance is creating, before its identity is recorded
	reserved string       // the identity of the directory reserved for that worktree
	seen     loopIdentity // the GitHub identities and PR head the latest check read
	pin      string       // while set, every identity check also requires the PR head to be it
}

// Advance takes a running loop as far as it goes: prepare, then its rounds until it ends, holds
// or pauses on an unavailable read. A stop is recorded with its fixed reason. It returns nil when
// the loop is no longer live.
func (h *ReviewLoopHandler) Advance(ctx context.Context, id string) error {
	e := h.loop
	if e == nil {
		return approval.ErrTransition
	}
	// The write token never outlives an advance, whatever ends it, the first journal read included:
	// it ends at the create attempt, or here when the loop ends, stops, is cancelled, reaches its
	// deadline, pauses or the service shuts down.
	defer e.dropToken(id)
	v, _, err := e.journal.Get(id, h.now())
	if err != nil {
		return err
	}
	if v.Type != approval.ReviewLoop || v.Status != approval.LoopRunning || v.Frozen == nil || v.LoopState == nil || v.Frozen.Directories == nil {
		return nil
	}
	// Everything the advance does in flight, the PR creation with the write token included, ends at
	// the grant's deadline as well as at cancellation.
	ctx, cancel := context.WithTimeout(ctx, v.ExpiresAt.Sub(h.now()))
	defer cancel()
	target, err := h.runs.target(approval.Object{"checkout": v.Frozen.Params["checkout"]})
	if err != nil || target.checkout.Worktrees == "" {
		return h.stop(id, v.Frozen.Version, v.LoopState, loopStop{reason: "worktree_failed"})
	}
	r := &loopRun{h: h, e: e, id: id, grant: v.Frozen.Version, f: v.Frozen, state: v.LoopState, checkout: target.checkout}
	stop, err := r.prepare(ctx)
	if !stop.stopped() && err == nil {
		stop, err = r.rounds(ctx)
	}
	switch {
	case errors.Is(err, errLoopGone), errors.Is(err, errLoopPaused), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil
	case err != nil:
		return err
	case stop.stopped():
		return h.stop(id, r.grant, r.state, stop)
	}
	return nil
}

func (h *ReviewLoopHandler) stop(id string, grant int64, state *approval.LoopState, stop loopStop) error {
	err := h.loop.journal.EndLoop(id, grant, approval.LoopEnd{Outcome: "stopped", Reason: stop.reason, Error: stop.code, Head: state.Head}, h.now())
	if errors.Is(err, approval.ErrTransition) || errors.Is(err, approval.ErrStopping) {
		return nil // cancelled or restarted first
	}
	return err
}

func journalGone(err error) error {
	if errors.Is(err, approval.ErrTransition) || errors.Is(err, approval.ErrStopping) {
		return errLoopGone
	}
	return err
}

// prepare records the phase, creates each worktree the statement asks for and verifies the
// existing ones. A resumed advance continues from the recorded state and never adopts a worktree
// it did not record as created.
func (r *loopRun) prepare(ctx context.Context) (loopStop, error) {
	if stop, err := r.checkIdentities(ctx); stop.stopped() || err != nil {
		return stop, err
	}
	if r.state.Phase == "" {
		if err := r.e.journal.RecordLoopStep(r.id, r.grant, approval.LoopStep{Phase: "prepare"}, r.h.now()); err != nil {
			return loopStop{}, journalGone(err)
		}
		r.state.Phase = "prepare"
	}
	if r.state.Phase != "prepare" || r.state.Waiting == approval.LoopWaitingBuild {
		return loopStop{}, nil
	}
	for _, role := range []string{"builder", "reviewer"} {
		if stop, err := r.prepareWorktree(ctx, role); stop.stopped() || err != nil {
			return stop, err
		}
	}
	return r.checkIdentities(ctx)
}

func (r *loopRun) worktreePath(name string) string {
	return runTarget{checkout: r.checkout, worktree: name}.path()
}

func (r *loopRun) pinWorktree(name string) (*supervisor.Directory, error) {
	pin, err := supervisor.PinWorktree(r.checkout.Path, r.checkout.Worktrees, name)
	if err != nil {
		return nil, err
	}
	if _, err := pin.Branch(); err != nil || !pin.MatchesPath() {
		pin.Close()
		return nil, errors.Join(err, supervisor.ErrCheckoutChanged)
	}
	return pin, nil
}

// prepareWorktree creates one worktree from the pinned commit in the configured checkout under
// its root: `worktree add --no-checkout`, HEAD verified, the new worktree's effective config
// checked for a partial clone, then populated and verified again. It is recorded once by
// identity. Nothing is ever removed, reset, cleaned or repaired.
func (r *loopRun) prepareWorktree(ctx context.Context, role string) (loopStop, error) {
	name, createAt := approval.ReviewLoopWorktree(r.f.Params, role)
	if createAt == "" {
		return loopStop{}, nil // an existing worktree: its identity is checked before every dispatch
	}
	switch r.state.Worktrees[role].State {
	case "created":
		return loopStop{}, nil
	case "creating":
		return loopStop{reason: "worktree_failed"}, nil // never adopted without a recorded identity
	}
	branch := approval.Object{"builder": r.f.Params["branch"]}[role]
	if branch != nil && !validGitBranch(branch.(string)) {
		return loopStop{reason: "worktree_failed"}, nil
	}
	path := r.worktreePath(name)
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return loopStop{reason: "worktree_failed"}, nil
	}
	if stop, err := r.ensureCommit(ctx, createAt); stop.stopped() || err != nil {
		return stop, err
	}
	if err := r.e.journal.RecordLoopWorktree(r.id, r.grant, role, approval.LoopWorktree{State: "creating"}, r.h.now()); err != nil {
		return loopStop{}, journalGone(err)
	}
	r.creating = role
	// Reserve the new directory exclusively under the real, non-symlink root, so Git can only
	// have created the worktree in this directory: it is checked by identity below.
	reserved, err := supervisor.ReserveWorktree(r.checkout.Worktrees, name)
	if err != nil {
		return loopStop{reason: "worktree_failed"}, nil
	}
	r.reserved = checkoutID(reserved)
	reserved.Close()
	add := gitAddReviewer(path, createAt)
	if branch != nil {
		add = gitAddBuilder(path, branch.(string), createAt)
	}
	res, stop, err := r.checkoutGit(ctx, add)
	if stop.stopped() || err != nil {
		return stop, err
	}
	if res.code != 0 {
		return loopStop{reason: "worktree_failed"}, nil
	}
	pin, err := r.pinWorktree(name)
	if err != nil {
		return loopStop{reason: "worktree_failed"}, nil
	}
	defer pin.Close()
	if checkoutID(pin) != r.reserved || !r.headAt(pin, role, createAt) {
		return loopStop{reason: "worktree_failed"}, nil
	}
	// The new worktree's effective config can differ from the checkout's (an includeIf on its
	// branch or worktree): the guarded populate checks it there before anything populates it.
	populate := gitPopulateReviewer(createAt)
	if branch != nil {
		populate = gitPopulateBuilder(branch.(string))
	}
	res, stop, err = r.guarded(ctx, pin, populate)
	if stop.stopped() || err != nil {
		return stop, err
	}
	if res.code != 0 || !r.headAt(pin, role, createAt) {
		return loopStop{reason: "worktree_failed"}, nil
	}
	if err := r.e.journal.RecordLoopWorktree(r.id, r.grant, role, approval.LoopWorktree{State: "created", Identity: checkoutID(pin)}, r.h.now()); err != nil {
		return loopStop{}, journalGone(err)
	}
	if r.state.Worktrees == nil {
		r.state.Worktrees = map[string]approval.LoopWorktree{}
	}
	r.state.Worktrees[role] = approval.LoopWorktree{State: "created", Identity: checkoutID(pin)}
	r.creating, r.reserved = "", ""
	return loopStop{}, nil
}

// headAt reads HEAD with Beacon's own reader: the builder on its new branch at sha, the reviewer
// detached at sha.
func (r *loopRun) headAt(pin *supervisor.Directory, role, sha string) bool {
	head, err := pin.Branch()
	if err != nil || !pin.MatchesPath() {
		return false
	}
	if role == "reviewer" {
		return head == "detached:"+sha
	}
	branch, _ := r.f.Params["branch"].(string)
	tip, ok, err := pin.BranchCommit(branch)
	return head == branch && err == nil && ok && tip == sha
}

// ensureCommit makes sure the pinned commit is in the checkout's object store: no fetch when it
// is there, otherwise one fetch from the approved repository's URL, then checked again.
func (r *loopRun) ensureCommit(ctx context.Context, sha string) (loopStop, error) {
	res, stop, err := r.checkoutGit(ctx, gitHasCommit(sha))
	if stop.stopped() || err != nil || res.code == 0 {
		return stop, err
	}
	origin, stop, err := r.checkoutGit(ctx, gitOriginURL())
	if stop.stopped() || err != nil {
		return stop, err
	}
	url := gitFetchURL(r.f.Params["repo"].(string), "")
	if origin.code == 0 {
		url = gitFetchURL(r.f.Params["repo"].(string), string(origin.stdout))
	}
	if res, stop, err = r.checkoutGit(ctx, gitFetch(url, sha)); stop.stopped() || err != nil {
		return stop, err
	}
	if res.code != 0 {
		return loopStop{reason: "worktree_failed"}, nil
	}
	if res, stop, err = r.checkoutGit(ctx, gitHasCommit(sha)); stop.stopped() || err != nil {
		return stop, err
	}
	if res.code != 0 {
		return loopStop{reason: "worktree_failed"}, nil
	}
	return loopStop{}, nil
}

// checkoutGit runs a guarded command in the configured checkout.
func (r *loopRun) checkoutGit(ctx context.Context, args []string) (gitResult, loopStop, error) {
	pin, err := supervisor.PinDirectory(r.checkout.Path)
	if err != nil {
		return gitResult{}, loopStop{reason: "identity_changed"}, nil
	}
	defer pin.Close()
	if checkoutID(pin) != r.f.Directories.Checkout {
		return gitResult{}, loopStop{reason: "identity_changed"}, nil
	}
	return r.guarded(ctx, pin, args)
}

// guarded runs the partial-clone check before the command, as every loop Git command after
// approval does (DEC-104): in the checkout, and also in the worktree the command runs in, whose
// effective configuration can differ.
func (r *loopRun) guarded(ctx context.Context, dir *supervisor.Directory, args []string) (gitResult, loopStop, error) {
	pin, err := supervisor.PinDirectory(r.checkout.Path)
	if err != nil {
		return gitResult{}, loopStop{reason: "identity_changed"}, nil
	}
	stop, err := r.partialClone(ctx, pin)
	pin.Close()
	if stop.stopped() || err != nil {
		return gitResult{}, stop, err
	}
	if dir.Worktree != nil {
		if stop, err := r.partialClone(ctx, dir); stop.stopped() || err != nil {
			return gitResult{}, stop, err
		}
	}
	return r.git(ctx, dir, args)
}

// partialClone runs the read-only config check in dir.
func (r *loopRun) partialClone(ctx context.Context, dir *supervisor.Directory) (loopStop, error) {
	res, stop, err := r.git(ctx, dir, gitPartialClone())
	if stop.stopped() || err != nil {
		return stop, err
	}
	return partialCloneStop(res), nil
}

func partialCloneStop(res gitResult) loopStop {
	switch {
	case res.code == 0 && len(res.stdout) != 0:
		return loopStop{reason: "partial_clone_unsupported"}
	case res.code == 1 && len(res.stdout) == 0:
		return loopStop{}
	}
	return loopStop{reason: "worktree_failed"}
}

// git is one dispatch: every bound identity is checked again (GitHub first, then every directory,
// so a slow read cannot leave a stale directory check), the directory the command runs in must be
// the one bound to it, the loop's grant must still be live (the claim Cancel loop serializes
// with), and HEAD is read for the bootstrap's recheck. A command other than a checkout must leave
// HEAD where it was; a checkout's caller verifies the HEAD it requires.
func (r *loopRun) git(ctx context.Context, dir *supervisor.Directory, args []string) (gitResult, loopStop, error) {
	if stop, err := r.checkIdentities(ctx); stop.stopped() || err != nil {
		return gitResult{}, stop, err
	}
	if want := r.expected(dir); want == "" || checkoutID(dir) != want || !dir.MatchesPath() {
		return gitResult{}, loopStop{reason: "identity_changed"}, nil
	}
	if err := r.e.journal.ClaimLoopGit(r.id, r.grant, r.h.now()); err != nil {
		return gitResult{}, loopStop{}, journalGone(err)
	}
	head, err := dir.Branch()
	if err != nil || head == "none" || !dir.MatchesPath() {
		return gitResult{}, loopStop{reason: "worktree_failed"}, nil
	}
	res, err := r.e.git.run(ctx, dir, head, args)
	switch {
	case errors.Is(err, context.Canceled):
		return gitResult{}, loopStop{}, err
	case err != nil && !dir.MatchesPath():
		return gitResult{}, loopStop{reason: "identity_changed"}, nil
	case err != nil:
		return gitResult{}, loopStop{reason: "worktree_failed"}, nil
	}
	if !dir.MatchesPath() {
		return gitResult{}, loopStop{reason: "identity_changed"}, nil // the directory was replaced while Git ran
	}
	if args[0] != "checkout" {
		if after, err := dir.Branch(); err != nil || after != head {
			return gitResult{}, loopStop{reason: "worktree_failed"}, nil
		}
	}
	return res, loopStop{}, nil
}

// expected is the identity bound to the directory a command runs in: the checkout's, an existing
// worktree's from the statement, a created worktree's as recorded, or the directory reserved for
// the worktree this advance is creating. Anything else is not a loop directory.
func (r *loopRun) expected(dir *supervisor.Directory) string {
	if dir.Worktree == nil {
		if dir.Path == r.checkout.Path {
			return r.f.Directories.Checkout
		}
		return ""
	}
	for _, role := range []string{"builder", "reviewer"} {
		name, createAt := approval.ReviewLoopWorktree(r.f.Params, role)
		if dir.Path != r.worktreePath(name) || !dir.MatchesCheckout(r.checkout.Path, true) {
			continue
		}
		switch w := r.state.Worktrees[role]; {
		case createAt == "":
			return map[string]string{"builder": r.f.Directories.Builder, "reviewer": r.f.Directories.Reviewer}[role]
		case w.State == "created":
			return w.Identity
		case r.creating == role:
			return r.reserved
		}
	}
	return ""
}

// checkIdentities compares every identity the loop bound with what it reads now: the checkout and
// each worktree by directory identity, and the GitHub API origin, both accounts, the repository
// and the PR by node ID. A substitution stops the loop with identity_changed before any effect.
func (r *loopRun) checkIdentities(ctx context.Context) (loopStop, error) {
	seen, stop, err := r.h.checkGitHub(ctx, r.e, r.f, r.state, true)
	if stop.stopped() || err != nil {
		return stop, err
	}
	r.seen = seen
	if r.pin != "" && r.prBound() && seen.head != r.pin {
		return loopStop{reason: "head_moved_externally"}, nil
	}
	return r.checkDirectories(), nil
}

// checkDirectories requires the checkout and the worktree root at their own real paths (a symlink
// is refused, not resolved), the checkout's own .git directory, so Git cannot discover another
// repository above it, and every bound directory identity.
func (r *loopRun) checkDirectories() loopStop {
	changed := loopStop{reason: "identity_changed"}
	for _, path := range []string{r.checkout.Path, r.checkout.Worktrees} {
		if real, err := filepath.EvalSymlinks(path); err != nil || real != path {
			return changed
		}
	}
	root, err := supervisor.PinDirectory(r.checkout.Worktrees)
	if err != nil {
		return changed
	}
	rootID := checkoutID(root)
	root.Close()
	if rootID != r.f.Directories.Root {
		return changed
	}
	pin, err := supervisor.PinDirectory(r.checkout.Path)
	if err != nil {
		return changed
	}
	id := checkoutID(pin)
	head, err := pin.Branch()
	_, gitErr := pin.CommonDirID()
	pin.Close()
	if err != nil || gitErr != nil || head == "none" || id != r.f.Directories.Checkout {
		return changed
	}
	for _, role := range []string{"builder", "reviewer"} {
		name, createAt := approval.ReviewLoopWorktree(r.f.Params, role)
		want := map[string]string{"builder": r.f.Directories.Builder, "reviewer": r.f.Directories.Reviewer}[role]
		if createAt != "" {
			w := r.state.Worktrees[role]
			switch {
			case w.State == "created":
				want = w.Identity
			case w.State == "creating" && r.creating != role:
				return loopStop{reason: "worktree_failed"} // never adopted
			default:
				continue // not created yet, or being created by this advance
			}
		}
		pin, err := r.pinWorktree(name)
		if err != nil {
			return changed
		}
		got := checkoutID(pin)
		pin.Close()
		if got != want {
			return changed
		}
	}
	return loopStop{}
}

// checkGitHub reads the GitHub identities with the read token and compares them with the frozen
// binding. A definite difference stops the loop; an unavailable read waits and reads again until
// the deadline.
func (h *ReviewLoopHandler) checkGitHub(ctx context.Context, e *loopEngine, f *approval.Frozen, state *approval.LoopState, retry bool) (loopIdentity, loopStop, error) {
	params := approval.CloneParams(f.Params)
	_, create := params["create"]
	wantPR, _ := f.Destination["pr_node"].(string)
	if create && state.PRNode != "" {
		params["pr"], wantPR = state.PR, state.PRNode
	}
	deadline, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(f.Params["deadline"]))
	read, _ := f.Destination["read_account"].(int64)
	write, _ := f.Destination["write_account"].(int64)
	repo, _ := f.Destination["repository_node"].(string)
	// Another API origin or write account in the settings is a substitution before any read.
	if origin, account := e.configured(); origin != f.Origin || account != write {
		return loopIdentity{}, loopStop{reason: "identity_changed"}, nil
	}
	for {
		got, err := e.identities(ctx, params)
		var refused approval.Refusal
		if errors.As(err, &refused) {
			switch refused.Code {
			case "not_open":
				return loopIdentity{}, loopStop{reason: "pr_closed"}, nil
			case "pr_merged":
				return loopIdentity{}, loopStop{reason: "pr_merged_elsewhere"}, nil
			case approval.ReviewLoopPRDraft:
				return loopIdentity{}, loopStop{reason: "pr_draft"}, nil
			case "base_changed":
				return loopIdentity{}, loopStop{reason: "base_changed"}, nil
			case "pr_missing", "branch_mismatch", "account_mismatch", "not_a_user":
				return loopIdentity{}, loopStop{reason: "identity_changed"}, nil
			}
		}
		if err == nil {
			if got.origin != f.Origin || got.readAccount != read || got.writeAccount != write || got.repoNode != repo || got.prNode != wantPR {
				return loopIdentity{}, loopStop{reason: "identity_changed"}, nil
			}
			return got, loopStop{}, nil
		}
		if ctx.Err() != nil {
			return loopIdentity{}, loopStop{}, ctx.Err()
		}
		if !retry || !h.now().Add(loopReadRetry).Before(deadline) || !e.wait(ctx, loopReadRetry) {
			return loopIdentity{}, loopStop{}, errLoopPaused
		}
	}
}

// reviewerHold is the reviewer worktree's run claim, taken before the first clean check of a
// review and held through the detach at the head. Slice 3b binds it to the review child.
type reviewerHold struct {
	free sync.Once
	drop func()
	head string
}

// release frees the claim once; a nil hold is a no-op.
func (h *reviewerHold) release() {
	if h != nil {
		h.free.Do(h.drop)
	}
}

// detachReviewer runs the Git steps before a review of head, in the reviewer worktree only: it
// takes the directory claim, runs the clean check, makes sure head is present, detaches the
// worktree at head (replacing ignored files, as Git's default) and runs the clean check again,
// with HEAD read by Beacon after each command. A dirty worktree is left unchanged. On success the
// claim stays held for the review child; on a stop it is released.
func (r *loopRun) detachReviewer(ctx context.Context, head string) (*reviewerHold, loopStop, error) {
	name, _ := approval.ReviewLoopWorktree(r.f.Params, "reviewer")
	pin, err := r.pinWorktree(name)
	if err != nil {
		return nil, loopStop{reason: "worktree_failed"}, nil
	}
	defer pin.Close()
	if stop := r.checkDirectories(); stop.stopped() {
		return nil, stop, nil
	}
	release, err := r.h.runs.claimDirectory(pin, r.id)
	if err != nil {
		return nil, loopStop{}, err
	}
	held := false
	defer func() {
		if !held {
			release()
		}
	}()
	clean := func() (loopStop, error) {
		res, stop, err := r.guarded(ctx, pin, gitClean())
		if stop.stopped() || err != nil {
			return stop, err
		}
		if res.code != 0 {
			return loopStop{reason: "worktree_failed"}, nil
		}
		if len(res.stdout) != 0 {
			return loopStop{reason: "reviewer_worktree_dirty"}, nil
		}
		return loopStop{}, nil
	}
	if stop, err := clean(); stop.stopped() || err != nil {
		return nil, stop, err
	}
	if stop, err := r.ensureCommit(ctx, head); stop.stopped() || err != nil {
		return nil, stop, err
	}
	res, stop, err := r.guarded(ctx, pin, gitDetachReviewer(head))
	if stop.stopped() || err != nil {
		return nil, stop, err
	}
	if res.code != 0 || !r.headAt(pin, "reviewer", head) {
		return nil, loopStop{reason: "worktree_failed"}, nil
	}
	if stop, err := clean(); stop.stopped() || err != nil {
		return nil, stop, err
	}
	if !r.headAt(pin, "reviewer", head) {
		return nil, loopStop{reason: "worktree_failed"}, nil
	}
	// Publish the claim only while the grant is live, under the lock Cancel takes to collect it:
	// either Cancel finds it here, or this sees the cancel and releases it.
	hold := &reviewerHold{drop: release, head: head}
	r.e.mu.Lock()
	if !r.e.journal.LoopLive(r.id, r.grant, r.h.now()) {
		r.e.mu.Unlock()
		return nil, loopStop{}, errLoopGone
	}
	held = true
	previous := r.e.holds[r.id]
	r.e.holds[r.id] = hold
	r.e.mu.Unlock()
	previous.release()
	return hold, loopStop{}, nil
}
