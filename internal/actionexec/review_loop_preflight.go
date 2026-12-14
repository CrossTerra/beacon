package actionexec

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

const (
	// PreflightFresh is how long a recorded pass lets a loop statement be frozen (DEC-105).
	PreflightFresh = 10 * time.Minute
	preflightLimit = 60 * time.Second
	preflightMax   = 4 // checks running at once, across models
)

// Model check states shown on the review page.
const (
	ModelUnchecked = "unchecked"
	ModelChecking  = "checking"
	ModelPassed    = "passed"
	ModelFailed    = "failed"
	ModelStale     = "stale" // passed more than PreflightFresh ago
)

// ModelCheck is the recorded state of one model's preflight. Only pass or fail is kept.
type ModelCheck struct {
	Model string
	State string
	At    time.Time // when the last check ended
}

// ModelPreflight runs model preflights in the background and keeps each model's last result in
// memory. A freeze reads the record and never waits for a check (DEC-105).
type ModelPreflight struct {
	parent  context.Context
	now     func() time.Time
	check   func(context.Context, string) bool
	mu      sync.Mutex
	results map[string]ModelCheck
	running map[string]bool
	wg      sync.WaitGroup
}

// NewModelPreflight records the results of check. The service passes RunHandler.PreflightModel.
func NewModelPreflight(ctx context.Context, now func() time.Time, check func(context.Context, string) bool) *ModelPreflight {
	return &ModelPreflight{parent: ctx, now: now, check: check, results: make(map[string]ModelCheck), running: make(map[string]bool)}
}

// Start begins a check of each model that has no current pass and no check running. It returns at
// once; the check runs outside any review selection.
func (m *ModelPreflight) Start(models ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := m.now()
	for _, model := range models {
		if model == "" || m.running[model] || len(m.running) >= preflightMax || m.passedLocked(model, at) || m.parent.Err() != nil {
			continue
		}
		m.running[model] = true
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			passed := m.check(m.parent, model)
			state := ModelFailed
			if passed {
				state = ModelPassed
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.running, model)
			m.results[model] = ModelCheck{Model: model, State: state, At: m.now()}
		}()
	}
}

func (m *ModelPreflight) passedLocked(model string, at time.Time) bool {
	r, ok := m.results[model]
	return ok && r.State == ModelPassed && !at.Before(r.At) && at.Sub(r.At) <= PreflightFresh
}

// Passed reports a recorded pass for model from the last ten minutes.
func (m *ModelPreflight) Passed(model string, at time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.passedLocked(model, at)
}

// State is model's check as the review page shows it.
func (m *ModelPreflight) State(model string, at time.Time) ModelCheck {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.results[model]
	switch {
	case m.running[model]:
		return ModelCheck{Model: model, State: ModelChecking, At: r.At}
	case !ok:
		return ModelCheck{Model: model, State: ModelUnchecked}
	case r.State == ModelPassed && !m.passedLocked(model, at):
		r.State = ModelStale
	}
	return r
}

// Wait returns when no check is running. The service calls it after its context ends.
func (m *ModelPreflight) Wait() { m.wg.Wait() }

// preflightArgs is the fixed OpenCode invocation: list the models this OpenCode can use. It names
// no model, sends no prompt and starts no agent, so no tool, instruction or model request is
// involved.
func preflightArgs() []string { return []string{"models", "--standalone"} }

// preflightOutputMax bounds the model listing Beacon reads.
const preflightOutputMax = 4 << 20

// PreflightModel checks that the vetted OpenCode lists model (DEC-105): it runs `opencode models`
// as a supervised job in an empty private directory made for this check alone, outside every
// checkout, with no input and a 60-second limit, and passes only if the listing has a line equal
// to the model's provider/model ID (a reasoning-effort variant is not listed separately). It needs
// the leader's normal exit 0 and the reaper's confirmed cleanup of the whole job before the limit;
// a deadline is a failure. Only pass or fail is kept. It sends no request to a model, is not an
// agent.run, creates no journal record and counts toward no cap.
func (h *RunHandler) PreflightModel(ctx context.Context, model string) bool {
	launch := h.launchPreflight
	if launch == nil {
		if !h.ready() {
			return false
		}
		launch = h.superviseWithLimit
	}
	if ctx.Err() != nil || !slices.Contains(h.settings.Models, model) || h.checkOpenCode() != nil {
		return false
	}
	id, cmd, cleanup, err := h.preflightCommand()
	if err != nil {
		return false
	}
	defer cleanup()
	limit := h.preflightLimit
	if limit <= 0 {
		limit = preflightLimit
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	exit, cleaned := launch(ctx, id, cmd)
	if !cleaned || exit != 0 || ctx.Err() != nil {
		return false
	}
	return modelListed(cmd.Output.Stdout, model)
}

// modelListed reads the listing from the start of the pinned output and looks for an exact line.
func modelListed(out *os.File, model string) bool {
	info, err := out.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > preflightOutputMax {
		return false
	}
	b := make([]byte, info.Size())
	if _, err := out.ReadAt(b, 0); err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	base, _, _ := strings.Cut(model, "#")
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == base {
			return true
		}
	}
	return false
}

// preflightCommand makes state/preflight/<id>/work, empty and private, and the output files beside
// it. cleanup removes them all, so nothing but the pass or fail outlives the check.
func (h *RunHandler) preflightCommand() (string, supervisor.Command, func(), error) {
	base := filepath.Join(filepath.Dir(h.dir), "preflight")
	if err := approval.PrivateDir(base); err != nil {
		return "", supervisor.Command{}, nil, err
	}
	id, err := approval.NewJobID(h.now())
	if err != nil {
		return "", supervisor.Command{}, nil, err
	}
	dir := filepath.Join(base, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", supervisor.Command{}, nil, err
	}
	var closers []func()
	cleanup := func() {
		for _, c := range closers {
			c()
		}
		_ = os.RemoveAll(dir)
	}
	work := filepath.Join(dir, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		cleanup()
		return "", supervisor.Command{}, nil, err
	}
	const flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	out, err := approval.OpenPrivate(filepath.Join(dir, "output"), flags)
	if err != nil {
		cleanup()
		return "", supervisor.Command{}, nil, err
	}
	closers = append(closers, func() { out.Close() })
	stderr, err := approval.OpenPrivate(filepath.Join(dir, "errors"), flags)
	if err != nil {
		cleanup()
		return "", supervisor.Command{}, nil, err
	}
	closers = append(closers, func() { stderr.Close() })
	pin, err := supervisor.PinDirectory(work)
	if err != nil {
		cleanup()
		return "", supervisor.Command{}, nil, err
	}
	closers = append(closers, func() { _ = pin.Close() })
	return id, supervisor.Command{Path: h.settings.Opencode, Args: preflightArgs(), CheckExecutable: true, TrustedPath: h.localBin,
		ExtraPath: h.settings.Path, Env: h.env, Dir: pin, Branch: "none",
		Output: &supervisor.OutputFiles{Stdout: out, Stderr: stderr}}, cleanup, nil
}

// superviseWithLimit runs the job through the reaper. It reports the leader's exit code with
// cleaned true only when the leader exited on its own and the reaper confirmed cleanup of the whole
// job before ctx ended. At the deadline it stops the job and reports a failure.
func (h *RunHandler) superviseWithLimit(ctx context.Context, id string, cmd supervisor.Command) (int, bool) {
	r, err := h.sup.PrepareRun(id, cmd)
	if err != nil {
		return 0, false
	}
	if err := r.Release(); err != nil {
		stopAndWait(r)
		return 0, false
	}
	select {
	case <-r.Done():
	case <-ctx.Done():
		stopAndWait(r)
		return 0, false
	}
	exit, exited := r.LeaderExit()
	if !exited || exit.Reason != "" || !r.CleanupConfirmed() {
		return 0, false
	}
	return exit.Code, true
}

// stopAndWait asks the reaper to stop a job and waits a bounded time for its cleanup report.
func stopAndWait(r *supervisor.Run) {
	_ = r.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = r.Wait(ctx)
}
