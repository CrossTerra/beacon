package actionexec

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/opencodeserver"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

// WorkLoopInstructions is the fixed instruction entry Beacon writes into the work loop's session
// (DEC-112). The playbook's agent definition and AGENTS.md say how to do the work; this says what
// Beacon enforces.
const WorkLoopInstructions = `You are the work loop. Beacon started this session and shows it to the person, who can send you messages.
Find work and keep working. First call start_session on the signal MCP server.
Propose every new piece of work through Beacon with beacon_act_propose and approval_required set to true: agent.run for coding work in a worktree, agent.review_loop to take a pull request to green, github.merge when it is ready. Never start, merge or send anything yourself.
Your shell is gated: commands on the catch list wait for the person's answer in Beacon. Do not try another way to run a refused command.
Follow your proposals with beacon_action_status, and record what happened in Signal.
When there is nothing to do, say so in one line and stop. Beacon wakes you when something you proposed changes, when the person writes, or after a while.`

// workLoopInstructions adds the owner's configured checkouts and models to the fixed entry, so the loop
// names them exactly instead of guessing (DEC-126). They come from agent-runs.json, never from Signal.
func workLoopInstructions(s RunSettings) string {
	var b strings.Builder
	b.WriteString(WorkLoopInstructions)
	b.WriteString("\n\nConfigured checkouts for agent.run (name: path; worktrees go under the root, one directory per worktree name):")
	for _, c := range s.Checkouts {
		fmt.Fprintf(&b, "\n- %s: %s", c.Name, c.Path)
		if c.Worktrees != "" {
			fmt.Fprintf(&b, " (worktree root %s)", c.Worktrees)
		} else {
			b.WriteString(" (no worktrees)")
		}
	}
	b.WriteString("\nConfigured models: " + strings.Join(s.Models, ", ") + ".")
	return b.String()
}

// WorkLoopOpening is the first message Beacon sends the work loop.
const WorkLoopOpening = "Start your work loop."

const (
	workLoopDir        = "work-loop"
	workLoopEntries    = 500
	workLoopFileMax    = 10 << 20
	workLoopReadyWait  = 60 * time.Second
	workLoopReadyEvery = 500 * time.Millisecond
)

// WorkLoopStatus is the page's snapshot of the loop. Entries are the latest transcript lines, oldest
// first; their text is agent output and must be shown as untrusted text.
type WorkLoopStatus struct {
	Configured        bool
	Settings          WorkLoopSettings
	State             string // "", starting, working, idle, failed, interrupted, stopped
	Proposal, Session string
	Started           time.Time
	Cost              float64
	Problem           string
	Entries           []opencodeserver.Entry
}

type workLoop struct {
	proposal, job, session string
	run                    *supervisor.Run
	client                 *opencodeserver.Client
	output                 *supervisor.OutputFiles
	transcript             *os.File
	written                int64
	release                func()
	state, problem         string
	started                time.Time
	cost                   float64
	entries                []opencodeserver.Entry
	cancel                 context.CancelFunc
	asked                  map[string]bool // questions the loop asked the person that are still open (DEC-125)
	answered               []string        // its questions that left the person's inbox, for the next wake-up
}

// QuestionAsked records a question a process of the given supervisor job asked the person. Only the running
// loop's own questions are kept.
func (h *WorkLoopHandler) QuestionAsked(job, id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l := h.loop; l != nil && job != "" && l.job == job && l.state != "stopped" {
		if l.asked == nil {
			l.asked = make(map[string]bool)
		}
		l.asked[id] = true
	}
}

// QuestionEnded hears that a question left the person's inbox: answered, or withdrawn. If the loop asked it,
// the next wake-up names it (DEC-125).
func (h *WorkLoopHandler) QuestionEnded(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if l := h.loop; l != nil && l.asked[id] {
		delete(l.asked, id)
		l.answered = append(l.answered, id)
	}
}

// WorkLoopHandler starts and stops the person's work loop (DEC-112). It shares the run handler's
// settings, environment, checkout claims and supervisor.
type WorkLoopHandler struct {
	runs      *RunHandler
	state     string
	beacon    string
	now       func() time.Time
	wakeEvery time.Duration // from settings; zero turns interval wake-ups off
	mu        sync.Mutex
	loop      *workLoop
}

// NewWorkLoopHandler returns nil when the owner has not configured a work loop.
func NewWorkLoopHandler(runs *RunHandler, state, beacon string, now func() time.Time) *WorkLoopHandler {
	if runs == nil || runs.settings.WorkLoop == nil || beacon == "" {
		return nil
	}
	return &WorkLoopHandler{runs: runs, state: state, beacon: beacon, now: now, wakeEvery: runs.settings.WorkLoop.Wake()}
}

// Propose records Beacon's proposal to start the work loop with the current settings.
func (h *WorkLoopHandler) Propose(j *approval.Journal) (approval.Proposal, error) {
	if h.running() {
		return approval.Proposal{}, refusal("work_loop_running")
	}
	return j.AddWorkLoop(h.runs.settings.WorkLoop.Params(), h.now())
}

func (h *WorkLoopHandler) running() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.loop != nil && h.loop.state != "stopped"
}

func (h *WorkLoopHandler) settingsMatch(params approval.Object) bool {
	w := h.runs.settings.WorkLoop
	return w != nil && maps.Equal(w.Params(), params)
}

func (h *WorkLoopHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	if p.Type != approval.WorkLoop || approval.WorkLoop.CheckParams(p.Params) != nil {
		return approval.Resolved{}, approval.Invalid("/params")
	}
	if !h.runs.ready() || ctx.Err() != nil {
		return approval.Resolved{}, refusal("supervisor_not_ready")
	}
	if !h.settingsMatch(p.Params) {
		return approval.Resolved{}, refusal("work_loop_settings_changed")
	}
	if h.running() {
		return approval.Resolved{}, refusal("work_loop_running")
	}
	if err := h.runs.checkOpenCode(); err != nil {
		return approval.Resolved{}, err
	}
	target, err := h.runs.target(approval.Object{"checkout": p.Params["checkout"]})
	if err != nil {
		return approval.Resolved{}, err
	}
	pin, err := target.pin()
	if err != nil {
		return approval.Resolved{}, err
	}
	defer pin.Close()
	branch, err := pin.Branch()
	if err != nil || !pin.MatchesPath() {
		return approval.Resolved{}, worktreeRefusal(err, "checkout_changed")
	}
	id := checkoutID(pin)
	h.runs.mu.Lock()
	busy := h.runs.claims[id] != nil
	h.runs.mu.Unlock()
	if busy {
		return approval.Resolved{}, refusal("checkout_busy")
	}
	facts := approval.Object{
		"Runs as": "opencode serve on 127.0.0.1: one long-lived session with your logins. This is not a sandbox.",
		"Gate":    "Commands on the catch list wait for your answer in Beacon.",
		"Model":   str(p.Params, "model"),
	}
	if agent := str(p.Params, "agent"); agent != "" {
		facts["Agent"] = agent
	}
	return approval.Resolved{Binding: approval.Binding{Account: h.runs.account, Destination: approval.Object{
		"checkout_id": id, "branch": branch,
	}}, AccountLabel: h.runs.name, DestinationLabel: "Work loop in " + target.checkout.Name + " · " + branch + " · " + pin.Path, Facts: facts}, nil
}

// Unlock takes no key: the loop's start is approved with a presence assertion (DEC-112).
func (h *WorkLoopHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if len(key) != 0 || f == nil || f.Origin != "" || f.Account != h.runs.account || approval.WorkLoop.CheckParams(f.Params) != nil {
		return keychain.Secret{}, approval.ErrStale
	}
	return keychain.Secret{}, nil
}

func (h *WorkLoopHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, token keychain.Secret) error {
	if v.Type != approval.WorkLoop || v.Frozen == nil || !token.Empty() || v.WindowSequence != 0 {
		return approval.ErrTransition
	}
	if ctx.Err() != nil || !j.MayDispatch(v.ID) || !h.runs.ready() {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	fail := func(code string) error {
		return j.FailUnclaimed(v.ID, approval.Result{ConfirmedBy: "pre_dispatch", Error: code}, h.now())
	}
	f := v.Frozen
	if !h.settingsMatch(f.Params) {
		return fail("work_loop_settings_changed")
	}
	if h.running() {
		return fail("work_loop_running")
	}
	if err := h.runs.checkOpenCode(); err != nil {
		return fail(workLoopRefusal(err, "opencode_unsafe"))
	}
	target, err := h.runs.target(approval.Object{"checkout": f.Params["checkout"]})
	if err != nil {
		return fail(workLoopRefusal(err, "checkout_missing"))
	}
	pin, err := target.pin()
	if err != nil {
		return fail(workLoopRefusal(err, "checkout_missing"))
	}
	defer pin.Close()
	branch, err := pin.Branch()
	if err != nil || branch != str(f.Destination, "branch") || checkoutID(pin) != str(f.Destination, "checkout_id") || !pin.MatchesPath() {
		return fail("checkout_changed")
	}
	release, err := h.runs.claimDirectory(pin, v.ID)
	if err != nil {
		return fail(workLoopRefusal(err, "checkout_busy"))
	}
	launched := false
	defer func() {
		if !launched {
			release()
		}
	}()
	if ctx.Err() != nil || !j.ClaimDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	result := func(code string) error {
		return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Error: code}, h.now())
	}
	loop, cmd, err := h.prepare(v, pin, branch)
	if errors.Is(err, ErrLoginShell) {
		return result(ErrLoginShell.Code)
	}
	if err != nil {
		return result("launch_failed")
	}
	r, err := h.runs.sup.PrepareRun(loop.job, cmd)
	if err != nil {
		loop.close()
		return result("launch_failed")
	}
	// Record the job before it can run, so its review loop proposals are recognised (DEC-120).
	if err := j.RecordWorkLoopJob(v.ID, loop.job, h.now()); err != nil {
		_ = r.Stop()
		loop.close()
		return result("launch_failed")
	}
	if err := r.Release(); err != nil {
		loop.close()
		if errors.Is(err, supervisor.ErrCheckoutChanged) {
			return result("checkout_changed")
		}
		return result("launch_failed")
	}
	launched = true
	loop.run, loop.release = r, release
	h.mu.Lock()
	h.loop = loop
	h.mu.Unlock()
	go h.attach(loop, str(f.Params, "agent"), str(f.Params, "model"), pin.Path)
	return j.SetResult(v.ID, approval.Result{ConfirmedBy: "reply", Text: "Work loop started."}, h.now())
}

func workLoopRefusal(err error, fallback string) string {
	var r approval.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return fallback
}

func (h *WorkLoopHandler) prepare(v approval.View, pin *supervisor.Directory, branch string) (*workLoop, supervisor.Command, error) {
	job, err := approval.NewJobID(h.now())
	if err != nil {
		return nil, supervisor.Command{}, err
	}
	extra, err := WriteOpenCodeConfig(h.state, h.beacon)
	if err != nil {
		return nil, supervisor.Command{}, err
	}
	runEnv, err := h.runs.environment(h.runs.parent)
	if err != nil {
		return nil, supervisor.Command{}, err
	}
	port, err := freeLoopbackPort()
	if err != nil {
		return nil, supervisor.Command{}, err
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	password := base64.RawURLEncoding.EncodeToString(secret)
	client, err := opencodeserver.New(port, password)
	if err != nil {
		return nil, supervisor.Command{}, err
	}
	base := filepath.Join(h.state, workLoopDir)
	dir := filepath.Join(base, job)
	if err := approval.PrivateDir(base); err != nil {
		return nil, supervisor.Command{}, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, supervisor.Command{}, err
	}
	const flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	loop := &workLoop{proposal: v.ID, job: job, client: client, state: "starting", started: h.now()}
	var files []*os.File
	for _, name := range []string{"output", "errors", "transcript.jsonl"} {
		f, err := approval.OpenPrivate(filepath.Join(dir, name), flags)
		if err != nil {
			for _, f := range files {
				f.Close()
			}
			return nil, supervisor.Command{}, err
		}
		files = append(files, f)
	}
	loop.output = &supervisor.OutputFiles{Stdout: files[0], Stderr: files[1]}
	loop.transcript = files[2]
	env := append(append(runEnv, extra...), "OPENCODE_SERVER_PASSWORD="+password)
	return loop, supervisor.Command{Path: h.runs.settings.Opencode, Args: []string{"serve", "--hostname", "127.0.0.1", "--port", strconv.Itoa(port)},
		CheckExecutable: true, TrustedPath: h.runs.localBin, ExtraPath: h.runs.settings.Path, Env: env, Dir: pin, Branch: branch,
		Output: loop.output}, nil
}

func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func (l *workLoop) close() {
	if l.output != nil {
		l.output.Close()
	}
	if l.transcript != nil {
		l.transcript.Close()
	}
}

// attach waits for the server, creates the session, writes Beacon's instructions, sends the opening
// message and records the event stream until the job ends.
func (h *WorkLoopHandler) attach(loop *workLoop, agent, model, dir string) {
	ctx, cancel := context.WithCancel(h.runs.parent)
	h.mu.Lock()
	loop.cancel = cancel
	h.mu.Unlock()
	defer cancel()
	go func() {
		<-loop.run.Done()
		cancel()
	}()
	problem := h.start(ctx, loop, agent, model, dir)
	<-loop.run.Done()
	h.mu.Lock()
	loop.state = "stopped"
	if problem != "" {
		loop.problem = problem
	}
	h.mu.Unlock()
	loop.close()
	loop.release()
}

func (h *WorkLoopHandler) start(ctx context.Context, loop *workLoop, agent, model, dir string) string {
	deadline := time.Now().Add(workLoopReadyWait)
	for loop.client.Ready(ctx) != nil {
		if ctx.Err() != nil || time.Now().After(deadline) {
			_ = loop.run.Stop()
			return "server_unavailable"
		}
		time.Sleep(workLoopReadyEvery)
	}
	provider, name, variant := splitModel(model)
	session, err := loop.client.CreateSession(ctx, opencodeserver.SessionOptions{Title: "Work loop", Agent: agent, Directory: dir,
		Model: opencodeserver.Model{ID: name, ProviderID: provider, Variant: variant}})
	if err != nil {
		_ = loop.run.Stop()
		return "session_unavailable"
	}
	h.mu.Lock()
	loop.session, loop.state = session, "idle"
	h.mu.Unlock()
	if err := loop.client.PutInstruction(ctx, session, "beacon", workLoopInstructions(h.runs.settings)); err != nil {
		_ = loop.run.Stop()
		return "instructions_unavailable"
	}
	// One subscription, reconnected until the job ends. The server does not replay events, so the first
	// message waits until the stream is open.
	connected := make(chan struct{})
	var once sync.Once
	go func() {
		for ctx.Err() == nil {
			_ = loop.client.Events(ctx, session, func(e opencodeserver.Entry) { h.record(loop, e) },
				func() { once.Do(func() { close(connected) }) })
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}()
	select {
	case <-connected:
	case <-ctx.Done():
		return "server_unavailable"
	case <-time.After(workLoopReadyWait):
		_ = loop.run.Stop()
		return "events_unavailable"
	}
	if _, err := loop.client.Prompt(ctx, session, WorkLoopOpening, opencodeserver.Queue); err != nil {
		_ = loop.run.Stop()
		return "prompt_unavailable"
	}
	h.record(loop, opencodeserver.Entry{At: h.now().UTC(), Kind: opencodeserver.Sent, Status: "beacon", Text: WorkLoopOpening})
	go h.wake(ctx, loop)
	return ""
}

// splitModel turns provider/model#variant into OpenCode's parts.
func splitModel(model string) (provider, name, variant string) {
	provider, rest, _ := cut(model, "/")
	name, variant, _ = cut(rest, "#")
	return provider, name, variant
}

func cut(s, sep string) (string, string, bool) {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}
	return s, "", false
}

func (h *WorkLoopHandler) record(loop *workLoop, e opencodeserver.Entry) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch e.Kind {
	case opencodeserver.State:
		loop.state = e.Status
	case opencodeserver.Usage:
		loop.cost = e.Cost
		return
	}
	loop.entries = append(loop.entries, e)
	if len(loop.entries) > workLoopEntries {
		loop.entries = loop.entries[len(loop.entries)-workLoopEntries:]
	}
	if b, err := json.Marshal(e); err == nil && loop.written+int64(len(b))+1 <= workLoopFileMax {
		if n, err := loop.transcript.Write(append(b, '\n')); err == nil {
			loop.written += int64(n)
		}
	}
}

// Status returns the loop's current snapshot.
func (h *WorkLoopHandler) Status() WorkLoopStatus {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := WorkLoopStatus{Configured: true, Settings: *h.runs.settings.WorkLoop}
	if l := h.loop; l != nil {
		s.State, s.Proposal, s.Session, s.Started, s.Cost, s.Problem = l.state, l.proposal, l.session, l.started, l.cost, l.problem
		s.Entries = append([]opencodeserver.Entry(nil), l.entries...)
	}
	return s
}

// Stop interrupts the session and stops the loop's job. Stopping only removes authority.
func (h *WorkLoopHandler) Stop() error {
	h.mu.Lock()
	l := h.loop
	h.mu.Unlock()
	if l == nil || l.run == nil {
		return refusal("work_loop_not_running")
	}
	if l.session != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = l.client.Interrupt(ctx, l.session)
		cancel()
	}
	return l.run.Stop()
}

// Send posts a message the person confirmed into the running loop's session (DEC-113). The caller has
// journaled it first; an error is recorded as not delivered and never retried.
func (h *WorkLoopHandler) Send(session, text string, d opencodeserver.Delivery) error {
	h.mu.Lock()
	l := h.loop
	h.mu.Unlock()
	if l == nil || l.state == "stopped" || l.session == "" || l.session != session {
		return refusal("work_loop_not_running")
	}
	ctx, cancel := context.WithTimeout(h.runs.parent, 15*time.Second)
	defer cancel()
	if _, err := l.client.Prompt(ctx, session, text, d); err != nil {
		return err
	}
	h.record(l, opencodeserver.Entry{At: h.now().UTC(), Kind: opencodeserver.Sent, Status: "person", Text: text})
	return nil
}

// workLoopWakePoll is how often the wake-up watcher looks at the loop and the journal.
var workLoopWakePoll = 10 * time.Second

// proposalEnded reports whether a proposal has reached an outcome the loop should hear about: a final
// status, a run that finished or failed, or a review loop that ended.
func proposalEnded(v approval.View) bool {
	switch v.Status {
	case "declined", "withdrawn", "expired", "failed", "blocked", approval.MergeMergedOtherwise, approval.MergeClosed, approval.LoopEnded:
		return true
	case "executed":
		return v.Type != approval.Run || v.RunOutcome.Kind == approval.RunnerFinished || v.RunOutcome.Kind == approval.RunnerFailed
	}
	return false
}

// wake queues fixed-text messages built only from Beacon's journal while the loop is idle (DEC-115): the
// proposals it made that ended, or, with nothing new, that the wake interval passed. No text from Signal,
// providers or agents is copied in. Command permits are left out: the gate hands the loop their answers.
func (h *WorkLoopHandler) wake(ctx context.Context, loop *workLoop) {
	told := map[string]bool{}
	quiet := h.now()
	tick := time.NewTicker(workLoopWakePoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		state, interval := loop.state, h.wakeEvery
		h.mu.Unlock()
		now := h.now()
		if state != "idle" {
			quiet = now
			continue
		}
		var news []string
		for _, v := range h.runs.journal.ProposalsBy(loop.job) {
			if v.Type == approval.CommandPermit || told[v.ID] || !proposalEnded(v) {
				continue
			}
			told[v.ID] = true
			status := v.Status
			if v.Type == approval.Run && v.RunOutcome.Kind != "" {
				status = string(v.RunOutcome.Kind)
			} else if v.Type == approval.ReviewLoop && v.LoopState != nil && v.LoopState.Outcome != "" {
				status = v.LoopState.Outcome
			}
			news = append(news, fmt.Sprintf("%s (%s) %s", v.ID, v.Type, status))
		}
		h.mu.Lock()
		answered := loop.answered
		loop.answered = nil
		h.mu.Unlock()
		var parts []string
		if len(news) > 0 {
			parts = append(parts, "proposals you made have ended: "+strings.Join(news, "; ")+". Check them with beacon_action_status and carry on.")
		}
		if len(answered) > 0 {
			parts = append(parts, "Questions you asked were answered or withdrawn: "+strings.Join(answered, ", ")+". Read them with get_answer and carry on.")
		}
		if len(parts) > 0 && len(news) == 0 {
			parts[0] = "q" + parts[0][1:]
		}
		text := ""
		switch {
		case len(parts) > 0:
			text = "Beacon: " + strings.Join(parts, " ")
		case interval > 0 && now.Sub(quiet) >= interval:
			text = "Beacon: " + interval.String() + " passed with nothing new. Look for work."
		}
		if text == "" {
			continue
		}
		_, err := loop.client.Prompt(ctx, loop.session, text, opencodeserver.Queue)
		if err != nil && len(answered) > 0 {
			h.mu.Lock()
			loop.answered = append(answered, loop.answered...) // say it on the next try
			h.mu.Unlock()
		}
		if err == nil {
			quiet = now
			h.record(loop, opencodeserver.Entry{At: now.UTC(), Kind: opencodeserver.Sent, Status: "beacon", Text: text})
		}
	}
}
