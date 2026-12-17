// Package actsocket implements the same-user proposal socket for beacon serve, not the signed Swift socket.
package actsocket

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

const (
	FrameMax     = 256 * 1024 // including the newline
	MaxWait      = 300        // seconds
	frameTimeout = 10 * time.Second
	idleTimeout  = 60 * time.Second
	writeTimeout = 5 * time.Second
)

type limits struct {
	connections, waits, frameBytes int
	pendingPerPeer, total          int
	perHour, unattributedPerHour   int
	frame, idle                    time.Duration
}

var socketLimits = limits{
	connections: 32, waits: 16, frameBytes: FrameMax,
	pendingPerPeer: 20, total: 40, perHour: 60,
	// Only unattributed peers can use a window. Leave room for the opening batch and the tripwire attempt.
	unattributedPerHour: approval.MaxWindowStartsPerHour + approval.ApproveAllLimit + 1,
	frame:               frameTimeout, idle: idleTimeout,
}

type Options struct {
	Origin  approval.Origin
	Enabled []approval.Action
	Now     func() time.Time
	// PairedSignal is nonsecret startup evidence, set only after activation was checked.
	PairedSignal *PairedSignal
	// UnpairedSignal is set only when a legacy vault was checked and had no assistant slot.
	UnpairedSignal     *PairedSignal
	PlaybookInbox      func() (approval.PlaybookInbox, bool) // pre-polled, metadata only
	PlaybookCapability func() string
	SignalPeer404      func(origin, person, feature string)
	// PlaybookSessionMatches limits FYI-first session reads to the paired origin and person.
	PlaybookSessionMatches func(origin, person string) bool
	// RunModels is the exact allowlist for agent.run intake. Nil is for review-only fixtures.
	RunModels []string
	// RunContinue enables intake for the optional agent.run continuation field.
	RunContinue bool
	// RunWorktreeAllowed checks the owner opt-in before a worktree proposal can enter
	// the ordered journal. Nil denies worktree proposals, even in review-only mode.
	RunWorktreeAllowed func(approval.Object) bool
	// Attribute is looked up once, using the kernel PID. Only the supervisor may supply it; it must
	// return a run id only for a member of a live run. Nil or an empty result means unattributed;
	// a supervisor error rejects the connection rather than widening a run's ownership.
	Attribute func(pid int) (string, error)
	// IssueOpen issues a sign-in code or reports a full code pool. The code cannot authorize an action.
	IssueOpen  func() (code string, ok bool)
	SignOutAll func() error
	// PlaceSlack verifies visibility before the journal commits the proposed record. Nil keeps Slack review-only.
	PlaceSlack    func(context.Context, approval.Request, string) (approval.SlackPlacement, error)
	PlaceGmail    func(context.Context, approval.Request) (approval.GmailPlacement, error)
	PlaceHubSpot  func(context.Context, approval.Request) (approval.HubSpotPlacement, error)
	CheckPRCreate func(context.Context, approval.Request) error
	// CheckReviewLoop is agent.review_loop intake. Nil answers unavailable: the service sets it
	// only when it runs the loop engine (agent runs, supervision, GitHub actions and the playbook).
	CheckReviewLoop func(context.Context, approval.Request) error
	PRStatus        func(context.Context, prgates.Target) (prgates.Result, error)
	// PrepareRules materializes edits inside the service. Its params must stay in the
	// journal; only the separate, public summary and warnings may go to the caller.
	ShowRules    func(context.Context) (approval.Object, error)
	PrepareRules func(context.Context, approval.Object) (params approval.Object, summary, widens []string, err error)
	// CheckCommand matches a command the OpenCode gate parsed against the person's command rules and
	// returns the matching rule's ID, or "" (DEC-112). Nil answers unavailable.
	CheckCommand func(approval.Command) (string, error)
	// ResumeDelivery wakes the ordered sender. It does not approve a proposal or dispatch an action.
	ResumeDelivery func()
	// Proposed signals after a successful append. The callback must not block or take the proposal lock.
	Proposed func(approval.Action)
	// WindowProposed queues only durable proposals with verified window evidence. It must not block.
	WindowProposed func(string)
	// QuestionAsked hears that a peer's assistant asked the person a question in Signal, with the peer's
	// supervisor job (empty if none) and the question's event ID. It must not block.
	QuestionAsked func(run, id string)
	// LogPreflight writes the review_preflight line for a refused or cancelled provider intake. The service
	// limits these lines separately from review's and coalesces repeats.
	LogPreflight func(*approval.ReviewTiming, bool)
}

type PairedSignal struct{ Origin, Handle string }

type Server struct {
	listener *listener
	journal  *approval.Journal
	opts     Options
	limits   limits
	uid      int
	waits    chan struct{}
	propose  sync.Mutex // counts and the subsequent journal append must be checked as one operation
	recent   map[string][]time.Time
	sessions sessionPolicy
}

// Listen binds run/act.sock beneath the already-locked private journal directory. Nothing is read
// until Serve runs. Close also works if startup fails before Serve.
func Listen(dir string, j *approval.Journal, opts Options) (*Server, error) {
	return listenServer(dir, j, opts, socketLimits)
}

func listenServer(dir string, j *approval.Journal, opts Options, lim limits) (*Server, error) {
	return listenWithSessionReader(dir, j, opts, lim, platformSessions(), childCoalitions)
}

func listenWithSessionReader(dir string, j *approval.Journal, opts Options, lim limits, reader sessionReader, probe func(func(int) coalitions) coalitions) (*Server, error) {
	if opts.Origin.Host() == "" {
		return nil, errors.New("no canonical review origin")
	}
	opts.Enabled = slices.Clone(opts.Enabled)
	opts.RunModels = slices.Clone(opts.RunModels)
	for i, a := range opts.Enabled {
		if a.ParamsSchema() == nil || slices.Contains(opts.Enabled[:i], a) {
			return nil, errors.New("invalid enabled proposal types")
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	l, err := listen(dir)
	if err != nil {
		return nil, err
	}
	sessions := initSessionPolicy(dir, reader, probe, j)
	if sessions.read.token != nil {
		// A descendant of an untracked instance may survive. A temporary history failure must
		// not silently make it eligible when a later instance can read the history again.
		blocked, err := j.CheckWindowCoalitionHistory(sessions.boot, sessions.tracked, sessions.bootTime, opts.Now())
		if err != nil {
			l.Close()
			return nil, err
		}
		if blocked && sessions.unavailable == "" {
			sessions.unavailable = "untracked_service_this_boot"
		}
		if sessions.unavailable == "" {
			j.SetWindowLimitClock(sessions.boot, reader.uptime)
		}
	}
	return &Server{listener: l, journal: j, opts: opts, limits: lim, uid: os.Getuid(), sessions: sessions,
		waits: make(chan struct{}, lim.waits), recent: make(map[string][]time.Time)}, nil
}

func (s *Server) WindowsAvailable() bool { return s.sessions.unavailable == "" }

func (s *Server) WindowUnavailableMessage() string {
	if s.sessions.unavailable == "untracked_service_this_boot" {
		return untrackedCoalitionMessage
	}
	return ""
}

type proposeConn struct {
	socket *net.UnixConn
	token  auditPeer
	seq    int64
}
type proposeConnKey struct{}

func (s *Server) Close() error { return s.listener.Close() }

// Serve runs once and joins every connection before returning. Cancel or close to stop accepting.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { s.Close() })
	var peers sync.WaitGroup
	defer func() {
		stop()
		cancel()
		peers.Wait()
	}()
	slots := make(chan struct{}, s.limits.connections)
	for {
		c, err := s.listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			peers.Add(1)
			go func() {
				defer peers.Done()
				defer func() { <-slots }()
				s.serveConn(ctx, c)
			}()
		default:
			c.Close()
		}
	}
}

func (s *Server) serveConn(ctx context.Context, c *net.UnixConn) {
	s.serveConnWithRead(ctx, c, func(ctx context.Context, frames *stream) ([]byte, error) {
		return frames.next(ctx, s.limits.idle, s.limits.frame)
	})
}

func (s *Server) serveConnWithRead(ctx context.Context, c *net.UnixConn, next func(context.Context, *stream) ([]byte, error)) {
	defer c.Close()
	pid, err := peerPID(c, s.uid)
	if err != nil {
		return // no frame read, no reply
	}
	peer := approval.PeerLabel{PID: pid, Executable: executable(pid)}
	if s.opts.Attribute != nil {
		id, err := s.opts.Attribute(pid)
		if err != nil || (id != "" && !approval.ValidID(id, "run")) {
			return
		}
		peer.RunID = id
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	frames := stream{chunks: readChunks(ctx, c), limit: s.limits.frameBytes}
	defer func() {
		stop()
		cancel()
		c.Close()
		for range frames.chunks {
		} // join reader
	}()
	for ctx.Err() == nil {
		// Do not adopt a window that opens while waiting for this frame (including a
		// pipelined frame on an already-open connection). Recheck again after reading it.
		var before int64
		if s.opts.WindowProposed != nil && s.WindowsAvailable() {
			if w, err := s.journal.Window(s.opts.Now()); err == nil && w != nil {
				before = w.Sequence
			}
		}
		b, err := next(ctx, &frames)
		if err != nil {
			if errors.Is(err, ErrFrameTooLarge) {
				reply(c, failure("frame_too_large"))
			}
			return
		}
		o, err := approval.ParseObject(b)
		callCtx := ctx
		if err == nil && (o["op"] == "propose" || o["op"] == "window-peer") {
			// Read the nomination after the whole frame, never as proof of the connector's identity.
			p := proposeConn{socket: c, token: s.sessions.readToken(c)}
			if o["op"] == "propose" && before != 0 {
				if w, err := s.journal.Window(s.opts.Now()); err == nil && w != nil && w.Sequence == before {
					p.seq = w.Sequence
				}
			}
			callCtx = context.WithValue(ctx, proposeConnKey{}, p)
		}
		var answer approval.Object
		var closeAfter bool
		switch {
		case err != nil:
			answer = failure("invalid_frame")
		case o["op"] == "action-status" && o["proposals"] != nil:
			answer, closeAfter = s.waitMany(ctx, &frames, peer, o)
		case o["op"] == "wait" || o["op"] == "action-status":
			answer, closeAfter = s.wait(ctx, &frames, peer, o)
		default:
			answer = s.handle(callCtx, peer, o)
		}
		if answer == nil || !reply(c, answer) || closeAfter {
			return
		}
	}
}

func reply(c *net.UnixConn, answer approval.Object) bool {
	b, err := marshalFrame(answer, FrameMax)
	if err != nil || c.SetWriteDeadline(time.Now().Add(writeTimeout)) != nil {
		return false
	}
	_, err = c.Write(b)
	return err == nil
}

func failure(code string) approval.Object { return approval.Object{"error": code} }

func invalid(field string) approval.Object {
	if len(field) > 512 {
		field = "" // an unrecognized key can itself be almost a frame
	}
	return approval.Object{"error": "invalid", "field": field}
}

func status(p approval.Proposal) approval.Object {
	return approval.Object{"id": p.ID, "status": p.Status, "version": p.Version}
}

func journalError(err error) approval.Object {
	var f approval.Invalid
	var refusal approval.Refusal
	switch {
	case errors.As(err, &f):
		return invalid(string(f))
	case errors.Is(err, approval.ErrReadSlotBusy):
		return failure("busy")
	case errors.As(err, &refusal):
		return failure(refusal.Code)
	case errors.Is(err, approval.ErrNotFound):
		return failure("not_found")
	case errors.Is(err, approval.ErrTransition):
		return failure("not_pending")
	default:
		return failure("unavailable")
	}
}

func (s *Server) handle(ctx context.Context, peer approval.PeerLabel, o approval.Object) approval.Object {
	switch o["op"] {
	case "pr-status":
		if approval.CheckKeys(o, "", "op", "repo", "number") != nil {
			return invalid("")
		}
		repo, _ := o["repo"].(string)
		number, _ := o["number"].(int64)
		target := prgates.Target{Repo: repo, Number: number}
		if !target.Valid() {
			return invalid("")
		}
		if peer.RunID != "" || s.opts.PRStatus == nil {
			return failure("unavailable")
		}
		result, err := s.opts.PRStatus(ctx, target)
		if errors.Is(err, approval.ErrReadSlotBusy) {
			return failure("busy")
		}
		if err != nil {
			return journalError(err)
		}
		return approval.Object{"result": result}
	case "signal-peer-404":
		if approval.CheckKeys(o, "", "op", "origin", "person", "feature") != nil || len(o) != 4 {
			return invalid("")
		}
		origin, _ := o["origin"].(string)
		person, _ := o["person"].(string)
		feature, _ := o["feature"].(string)
		if s.opts.SignalPeer404 != nil {
			s.opts.SignalPeer404(origin, person, feature)
		}
		return approval.Object{"ok": true}
	case "playbook-inbox":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" || s.opts.PlaybookInbox == nil {
			return failure("unavailable")
		}
		inbox, ok := s.opts.PlaybookInbox()
		if !ok {
			if reply := s.playbookCapabilityFailure(); reply != nil {
				return reply
			}
			return failure("unavailable")
		}
		return approval.Object{"asks": inbox.Asks, "fyis": inbox.FYIs, "more_asks": inbox.MoreAsks,
			"more_fyis": inbox.MoreFYIs, "review_origin": s.opts.Origin.URL()}
	case "playbook-session-fyis":
		origin, _ := o["signal_origin"].(string)
		person, _ := o["person_id"].(string)
		if approval.CheckKeys(o, "", "op", "signal_origin", "person_id") != nil || origin == "" || !approval.ValidID(person, "act") {
			return invalid("")
		}
		unavailable := func(reason string) approval.Object {
			return approval.Object{"error": "unavailable", "reason": reason}
		}
		switch {
		case peer.RunID != "":
			return unavailable("refused")
		case s.opts.PlaybookSessionMatches == nil:
			return unavailable("not_paired")
		case !s.opts.PlaybookSessionMatches(origin, person):
			return unavailable("binding_mismatch")
		case s.opts.PlaybookInbox == nil:
			return unavailable("inbox_not_ready")
		}
		inbox, ok := s.opts.PlaybookInbox()
		if !ok {
			if reply := s.playbookCapabilityFailure(); reply != nil {
				return reply
			}
			return unavailable("inbox_not_ready")
		}
		return approval.Object{"fyis": append([]approval.ReleaseFYI{}, inbox.FYIs...), "more_fyis": inbox.MoreFYIs,
			"review_origin": s.opts.Origin.URL()}
	case "pairing-status":
		if len(o) != 1 {
			return invalid("")
		}
		if p := s.opts.PairedSignal; p != nil {
			return approval.Object{"paired": true, "origin": p.Origin, "handle": p.Handle}
		}
		if p := s.opts.UnpairedSignal; p != nil {
			return approval.Object{"paired": false, "origin": p.Origin, "handle": p.Handle}
		}
		return approval.Object{"paired": false}
	case "window-peer":
		if len(o) != 1 {
			return invalid("")
		}
		if p, ok := ctx.Value(proposeConnKey{}).(proposeConn); ok {
			return s.sessions.diagnostic(s.inspectWindowPeer(p, peer))
		}
		return failure("unavailable")
	case "question-asked":
		// beacon mcp reports a question its assistant asked, so Beacon can show it and, for the work loop,
		// wake it when it is answered (DEC-126). It is a hint: the ID is read from Signal, not trusted.
		if err := approval.CheckKeys(o, "", "op", "id"); err != nil {
			return journalError(err)
		}
		id, _ := o["id"].(string)
		if !approval.ValidID(id, "evt") {
			return invalid("/id")
		}
		if s.opts.QuestionAsked != nil {
			s.opts.QuestionAsked(peer.RunID, id)
		}
		return approval.Object{"ok": true}
	case "approval-attention":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" {
			return failure("forbidden")
		}
		return s.approvalAttention()
	case "recent-runs":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" {
			return failure("forbidden")
		}
		return s.recentRuns()
	case "recent-loops":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" {
			return failure("forbidden")
		}
		return s.recentLoops()
	case "lock", "windows":
		if len(o) != 1 {
			return invalid("")
		}
		if o["op"] == "lock" {
			if err := s.journal.LockWindows(s.opts.Now()); err != nil {
				return journalError(err)
			}
			return approval.Object{"locked": true}
		}
		window, err := s.journal.Window(s.opts.Now())
		if err != nil {
			return journalError(err)
		}
		out := make([]approval.Object, 0, 1)
		if window != nil {
			out = append(out, approval.Object{"scope": window.Scope, "not_after": window.NotAfter})
		}
		return approval.Object{"windows": out}
	case "types", "action-types":
		includeScope := o["op"] == "action-types" && len(o) == 2 && o["include_scope"] == true
		if len(o) != 1 && !includeScope {
			return invalid("")
		}
		out := make([]approval.Object, 0, len(s.opts.Enabled))
		for _, a := range s.opts.Enabled {
			// Only the OpenCode gate proposes command permits; assistants are not offered the type.
			if a == approval.CommandPermit || o["op"] == "action-types" && s.supervisedPrivateAction(peer, a) {
				continue
			}
			params := a.ParamsSchema()
			if a == approval.Run && !s.opts.RunContinue {
				delete(params["properties"].(approval.Object), "continue")
			}
			out = append(out, approval.Object{"type": a, "params": params})
		}
		answer := approval.Object{"types": out}
		if includeScope {
			answer["supervised"] = peer.RunID != ""
		}
		return answer
	case "open":
		if len(o) != 1 {
			return invalid("")
		}
		if s.opts.IssueOpen == nil {
			return failure("unavailable")
		}
		code, ok := s.opts.IssueOpen()
		if !ok {
			return failure("busy")
		}
		return approval.Object{"code": code, "url": s.opts.Origin.URL() + "/open?code=" + url.QueryEscape(code)}
	case "sign-out-all":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" {
			return failure("forbidden")
		}
		if s.opts.SignOutAll == nil || ctx.Err() != nil || s.opts.SignOutAll() != nil {
			return failure("unavailable")
		}
		return approval.Object{"revoked": true}
	case "resume-delivery":
		if len(o) != 1 {
			return invalid("")
		}
		if peer.RunID != "" {
			return failure("forbidden") // attributed runs cannot change global delivery state
		}
		if s.opts.ResumeDelivery == nil || ctx.Err() != nil {
			return failure("unavailable")
		}
		s.opts.ResumeDelivery()
		return approval.Object{"queued": true}
	case "propose", "rules-propose":
		return s.store(ctx, peer, o)
	case "command-check":
		// Any admitted peer, including a supervised run, gets the same answer: a rule only lets the
		// gate run a command in the caller's own process.
		if approval.CheckKeys(o, "", "op", "command") != nil {
			return invalid("")
		}
		c, err := approval.ParseCommand(o["command"])
		var bad approval.Invalid
		if errors.As(err, &bad) {
			return invalid("/command" + string(bad))
		}
		if s.opts.CheckCommand == nil {
			return failure("unavailable")
		}
		rule, err := s.opts.CheckCommand(c)
		if err != nil {
			return failure("unavailable")
		}
		if rule == "" {
			return approval.Object{"rule": nil}
		}
		return approval.Object{"rule": rule}
	case "gmail-status":
		if s.supervisedPrivateAction(peer, approval.GmailSend) {
			return failure("forbidden")
		}
		id, bad := requestID(o, "op", "id")
		if bad != nil {
			return bad
		}
		v, _, err := s.owned(id, peer)
		if err != nil || v.Type != approval.GmailSend {
			return failure("not_found")
		}
		return actionStatus(v)
	case "rules-show":
		if peer.RunID != "" {
			return failure("forbidden")
		}
		return s.showRules(ctx, peer, o)
	case "rules-status":
		if peer.RunID != "" {
			return failure("forbidden")
		}
		id, bad := requestID(o, "op", "id")
		if bad != nil {
			return bad
		}
		p, _, err := s.owned(id, peer)
		if err != nil {
			return journalError(err)
		}
		if p.Type != approval.Rules {
			return failure("not_found")
		}
		out := status(p.Proposal)
		if p.Status == "executed" && p.Outcome != nil {
			out["application"] = p.Outcome.Text
		}
		return out
	case "get", "withdraw":
		id, bad := requestID(o, "op", "id")
		if bad != nil {
			return bad
		}
		if o["op"] == "withdraw" {
			p, err := s.journal.Withdraw(id, peer.RunID, s.opts.Now())
			if err != nil {
				return journalError(err)
			}
			return status(p)
		}
		p, _, err := s.owned(id, peer)
		if err != nil {
			return journalError(err)
		}
		return proposalStatus(p)
	default:
		return invalid("/op")
	}
}

func (s *Server) playbookCapabilityFailure() approval.Object {
	if s.opts.PlaybookCapability != nil {
		if name := s.opts.PlaybookCapability(); name != "" {
			return approval.Object{"error": "unavailable", "reason": approval.SignalCapabilityMissing, "capability": name}
		}
	}
	return nil
}

func (s *Server) inspectWindowPeer(c proposeConn, peer approval.PeerLabel) approval.WindowPeer {
	p := s.sessions.inspect(c.socket, c.token, s.uid)
	p.Sequence = c.seq
	if p.Reason == "" {
		// Keep the existing supervisor record, but never widen it if the live check disagrees.
		if peer.RunID != "" {
			p.Reason = "run"
		} else if s.opts.Attribute != nil {
			run, err := s.opts.Attribute(c.token.pid)
			if err != nil {
				p.Reason = "attribution_unavailable"
			} else if run != "" {
				p.Reason = "run"
			}
		}
		if s.sessions.readToken(c.socket) != c.token || s.sessions.read.identity(c.token.pid) != (processID{p.UniqueID, c.token.version}) || !s.sessions.read.holds(c.socket, c.token) {
			p.Reason = "peer_changed"
			p.HoldsConnection = false
		}
	}
	return p
}

func (s *Server) store(ctx context.Context, peer approval.PeerLabel, o approval.Object) (out approval.Object) {
	var summary, widens []string
	rulesEdit := o["op"] == "rules-propose"
	if rulesEdit {
		var bad approval.Object
		o, summary, widens, bad = s.prepareRules(ctx, peer, o)
		if bad != nil {
			return bad
		}
	}
	r, err := approval.ParseRequest(o)
	if err != nil {
		return journalError(err)
	}
	placeSlack := r.Type == approval.Post && s.opts.PlaceSlack != nil
	providerIntake := placeSlack || r.Type == approval.GmailSend || r.Type == approval.PRCreate || r.Type == approval.HubSpotDraft || r.Type == approval.ReviewLoop
	var intakeCode string // the handler's own code, where the reply does not carry it
	if providerIntake {
		var timing *approval.ReviewTiming
		ctx, timing = approval.WithReviewTiming(ctx)
		timing.Actions = 1
		defer func() { s.logIntake(ctx, timing, r.Type, out, intakeCode) }()
	}
	if s.supervisedPrivateAction(peer, r.Type) {
		return failure("forbidden")
	}
	if r.Type == approval.ReviewLoop && s.opts.CheckReviewLoop == nil {
		return failure("unavailable")
	}
	if r.Type == approval.GmailSend && (s.opts.PlaceGmail == nil || !slices.Contains(s.opts.Enabled, r.Type)) {
		return failure("not_configured")
	}
	if r.Type == approval.PRCreate && s.opts.CheckPRCreate == nil {
		return failure("not_configured")
	}
	if r.Type == approval.HubSpotDraft && (s.opts.PlaceHubSpot == nil || !slices.Contains(s.opts.Enabled, r.Type)) {
		return failure("not_configured")
	}
	if !slices.Contains(s.opts.Enabled, r.Type) {
		return failure("type_disabled")
	}
	if r.Type == approval.Run {
		if _, continuing := r.Params["continue"]; continuing && !s.opts.RunContinue {
			return failure("continue_disabled")
		}
		// A continue no later state can make valid is refused before anything is recorded.
		if err := s.journal.CheckRunContinuation(r.Params, peer); err != nil {
			return journalError(err)
		}
		if _, requested := r.Params["worktree"]; requested && (s.opts.RunWorktreeAllowed == nil || !s.opts.RunWorktreeAllowed(r.Params)) {
			return failure("worktree_root_unconfigured")
		}
		model, _ := r.Params["model"].(string)
		if s.opts.RunModels != nil && !slices.Contains(s.opts.RunModels, model) {
			return failure("model_unavailable")
		}
	}
	var place approval.SlackPlacement
	var gmail approval.GmailPlacement
	var hub approval.HubSpotPlacement
	if providerIntake {
		// Do not spend intake reads for a proposal already over a limit. Recheck after I/O,
		// without holding the socket's proposal lock across validation.
		s.propose.Lock()
		bad := s.admit(peer, s.opts.Now())
		s.propose.Unlock()
		if bad != nil {
			return bad
		}
		switch r.Type {
		case approval.PRCreate:
			if err := s.opts.CheckPRCreate(ctx, r); err != nil {
				return journalError(err)
			}
		case approval.ReviewLoop:
			if err := s.opts.CheckReviewLoop(ctx, r); err != nil {
				return journalError(err)
			}
		case approval.GmailSend:
			gmail, err = s.opts.PlaceGmail(ctx, r)
		case approval.HubSpotDraft:
			hub, err = s.opts.PlaceHubSpot(ctx, r)
		default:
			place, err = s.opts.PlaceSlack(ctx, r, peer.RunID)
		}
		if err != nil {
			if r.Type == approval.GmailSend || r.Type == approval.HubSpotDraft {
				return journalError(err)
			}
			// Slack placement answers only busy or unavailable; the local line keeps the handler's code.
			intakeCode, _ = journalError(err)["error"].(string)
			var r approval.Refusal
			if errors.As(err, &r) && r.Code == "busy" {
				return failure("busy")
			}
			return failure("unavailable")
		}
	}
	s.propose.Lock()
	defer s.propose.Unlock()
	if ctx.Err() != nil {
		return nil
	}
	at := s.opts.Now()
	if bad := s.admit(peer, at); bad != nil {
		return bad
	}
	if c, ok := ctx.Value(proposeConnKey{}).(proposeConn); ok && r.Type.WindowEligible() && s.opts.WindowProposed != nil && s.WindowsAvailable() {
		proof := s.inspectWindowPeer(c, peer)
		if r.ApprovalRequired {
			proof.Reason = "asked"
		}
		if proof.Reason == "" && proof.Sequence == 0 {
			proof.Reason = "before_open"
		}
		peer.Window = &proof
	}
	var p approval.Proposal
	if r.Type == approval.GmailSend {
		p, err = s.journal.AddGmail(r, peer, at, gmail)
	} else if r.Type == approval.HubSpotDraft {
		p, err = s.journal.AddHubSpotDraft(r, peer, at, hub)
	} else if placeSlack {
		p, err = s.journal.AddSlack(r, peer, at, place)
	} else {
		p, err = s.journal.Add(r, peer, at)
	}
	if err != nil {
		return journalError(err)
	}
	s.recent[peer.RunID] = append(s.recent[peer.RunID], at)
	if s.opts.Proposed != nil {
		s.opts.Proposed(p.Type)
	}
	if peer.Window != nil && peer.Window.Reason == "" {
		s.opts.WindowProposed(p.ID)
	}
	answer := status(p)
	if !rulesEdit {
		answer["params_hash"] = p.ParamsHash
	}
	answer["review_url"] = s.opts.Origin.URL() + "/p/" + p.ID
	if p.RunnerID != "" {
		answer["runner_id"] = p.RunnerID
	}
	if rulesEdit {
		answer["summary"] = append([]string{}, summary...)
		answer["widens"] = append([]string{}, widens...)
		answer["needs_google_consent"] = false
	}
	return answer
}

// logIntake writes one line for a refused or cancelled provider intake: fixed codes and timings, never the
// request, its parameters or a credential. A recorded proposal writes no line. A cancelled request is logged
// as cancelled whatever its reply said; the reply itself is unchanged.
func (s *Server) logIntake(ctx context.Context, timing *approval.ReviewTiming, action approval.Action, out approval.Object, code string) {
	if s.opts.LogPreflight == nil {
		return
	}
	reply, refused := out["error"].(string)
	switch {
	case out == nil || refused && ctx.Err() != nil:
		timing.IntakeCancelled(action)
	case refused:
		if code == "" {
			code = reply
		}
		timing.IntakeRefused(action, code)
	default:
		return
	}
	s.opts.LogPreflight(timing, false)
}

// admit runs under the proposal lock. Nil means there is room for the proposal now.
func (s *Server) admit(peer approval.PeerLabel, at time.Time) approval.Object {
	for key, times := range s.recent {
		// Prune all idle identities, not only the caller. Proposals per live run are bounded, but
		// many different runs can connect over a service lifetime.
		times = slices.DeleteFunc(times, func(t time.Time) bool { return at.Sub(t) >= time.Hour })
		if len(times) == 0 {
			delete(s.recent, key)
		} else {
			s.recent[key] = times
		}
	}
	recent := s.recent[peer.RunID]
	perHour := s.limits.perHour
	if peer.RunID == "" {
		perHour = s.limits.unattributedPerHour
	}
	if len(recent) >= perHour {
		return failure("busy")
	}
	pending, err := s.journal.Pending(at)
	if err != nil {
		return journalError(err)
	}
	if len(pending) >= s.limits.total {
		return failure("busy")
	}
	count := 0
	for _, p := range pending {
		if p.Peer.RunID == peer.RunID {
			count++
		}
	}
	if count >= s.limits.pendingPerPeer {
		return failure("busy")
	}
	return nil
}

func requestID(o approval.Object, keys ...string) (string, approval.Object) {
	if err := approval.CheckKeys(o, "", keys...); err != nil {
		return "", journalError(err)
	}
	id, _ := o["id"].(string)
	if !approval.ValidID(id, "apr") {
		return "", invalid("/id")
	}
	return id, nil
}

func (s *Server) owned(id string, peer approval.PeerLabel) (approval.View, <-chan struct{}, error) {
	p, change, err := s.journal.Get(id, s.opts.Now())
	if err == nil && p.Peer.RunID != peer.RunID {
		err = approval.ErrNotFound
	}
	return p, change, err
}

// supervisedPrivateAction is an action a supervised run cannot propose or read. The work loop's job may
// propose review loops (DEC-121) and Gmail sends (DEC-123); no other run may (DEC-100, DEC-73).
func (s *Server) supervisedPrivateAction(peer approval.PeerLabel, a approval.Action) bool {
	if peer.RunID == "" {
		return false
	}
	if a == approval.ReviewLoop || a == approval.GmailSend {
		return !s.journal.IsWorkLoopJob(peer.RunID)
	}
	return a == approval.GmailSend || a == approval.Rules || a == approval.HubSpotDraft
}

// actionStatus projects only lifecycle evidence, not draft parameters, reports or session IDs.
// As with get/wait, the unattributed scope is shared across connections; see docs/go-approvals.md.
func actionStatus(p approval.View) approval.Object {
	out := proposalStatus(p)
	switch p.Type {
	case approval.Run:
		out["runner_id"] = p.RunnerID
		if p.Status == approval.RunRefused && approval.IsFinalRunRefusal(p.TransitionReason) {
			out["refusal"] = p.TransitionReason
		}
		if p.QueuedRunExpired() {
			out["reason"] = p.TransitionReason
		}
		switch p.RunOutcome.Kind { // RunnerState can already be closed; the outcome survives cleanup.
		case approval.RunnerFinished:
			out["runner_event"] = "app.runner.finished"
		case approval.RunnerFailed:
			out["runner_event"] = "app.runner.failed"
		}
	case approval.GmailSend:
		if p.Outcome != nil && p.Outcome.Error != "" {
			out["refusal"] = p.Outcome.Error
		}
	case approval.PRCreate:
		if p.Outcome != nil && p.Outcome.Error == approval.PRCreatedAtOtherHead {
			out["refusal"] = p.Outcome.Error
		}
	case approval.ReviewLoop:
		if p.LoopState != nil {
			out["loop"] = loopStatus(p)
		}
	case approval.CommandPermit:
		// The person's decline note goes back to the gate, which shows it to the agent (DEC-112).
		if p.Status == "declined" && p.DeclineNote != "" {
			out["note"] = p.DeclineNote
		}
	}
	return out
}

func (s *Server) approvalAttention() approval.Object {
	at := s.opts.Now()
	v, _, err := s.journal.Attention(at)
	if err != nil {
		return journalError(err)
	}
	rows := make([]approval.Object, 0, len(v.Pending))
	count := 0
	var oldest time.Time
	for _, p := range v.Pending {
		row := approval.Object{"proposal_id": p.ID, "status": p.Status, "review_url": s.reviewURL(p.ID)}
		if p.Passkey {
			row["waiting_on"] = "passkey"
			count++
			if oldest.IsZero() || p.ProposedAt.Before(oldest) {
				oldest = p.ProposedAt
			}
		}
		rows = append(rows, row)
	}
	out := approval.Object{"approval_window": v.Window, "pending_proposals": rows, "waiting_on_passkey": count,
		"record_delivery": recordDelivery(s.journal)}
	if count != 0 {
		out["oldest_age_seconds"] = int64(max(0, at.Sub(oldest)) / time.Second)
	}
	return out
}

// recordDelivery reports a stopped ordered delivery by fixed record and action types, how it stopped and when.
// The refusal reason can carry server text and is never included.
func recordDelivery(j *approval.Journal) approval.Object {
	blocked, ok := j.BlockedDelivery()
	if !ok {
		return approval.Object{"blocked": false}
	}
	out := approval.Object{"blocked": true, "type": blocked.Type, "stopped_by": blocked.StoppedBy, "since": nil}
	if blocked.Action != "" {
		out["action"] = string(blocked.Action)
	}
	if blocked.StatusClass != "" {
		out["status_class"] = blocked.StatusClass
	}
	if !blocked.Since.IsZero() {
		out["since"] = blocked.Since.UTC().Format(time.RFC3339)
	}
	return out
}

const (
	recentRunsPeriod = 24 * time.Hour
	recentRunsLimit  = 10
)

// recentRuns lists metadata only: no prompt, report, error text, path or session ID.
func (s *Server) recentRuns() approval.Object {
	runs, err := s.journal.RecentRuns(s.opts.Now(), recentRunsPeriod)
	if err != nil {
		return journalError(err)
	}
	rows := make([]approval.Object, 0, min(len(runs), recentRunsLimit))
	for _, run := range runs[:min(len(runs), recentRunsLimit)] {
		row := approval.Object{"runner_id": run.RunnerID, "proposal_id": run.ID, "state": runState(run.State),
			"started_at": run.LaunchedAt.UTC().Format(time.RFC3339)}
		if !run.Running() {
			row["ended_at"] = run.At.UTC().Format(time.RFC3339)
		}
		if run.Checkout != "" {
			row["checkout"] = run.Checkout
		}
		if run.Model != "" {
			row["model"] = run.Model
		}
		rows = append(rows, row)
	}
	return approval.Object{"runs": rows, "more": len(runs) > recentRunsLimit}
}

const recentLoopsLimit = 5

// recentLoops lists review loops for now.loops: IDs, the PR number, phase, round and whether the
// loop waits on the person. No report, prompt, template or path.
func (s *Server) recentLoops() approval.Object {
	loops, err := s.journal.RecentLoops(s.opts.Now(), recentRunsPeriod)
	if err != nil {
		return journalError(err)
	}
	rows := make([]approval.Object, 0, min(len(loops), recentLoopsLimit))
	for _, l := range loops[:min(len(loops), recentLoopsLimit)] {
		row := approval.Object{"id": l.ID, "pr": nil, "phase": l.Phase, "round": l.Round, "needs_you": l.NeedsYou}
		if l.PR > 0 {
			row["pr"] = l.PR
		}
		if l.Phase == "" {
			row["phase"] = nil
		}
		rows = append(rows, row)
	}
	return approval.Object{"loops": rows, "more": len(loops) > recentLoopsLimit}
}

// loopStatus is the loop object of a loop's status: fixed codes, a SHA, counts and child IDs.
func loopStatus(p approval.View) approval.Object {
	l := p.LoopState
	out := approval.Object{"round": l.Round}
	for key, value := range map[string]string{"phase": l.Phase, "head": l.Head, "verdict": l.Verdict, "verdict_head": l.VerdictHead,
		"waiting": l.Waiting, "outcome": l.Outcome, "stop_reason": l.Reason, "error": l.Error, "native": l.Native} {
		if value != "" {
			out[key] = value
		}
	}
	if l.Outcome != "stopped" {
		delete(out, "stop_reason") // declined and expired carry their outcome's own reason
	}
	if r := l.Review; r != nil && r.Mismatched() {
		out["verdict"], out["verdict_head"] = "mismatched", r.Head // the review named another head than its pinned one
	}
	if l.Gates != nil {
		out["gate_reasons"] = l.Gates.Wire()
	}
	children := make([]any, 0, len(p.LoopChildren))
	for _, c := range p.LoopChildren {
		child := approval.Object{"type": string(c.Type), "proposal_id": c.ID, "status": c.Status}
		if c.RunnerID != "" {
			child["runner_id"] = c.RunnerID
		}
		children = append(children, child)
	}
	out["children"] = children
	return out
}

// runState is the fixed state vocabulary for recent runs.
func runState(state string) string {
	switch approval.RunnerKind(state) {
	case approval.RunnerWaiting:
		return "waiting"
	case approval.RunnerStalled:
		return "stalled"
	case approval.RunnerFinished:
		return "finished"
	case approval.RunnerFailed:
		return "failed"
	}
	return "running" // a confirmed launch, or runner_working
}

func (s *Server) reviewURL(id string) string { return s.opts.Origin.URL() + "/p/" + id }

func proposalStatus(p approval.View) approval.Object {
	out := status(p.Proposal)
	if p.WhenReady() {
		out["when_ready"], out["deadline"] = true, p.Params["deadline"]
		if p.GateReasons.Valid() {
			out["gate_reasons"] = p.GateReasons.Wire()
		}
		if approval.ValidMergeStopReason(p.MergeReason) {
			out["reason"] = p.MergeReason
		}
		if p.Frozen != nil && p.Frozen.MergeEvidence == approval.MergeEvidenceWriteTokenCheckRuns {
			out["bugbot_evidence"] = string(approval.MergeEvidenceWriteTokenCheckRuns)
			if approval.WaitingOnWriteTokenBugbot(p) {
				out["waiting_reason"] = approval.BugbotPending
			}
		}
		if p.Outcome != nil {
			if p.Status == "failed" {
				out["reason"] = p.Outcome.Error
			} else if approval.ValidMergeNative(p.Outcome.Native) {
				out["native"] = p.Outcome.Native
			}
		}
	}
	if p.Type == approval.PRCreate && p.Status == "executed" && p.Outcome != nil && p.Frozen != nil {
		native := p.Outcome.Native
		if n := approval.GitHubPRNumber(native); n > 0 {
			out["native"], out["pr_number"] = native, n
			if link := approval.GitHubPRURL(native, p.Frozen.Origin); link != "" {
				out["pr_url"] = link
			}
		}
	}
	if p.Type == approval.HubSpotDraft && p.Outcome != nil && p.HubSpot != nil {
		out["type"] = string(p.Type)
		if code := p.Outcome.Error; code != "" {
			out["refusal"] = code
		}
		if p.Status == "executed" || p.Status == approval.HubSpotPartial {
			if draft := approval.HubSpotDraftID(p.Outcome.Native); draft != "" {
				out["native"], out["draft_id"], out["portal"] = p.Outcome.Native, draft, p.HubSpot.Portal
				out["draft_url"] = approval.HubSpotDraftURL(p.HubSpot.UIDomain, p.HubSpot.Portal, draft)
				if p.Outcome.Evidence != "" {
					out["reason"] = p.Outcome.Evidence
				}
			}
		}
	}
	return out
}

func (s *Server) wait(ctx context.Context, frames *stream, peer approval.PeerLabel, o approval.Object) (approval.Object, bool) {
	id, bad := requestID(o, "op", "id", "after", "timeout")
	if bad != nil {
		return bad, false
	}
	read, project := s.owned, proposalStatus
	if o["op"] == "action-status" {
		var last actionStatusRead
		read = func(id string, peer approval.PeerLabel) (approval.View, <-chan struct{}, error) {
			var change <-chan struct{}
			var err error
			last, change, err = s.readActionStatus(id, peer)
			return last.p, change, err
		}
		project = func(approval.View) approval.Object { return s.projectActionStatus(last) }
	}
	p, change, err := read(id, peer)
	if err != nil {
		return journalError(err), false
	}
	if o["op"] == "action-status" && len(o) == 2 {
		return project(p), false
	}
	after, ok := o["after"].(int64)
	if !ok || after < 0 {
		return invalid("/after"), false
	}
	seconds, ok := o["timeout"].(int64)
	if !ok || seconds < 1 || seconds > MaxWait {
		return invalid("/timeout"), false
	}
	if p.Version > after {
		return project(p), false
	}
	select {
	case s.waits <- struct{}{}:
		defer func() { <-s.waits }()
	default:
		return failure("busy"), false
	}
	duration := time.Duration(seconds) * time.Second
	deadline := time.Now().Add(duration)
	timer := time.NewTimer(duration)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, true
		case b, ok := <-frames.chunks:
			if !ok {
				return nil, true
			}
			if !frames.add(b) {
				return failure("frame_too_large"), true
			}
			continue // no queued operation can overtake the wait
		case <-change:
		case <-timer.C:
		}
		p, change, err = read(id, peer)
		if err != nil {
			return journalError(err), false
		}
		if p.Version > after || !time.Now().Before(deadline) {
			return project(p), false
		}
	}
}

// actionStatusRead is one proposal's lifecycle sampled with the window state, as action-status reports it.
type actionStatusRead struct {
	p       approval.View
	window  approval.ApprovalWindowStatus
	passkey bool
}

// readActionStatus applies the same ownership and supervised-type checks to every action-status form.
func (s *Server) readActionStatus(id string, peer approval.PeerLabel) (actionStatusRead, <-chan struct{}, error) {
	var r actionStatusRead
	var change <-chan struct{}
	var err error
	r.p, r.window, r.passkey, change, err = s.journal.ActionStatus(id, s.opts.Now())
	if err == nil && r.p.Peer.RunID != peer.RunID {
		err = approval.ErrNotFound
	}
	if err == nil && s.supervisedPrivateAction(peer, r.p.Type) {
		err = approval.Refusal{Code: "forbidden"}
	}
	return r, change, err
}

type actionStatusEntry struct {
	actionStatusRead
	err error
}

// readActionStatuses reads every entry of a batch from one journal sample, with the single-request checks.
func (s *Server) readActionStatuses(ids []string, peer approval.PeerLabel) ([]actionStatusEntry, <-chan struct{}) {
	sampled, window, change := s.journal.ActionStatuses(ids, s.opts.Now())
	out := make([]actionStatusEntry, len(ids))
	for i, e := range sampled {
		err := e.Err
		if err == nil && e.View.Peer.RunID != peer.RunID {
			err = approval.ErrNotFound
		}
		if err == nil && s.supervisedPrivateAction(peer, e.View.Type) {
			err = approval.Refusal{Code: "forbidden"}
		}
		out[i] = actionStatusEntry{actionStatusRead{p: e.View, window: window, passkey: e.Passkey}, err}
	}
	return out, change
}

func (s *Server) projectActionStatus(r actionStatusRead) approval.Object {
	out := actionStatus(r.p)
	out["approval_window"] = r.window
	if r.p.IndividuallyApprovable() {
		out["review_url"] = s.reviewURL(r.p.ID)
	}
	if r.passkey {
		out["waiting_on"] = "passkey"
		if r.p.WindowPreflightCode != "" {
			out["preflight_code"] = r.p.WindowPreflightCode
		}
	} else if w := r.p.CheckoutWait; w != nil {
		out["waiting_on"] = "checkout"
		// Name the holding run only to a caller that could already read it: the same owner.
		if w.HolderRunner != "" && w.HolderOwner == r.p.Peer.RunID {
			out["checkout_holder"] = w.HolderRunner
		}
	}
	return out
}

const (
	// MaxStatusBatch is the most proposals one action-status request can follow.
	MaxStatusBatch = 20
	// MaxStatusBatchWait caps a batch's timeout in seconds, below the single-proposal MaxWait.
	MaxStatusBatchWait = 40
)

// waitMany follows several proposals with one wait slot and one deadline. Each entry is what a single
// action-status request for that ID returns to this peer, including its error. An error never ends the wait.
func (s *Server) waitMany(ctx context.Context, frames *stream, peer approval.PeerLabel, o approval.Object) (approval.Object, bool) {
	if err := approval.CheckKeys(o, "", "op", "proposals", "timeout"); err != nil {
		return journalError(err), false
	}
	raw, ok := o["proposals"].([]any)
	if !ok || len(raw) == 0 || len(raw) > MaxStatusBatch {
		return invalid("/proposals"), false
	}
	ids, afters := make([]string, len(raw)), make([]int64, len(raw))
	for i, entry := range raw {
		path := "/proposals/" + strconv.Itoa(i)
		e, ok := entry.(approval.Object)
		if !ok {
			return invalid(path), false
		}
		if err := approval.CheckKeys(e, path, "id", "after"); err != nil {
			return journalError(err), false
		}
		id, _ := e["id"].(string)
		if !approval.ValidID(id, "apr") || slices.Contains(ids[:i], id) {
			return invalid(path + "/id"), false
		}
		after, ok := e["after"].(int64)
		if !ok || after < 0 {
			return invalid(path + "/after"), false
		}
		ids[i], afters[i] = id, after
	}
	var seconds int64
	if v, present := o["timeout"]; present {
		seconds, ok = v.(int64)
		if !ok || seconds < 1 || seconds > MaxStatusBatchWait {
			return invalid("/timeout"), false
		}
	}
	readAll := func() (approval.Object, <-chan struct{}, bool) {
		reads, change := s.readActionStatuses(ids, peer)
		entries := make([]approval.Object, len(ids))
		changed := false
		for i, r := range reads {
			if r.err != nil {
				entries[i] = journalError(r.err)
				continue
			}
			entries[i] = s.projectActionStatus(r.actionStatusRead)
			changed = changed || r.p.Version > afters[i]
		}
		return approval.Object{"proposals": entries}, change, changed
	}
	// One journal sample gives every entry and the change signal, so a change after it wakes the wait below.
	answer, change, changed := readAll()
	if changed || seconds == 0 {
		return answer, false
	}
	select {
	case s.waits <- struct{}{}:
		defer func() { <-s.waits }()
	default:
		return failure("busy"), false
	}
	duration := time.Duration(seconds) * time.Second
	deadline := time.Now().Add(duration)
	timer := time.NewTimer(duration)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, true
		case b, ok := <-frames.chunks:
			if !ok {
				return nil, true
			}
			if !frames.add(b) {
				return failure("frame_too_large"), true
			}
			continue // no queued operation can overtake the wait
		case <-change:
		case <-timer.C:
		}
		answer, change, changed = readAll()
		if changed || !time.Now().Before(deadline) {
			return answer, false
		}
	}
}
