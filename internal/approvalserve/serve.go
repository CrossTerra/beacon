// Package approvalserve connects the Go approval journal to the socket and the review pages.
package approvalserve

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
	"github.com/CrossTerra/beacon/internal/cutover"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/opencodeserver"
	"github.com/CrossTerra/beacon/internal/personal"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/supervisor"
)

type Options struct {
	StateDir             string
	AfterJournal         string // D16: a completed archive's journal id, never imported
	ArchiveSignal        *cutover.SignalActor
	Origin               approval.Origin
	CheckOrigin          bool // verify the CLI's origin again under the instance lock
	Now                  func() time.Time
	Notify               func(context.Context, string)
	NotifyApprovals      func(context.Context, string)
	Diagnostics          io.Writer         // fixed-code review diagnostics, never request content
	SentSource           review.SentSource // legacy collector history; paired instances use their bound location
	PersonalRestrictions personal.Store    // legacy collector binding; paired instances use the verified pairing
	// Only list types the live service has configured. Review-only fixtures opt out.
	RequireHandlers bool
	// ConnectRecords can replace the configured delivery connection in tests.
	ConnectRecords approval.ConnectRecords
	// The CLI supplies supervision for the collector and configured runs. Library tests may leave it nil.
	// ConnectJobs hands the supervisor to trusted service code, never to a request.
	Supervision *supervisor.Options
	ConnectJobs func(*supervisor.Supervisor) error
	// PairedCollectorJob selects only the canonical paired collector, after activation
	// and while the instance lock is held. Generic fixed jobs remain disallowed for pairs.
	PairedCollectorJob func() (*supervisor.FixedJob, error)
	// Test seam for ephemeral loopback listeners. The CLI uses both fixed D4 addresses.
	ListenReview func() ([]net.Listener, error)
	// ProviderTransport is a test seam. Production uses a guarded TLS transport, without proxy or redirects.
	ProviderTransport func([]string) http.RoundTripper
	BeaconBuild       approval.BeaconBuild
	CollectorPeer     *CollectorPeer
	// Test seams for fixture runs: the account runs get instead of the service user's, and the Beacon
	// executable the gate and beacon mcp run instead of this process's.
	RunAccount       *actionexec.RunAccount
	BeaconExecutable string
}

type diagnosticWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (d *diagnosticWriter) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.w.Write(p)
}

func Run(ctx context.Context, opts Options) (err error) {
	if ctx.Err() != nil {
		return nil
	}
	if opts.Origin.Host() == "" {
		return errors.New("no canonical review origin")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.ListenReview == nil {
		opts.ListenReview = review.ListenLoopback
	}
	if opts.Diagnostics != nil {
		opts.Diagnostics = &diagnosticWriter{w: opts.Diagnostics}
	}
	var sup *supervisor.Supervisor
	var supClosed bool
	closeReaper := func() error {
		if sup == nil || supClosed {
			return nil
		}
		supClosed = true
		return sup.Close()
	}
	var configured actionexec.Settings
	var providerConfig actionexec.ProviderConfig
	var pairedJobScheduled atomic.Bool
	startup := func(lock *approval.InstanceLock) (func() error, error) {
		if opts.CheckOrigin {
			origin, err := localstate.Load(opts.StateDir)
			if err != nil {
				return nil, err
			}
			if origin != opts.Origin {
				return nil, errors.New("review origin changed during startup; restart Beacon")
			}
		}
		var err error
		if opts.Supervision != nil {
			supervision := *opts.Supervision
			if opts.Diagnostics != nil {
				supervision.Diagnostics = opts.Diagnostics
			}
			sup, err = supervisor.Open(ctx, opts.StateDir, lock, supervision)
			if err != nil {
				return nil, err // Open already attempted reaper shutdown after any failed handshake.
			}
		}
		configured, providerConfig, err = actionexec.LoadRuntimeSettings(opts.StateDir)
		providerConfig.LogProblems(opts.Diagnostics)
		if err != nil {
			return closeReaper, err
		}
		if configured.Signal.Paired() && (opts.AfterJournal != "" || opts.ArchiveSignal != nil ||
			opts.Supervision != nil && len(opts.Supervision.Jobs) != 0) {
			return closeReaper, errors.New("paired Signal setup does not support a cutover or a separate supervised collector")
		}
		if err := configured.Signal.CheckActivation(opts.StateDir); err != nil {
			return closeReaper, err
		}
		return closeReaper, nil
	}
	j, err := approval.OpenJournalBeforeReplay(opts.StateDir, opts.Now(), opts.AfterJournal, startup)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeReaper(), j.Close()) }()
	if ctx.Err() != nil {
		return nil
	}
	j.SetWindowClock(opts.Now)
	if err := j.SetWindowStartsPerHour(configured.WindowHourlyLimit()); err != nil {
		return err
	}
	if err := j.SetWindowStartsPerMinute(configured.WindowMinuteLimit()); err != nil {
		return err
	}
	if err := j.SetWindowPreflightRetrySeconds(configured.WindowPreflightRetrySeconds()); err != nil {
		return err
	}
	j.SetSignalRecordActions(configured.SignalRecordActions)
	var runs *actionexec.RunHandler
	var workLoop *actionexec.WorkLoopHandler
	var runFailed <-chan error
	openCodeUnavailable := func(err error) bool {
		var reason error
		switch {
		case errors.Is(err, actionexec.ErrOpenCodeMissing):
			reason = actionexec.ErrOpenCodeMissing
		case errors.Is(err, actionexec.ErrOpenCodeUnsafe):
			reason = actionexec.ErrOpenCodeUnsafe
		default:
			return false
		}
		if opts.Diagnostics != nil {
			_, _ = io.WriteString(opts.Diagnostics, "Agent runs disabled: "+reason.Error()+". Run beacon doctor for OpenCode setup instructions.\n")
		}
		return true
	}
	runSettings, err := actionexec.LoadRunSettings(opts.StateDir)
	if err != nil {
		if !openCodeUnavailable(err) {
			return err
		}
		runSettings = nil
	}
	if sup != nil {
		if err := actionexec.RecoverRunFiles(opts.StateDir); err != nil {
			return err
		}
		if err := j.RecoverRuns(opts.Now(), actionexec.RecoverRunSession); err != nil {
			return err
		}
		if runSettings != nil {
			if opts.RunAccount != nil {
				runs, err = actionexec.NewRunHandlerFor(ctx, *runSettings, opts.StateDir, j, sup, opts.Now, *opts.RunAccount)
			} else {
				runs, err = actionexec.NewRunHandler(ctx, *runSettings, opts.StateDir, j, sup, opts.Now)
			}
			if err == nil {
				runFailed = runs.Failed()
				beacon := opts.BeaconExecutable
				if beacon == "" {
					beacon = beaconExecutable()
				}
				if beacon != "" {
					runs.UseBeaconConfig(opts.StateDir, beacon)
					workLoop = actionexec.NewWorkLoopHandler(runs, opts.StateDir, beacon, opts.Now)
				}
			} else if !openCodeUnavailable(err) {
				return err
			}
		}
		// Beacon's own resume proposals come before any socket peer can propose (DEC-89).
		if runs != nil {
			err = runs.ProposeResumes(opts.Now())
		} else {
			err = j.MarkResumesChecked(opts.Now())
		}
		if err != nil {
			return err
		}
	}
	if err := configured.Signal.CheckJournal(j.ID()); err != nil {
		return err
	}
	if old, next := opts.ArchiveSignal, configured.Signal; old != nil && next != nil &&
		(old.Actor != next.Actor || old.Origin != next.Origin || old.Person != next.Person) {
		return errors.New("use the same Signal approval-app actor and person as the Swift archive")
	}
	providers, err := actionexec.New(configured, opts.StateDir, opts.Now, opts.ProviderTransport)
	if err != nil {
		return err
	}
	providers.SetDiagnostics(opts.Diagnostics)
	var attribute func(int) (string, error)
	var reaperDone <-chan struct{}
	stopJobs := func() {
		// Mark the journal stopping before the reaper stops anything, so a failure the shutdown
		// causes is recorded as such whatever order the records arrive in.
		j.BeginShutdown()
		if runs != nil && ctx.Err() != nil {
			runs.BeginShutdown()
		}
		if sup != nil {
			sup.BeginShutdown()
		}
	}
	if sup != nil {
		attribute, reaperDone = sup.Attribute, sup.Done()
		stop := context.AfterFunc(ctx, stopJobs)
		defer stop()
	}
	// The parent requests shutdown. Mark the journal stopping before closing listeners or canceling work.
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	listeners, err := opts.ListenReview()
	if err != nil {
		return err
	}
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()
	desk := review.New(opts.Origin, j, opts.Now)
	defer desk.CloseChallenges()
	desk.SetDiagnostics(opts.Diagnostics)
	desk.SetState(opts.StateDir)
	if google := providers.GoogleActions(); google != nil {
		desk.SetGoogleActions(review.GoogleSettings{
			Account: google.Account(), CalendarScope: google.CalendarScope(), Disconnect: google.Disconnect,
			Connect: func(ctx context.Context, client keychain.Secret, consent func(bool, string) error) (review.GoogleGrant, error) {
				grant, err := google.Connect(ctx, client, consent)
				if err != nil {
					return nil, err
				}
				return grant, nil
			},
		})
	}
	sent := opts.SentSource
	restrictions := opts.PersonalRestrictions
	if dir := configured.Signal.PairedCollectorStatePath(opts.StateDir); dir != "" {
		sent = review.SentSource{Dir: dir, SignalURL: configured.Signal.Origin}
		restrictions = personal.Store{Dir: dir, Binding: personal.Binding{
			Origin: configured.Signal.Origin, Person: configured.Signal.Person, Handle: configured.Signal.Handle,
		}}
	}
	desk.SetSentSource(sent)
	desk.SetPersonalRestrictions(restrictions)
	var questions *questionPoller
	var playbook *playbookPoller
	var peer *signalPeer
	build := opts.BeaconBuild
	if build.Format == 0 {
		build = approval.NewBeaconBuild("dev", "")
	}
	if configured.Signal != nil {
		s := configured.Signal
		peer = newSignalPeer(build, func(ctx context.Context) (approval.SignalCapabilities, error) {
			return s.ReadCapabilities(ctx, opts.StateDir)
		}, func(entry approval.SignalPeerEntry) error {
			return approval.SaveSignalPeer(opts.StateDir, s.Origin, s.Person, entry)
		})
		peer.start(ctx, opts.StateDir, s.Origin, s.Person)
		policy := peer.policy()
		read := s.QuestionReader(opts.StateDir)
		questions = &questionPoller{read: func(ctx context.Context) ([]approval.OpenQuestion, error) { return read(policy.Context(ctx)) }, notify: opts.Notify, peer: peer,
			now: make(chan struct{}, 1)}
		if workLoop != nil {
			questions.ended = workLoop.QuestionEnded // the loop hears when its questions are answered (DEC-126)
		}
		desk.SetQuestions(questions.snapshot)
		send := s.QuestionSender(opts.StateDir)
		desk.SetQuestionAnswers(func(ctx context.Context, f approval.FrozenQuestionAnswer, credential []byte, at time.Time) approval.QuestionSendResult {
			return send(policy.Context(ctx), f, credential, at)
		}, questions.remove)
		desk.SetQuestionCapability(policy.Gate)
		playbook = &playbookPoller{peer: peer, diagnostics: opts.Diagnostics, connect: func(ctx context.Context, use func(*approval.SignalPlaybook) error) error {
			return s.WithPlaybook(ctx, opts.StateDir, use)
		}}
		desk.SetPlaybook(playbook.settings(work, opts.Now))
		desk.SetReleaseFYIs(playbook.releaseFYIs)
	} else if s := opts.CollectorPeer; s != nil {
		peer = newSignalPeer(build, s.Read, func(entry approval.SignalPeerEntry) error {
			return approval.SaveSignalPeer(opts.StateDir, s.Origin, s.Person, entry)
		})
		peer.start(ctx, opts.StateDir, s.Origin, s.Person)
	}
	mergeLabels := j.OpenMergeLabels()
	providers.TrackMergeClosures(j)
	desk.SetMergeLabels(mergeLabels)
	labeler := providers.NewMergeLabeler(j, mergeLabels)
	var dispatch *dispatcher
	var dispatchFailed <-chan error
	var controls review.Actions
	windowWake := make(chan struct{}, 1)
	wakeWindow := func() {
		select {
		case windowWake <- struct{}{}:
		default:
		}
	}
	var windowProposed func(string)
	handlers := providers.Handlers()
	if h := configured.Signal.RulesHandler(opts.StateDir, opts.Now, pairedJobScheduled.Load); h != nil {
		handlers[approval.Rules] = h
	}
	var runModels []string
	var runContinue bool
	var runWorktreeAllowed func(approval.Object) bool
	// Approve-all is offered only when a provider action or run could use it; permits never do.
	windowHandlers := len(handlers) != 0 || runs != nil
	if permits, err := actionexec.NewCommandPermitHandler(opts.Now); err == nil {
		handlers[approval.CommandPermit] = permits
	}
	if workLoop != nil {
		// Only Beacon proposes the work loop, from its page; the socket never takes the type.
		handlers[approval.WorkLoop] = workLoop
	}
	if runs != nil {
		handlers[approval.Run] = runs
		runModels = runSettings.Models
		runContinue = runSettings.Continue
		runWorktreeAllowed = runs.AllowsWorktree
	}
	// Startup's pairing evidence. Unreadable or conflicting legacy credentials do not stop the
	// service; they leave Signal neither paired nor unpaired.
	var pairedSignal, unpairedSignal *actsocket.PairedSignal
	var playbookPaired bool
	if s := configured.Signal; s != nil {
		evidence := &actsocket.PairedSignal{Origin: s.Origin, Handle: s.Handle}
		if s.Paired() {
			pairedSignal = evidence // CheckActivation and CheckJournal already passed.
		} else if paired, err := s.CheckLegacyPairing(ctx, opts.StateDir); err == nil {
			if paired {
				pairedSignal = evidence
			} else {
				unpairedSignal = evidence
			}
		}
		// A v1 preparation has no assistant. A paired administrator-made install
		// has one in the vault instead of a preparation; startup checked both slots.
		playbookPaired = pairedSignal != nil && (!s.Paired() || s.AssistantActor() != "")
	}
	// Review loops need agent runs, supervision for their Git, the GitHub action provider and the
	// released playbook of a verified pairing for their limits texts.
	var loops *actionexec.ReviewLoopHandler
	if runs != nil && sup != nil && playbook != nil && playbookPaired {
		if h, err := actionexec.NewReviewLoopHandler(runs, providers, playbook.releasedRoutine, opts.Now); err == nil {
			h.EnableEngine(j, sup, opts.StateDir)
			handlers[approval.ReviewLoop] = h
			loops = h
		}
	}
	if len(handlers) != 0 || len(providers.Targets()) != 0 {
		dispatch = newDispatcher(work, j, opts.Now, handlers)
		dispatch.logPreflight = desk.LogPreflight
		dispatch.windowState = func() (approval.WindowGuard, error) { return dispatch.watchWindowFiles(opts.StateDir) }
		dispatchFailed = dispatch.failed
		controls = dispatch.controls(providers)
		windowProposed = func(string) { wakeWindow() }
		if runs != nil {
			controls.CanStopRun, controls.StopRun = runs.CanStop, runs.Stop
			if workLoop != nil {
				controls.WorkLoop = func() review.WorkLoopView { return workLoopView(workLoop.Status()) }
				controls.StartWorkLoop = func() (string, error) {
					p, err := workLoop.Propose(j)
					return p.ID, err
				}
				controls.StopWorkLoop = workLoop.Stop
				controls.RecordWorkLoopMessage = j.RecordWorkLoopMessage
				controls.SendWorkLoopMessage = func(session, text, delivery string) error {
					err := workLoop.Send(session, text, opencodeserver.Delivery(delivery))
					_ = j.RecordWorkLoopMessageResult(err == nil, opts.Now())
					return err
				}
			}
			controls.RunModels = runModels
			for _, c := range runSettings.Checkouts {
				controls.Checkouts = append(controls.Checkouts, review.Checkout{Name: c.Name, Path: c.Path})
			}
		}
	}
	connectRecords := opts.ConnectRecords
	if connectRecords == nil && configured.Signal != nil {
		connectRecords = configured.Signal.RecordConnection(opts.StateDir)
		connectRecords = approval.WithRecordCapabilities(connectRecords, peer.policy())
	}
	var worker *approval.DeliveryWorker
	var resumeDelivery func()
	if connectRecords != nil {
		worker = approval.NewDeliveryWorker(j, connectRecords)
		resumeDelivery = worker.Resume
	}
	enabled := []approval.Action{approval.Merge, approval.Post, approval.Run}
	if handlers[approval.Rules] != nil {
		enabled = append(enabled, approval.Rules)
	}
	if handlers[approval.GmailSend] != nil {
		enabled = append(enabled, approval.GmailSend)
	}
	if handlers[approval.HubSpotDraft] != nil {
		enabled = append(enabled, approval.HubSpotDraft)
	}
	if handlers[approval.PRCreate] != nil && providers.PRCreateIntake() != nil {
		enabled = append(enabled, approval.PRCreate)
	}
	if loops != nil {
		enabled = append(enabled, approval.ReviewLoop)
	}
	if handlers[approval.CommandPermit] != nil {
		enabled = append(enabled, approval.CommandPermit)
	}
	if opts.RequireHandlers {
		types := enabled[:0]
		if opts.ArchiveSignal == nil || configured.Signal != nil {
			for _, kind := range enabled {
				if handlers[kind] != nil {
					types = append(types, kind)
				}
			}
		}
		enabled = types
	}
	commands := commandgate.NewStore(opts.StateDir, opts.Now)
	proposed := func(kind approval.Action) {
		if kind == approval.Merge && labeler != nil {
			labeler.Wake()
		}
		if kind == approval.CommandPermit {
			wakeWindow() // approve-all may allow it (DEC-124)
		}
	}
	questionAsked := func(run, id string) {
		if questions != nil {
			questions.checkNow() // show it in Beacon without waiting for the next poll
		}
		if workLoop != nil {
			workLoop.QuestionAsked(run, id)
		}
	}
	socketOpts := actsocket.Options{Origin: opts.Origin, QuestionAsked: questionAsked,
		Enabled: enabled, Now: opts.Now, RunModels: runModels, Proposed: proposed, ResumeDelivery: resumeDelivery, WindowProposed: windowProposed,
		RunContinue: runContinue, RunWorktreeAllowed: runWorktreeAllowed,
		Attribute: attribute, IssueOpen: desk.IssueOpen, SignOutAll: desk.SignOutAll,
		PlaceSlack: providers.SlackIntake(), PlaceGmail: providers.GmailIntake(), PlaceHubSpot: providers.HubSpotIntake(), CheckPRCreate: providers.PRCreateIntake(),
		PRStatus: providers.PRStatus(), LogPreflight: desk.LogIntake,
		CheckCommand: commands.Check}
	if loops != nil {
		socketOpts.CheckReviewLoop = loops.CheckIntake
	}
	if peer != nil {
		var pinnedOrigin, pinnedPerson string
		if s := configured.Signal; s != nil {
			pinnedOrigin, pinnedPerson = s.Origin, s.Person
		} else {
			pinnedOrigin, pinnedPerson = opts.CollectorPeer.Origin, opts.CollectorPeer.Person
		}
		policy := peer.policy()
		socketOpts.SignalPeer404 = func(origin, person, feature string) {
			if origin != pinnedOrigin || person != pinnedPerson {
				return
			}
			switch feature {
			case "assistant_proxy", "collector_leases", "restriction_review", "collect_events":
				policy.Observe404(feature)
			}
		}
	}
	if s := configured.Signal; s != nil {
		if playbook != nil {
			socketOpts.PlaybookInbox = playbook.inbox
			socketOpts.PlaybookCapability = playbook.missing
		}
		socketOpts.PairedSignal, socketOpts.UnpairedSignal = pairedSignal, unpairedSignal
		if playbookPaired {
			socketOpts.PlaybookSessionMatches = func(origin, person string) bool {
				return origin == s.Origin && person == s.Person
			}
		}
	}
	if policy, ok := handlers[approval.Rules].(actionexec.RulesPolicy); ok {
		socketOpts.ShowRules, socketOpts.PrepareRules = policy.Show, policy.PrepareProposal
	}
	socket, err := actsocket.Listen(opts.StateDir, j, socketOpts)
	if err != nil {
		return err
	}
	defer socket.Close()
	if !windowHandlers && loops == nil {
		controls.ApproveWindow = nil
	} else if !socket.WindowsAvailable() {
		controls.ApproveWindow = nil
		controls.WindowUnavailable = socket.WindowUnavailableMessage()
	} else if dispatch != nil {
		controls.RetryWindow = func(id string) {
			j.RetryWindowDispatch(id, opts.Now())
			wakeWindow()
		}
	}
	controls.ProviderStatus = func() string {
		if current := actionexec.ReadProviderConfig(actionexec.ProviderConfigPath(opts.StateDir)); current.ChangedFrom(providerConfig) {
			return providerConfig.Status + " at startup; changed since the service started"
		}
		return providerConfig.Status
	}
	controls.SaveCommandRule, controls.RemoveCommandRule = commands.Add, commands.Remove
	controls.CommandRules = func() ([]commandgate.Rule, map[string]int, error) {
		rules, err := commands.Rules()
		return rules, commands.Uses(), err
	}
	desk.SetActions(controls)
	if providerConfig.MarkLoaded(opts.StateDir) == nil {
		defer actionexec.ClearProviderLoadReceipt(opts.StateDir)
	}
	if sup != nil {
		if !configured.Signal.Paired() {
			if err := sup.StartFixed(opts.Supervision.Jobs); err != nil {
				return err
			}
		}
		if opts.ConnectJobs != nil {
			if err := opts.ConnectJobs(sup); err != nil {
				return err
			}
		}
	}

	httpd := desk.Server()
	httpd.BaseContext = func(net.Listener) context.Context { return work }
	var tasks sync.WaitGroup
	// Each task can report an exit before we drain the channel at shutdown.
	exits := make(chan error, len(listeners)+12)
	start := func(f func() error) {
		tasks.Add(1)
		go func() { defer tasks.Done(); exits <- f() }()
	}
	for _, l := range listeners {
		start(func() error {
			if err := httpd.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
	}
	start(func() error { return socket.Serve(work) })
	start(func() error { return expire(work, j, opts.Now, desk.ExpireChallenges) })
	if configured.Signal.Paired() {
		tasks.Add(1)
		go func() {
			defer tasks.Done()
			ready, err := preparePairedCollector(work, configured.Signal, opts, sup)
			if err != nil {
				exits <- err
			} else if ready {
				pairedJobScheduled.Store(true)
			}
		}()
	}
	if labeler != nil {
		start(func() error { labeler.Run(work); return nil })
	}
	if questions != nil {
		start(func() error { return questions.run(work) })
	}
	if peer != nil {
		start(func() error { return peer.run(work) })
	}
	if playbook != nil {
		start(func() error { return playbook.run(work) })
	}
	notices, stopNotices := context.WithCancel(work)
	defer stopNotices()
	if opts.NotifyApprovals != nil && configured.ApprovalNoticesEnabled() {
		start(func() error {
			return noticeLoop(notices, opts.NotifyApprovals, j, opts.Now, configured.WindowEndingNotice)
		})
	}
	if dispatch != nil {
		start(dispatch.recover)
		if runs != nil {
			start(func() error { return dispatch.queueLoop(runs.Released(), wakeWindow) })
		}
		if socket.WindowsAvailable() {
			start(func() error { return dispatch.windowLoop(windowWake) })
		}
	}
	if worker != nil {
		start(func() error {
			err := worker.Run(work)
			if errors.Is(err, context.Canceled) && work.Err() != nil {
				return nil
			}
			return err
		})
	}
	select {
	case <-ctx.Done():
	case <-reaperDone:
		if ctx.Err() == nil {
			err = supervisor.ErrReaper
		}
	case err = <-dispatchFailed:
	case err = <-runFailed:
	case err = <-exits:
		if err == nil {
			err = errors.New("review service stopped unexpectedly")
		}
	}

	stopNotices()
	stopJobs()
	desk.CloseChallenges()
	err = errors.Join(err, j.Shutdown(opts.Now()))
	cancel()
	err = errors.Join(err, socket.Close())
	deadline, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if httpErr := httpd.Shutdown(deadline); httpErr != nil {
		err = errors.Join(err, httpErr, httpd.Close())
	}
	if dispatch != nil {
		err = errors.Join(err, dispatch.wait())
	}
	if loops != nil {
		loops.Wait() // each loop's advance ends with the cancelled work context
	}
	if runs != nil {
		err = errors.Join(err, closeReaper(), runs.Join())
	}
	tasks.Wait()
	close(exits)
	for e := range exits {
		err = errors.Join(err, e)
	}
	return err
}

const collectorSetupWait = 60 * time.Second

func preparePairedCollector(ctx context.Context, settings *actionexec.SignalSettings, opts Options, sup *supervisor.Supervisor) (bool, error) {
	wait, cancel := context.WithTimeout(ctx, collectorSetupWait)
	ready, cleanupFailed, err := settings.RecoverCollector(wait, opts.StateDir)
	cancel()
	if ctx.Err() != nil {
		return false, nil
	}
	if cleanupFailed && opts.Diagnostics != nil {
		_, _ = io.WriteString(opts.Diagnostics, "paired_collector_cleanup_failed\n")
	}
	if err != nil {
		message := "its configuration could not be verified"
		if errors.Is(err, localstate.ErrPairedRulesChanged) {
			message = localstate.ErrPairedRulesChanged.Error()
		} else if errors.Is(err, localstate.ErrPairedRulesPending) {
			message = localstate.ErrPairedRulesPending.Error()
		} else if errors.Is(err, context.DeadlineExceeded) {
			message = "collector setup did not finish in time"
		}
		logSkippedCollector(opts.Diagnostics, message)
		return false, nil
	}
	if !ready || sup == nil || opts.PairedCollectorJob == nil {
		return false, nil
	}
	job, err := opts.PairedCollectorJob()
	if err != nil {
		logSkippedCollector(opts.Diagnostics, "its job could not be prepared")
		return false, nil
	}
	if job == nil || ctx.Err() != nil || !sup.Ready() {
		return false, nil
	}
	if err := sup.StartFixed([]supervisor.FixedJob{*job}); err != nil {
		if ctx.Err() != nil || !sup.Ready() {
			return false, nil // normal shutdown or the main loop will observe the reaper's exit
		}
		if errors.Is(err, supervisor.ErrTimeout) {
			if opts.Diagnostics != nil {
				_, _ = io.WriteString(opts.Diagnostics, "paired_collector_start_unconfirmed\n")
			}
			return false, nil // no replay: the reaper may still start the job
		}
		return false, err
	}
	return true, nil
}

func logSkippedCollector(w io.Writer, message string) {
	if w != nil {
		_, _ = io.WriteString(w, "Beacon skipped the paired collector: "+message+". Beacon is continuing without the collector.\n")
	}
}

func expire(ctx context.Context, j *approval.Journal, now func() time.Time, cleanups ...func(time.Time)) error {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			at := now()
			for _, cleanup := range cleanups {
				cleanup(at)
			}
			if err := j.Expire(at); err != nil {
				return err
			}
		}
	}
}
