// Package approval implements Beacon's local journal and Signal's approval record contract.
package approval

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// liveJournals lets a passkey check record a reset while this process already holds the journal.
var liveJournals sync.Map

var (
	ErrNotFound   = errors.New("proposal not found")
	ErrTransition = errors.New("proposal is not in the required state")
	ErrStale      = errors.New("frozen proposal no longer matches")
	ErrStopping   = errors.New("approval journal is shutting down")
	ErrJournalAge = errors.New("journal must sort after the archived journal")
	ErrJournalIO  = errors.New("approval journal write was not confirmed; restart to recover")
	// ErrJournalUnhealthy means the journal had already failed before this call. A write that fails
	// while appending is ErrJournalIO, not this error.
	ErrJournalUnhealthy = errors.New("approval journal is already unhealthy")
)

const startWindow = 10 * time.Minute

// frame is the v1 disk schema. An action entry commits its sequence and replay nonce in the same frame.
// Its proposal/transition is the record recipe; the outbox later commits the wire bytes before sending.
type frame struct {
	Kind           string         `json:"kind"`
	ID             string         `json:"id,omitempty"`
	Seq            int64          `json:"seq,omitempty"`
	At             int64          `json:"at,omitempty"` // Unix milliseconds
	Nonce          string         `json:"nonce,omitempty"`
	Proposal       *Proposal      `json:"proposal,omitempty"`
	Frozen         *Frozen        `json:"frozen,omitempty"`
	Result         *Result        `json:"result,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Note           string         `json:"note,omitempty"`
	Bytes          []byte         `json:"bytes,omitempty"`
	Ambiguous      bool           `json:"ambiguous,omitempty"`
	CredentialID   []byte         `json:"credential_id,omitempty"`
	BatchChallenge []byte         `json:"batch_challenge,omitempty"`
	Batch          []string       `json:"batch,omitempty"`
	VaultHash      []byte         `json:"vault_hash,omitempty"`
	SlackOperation string         `json:"slack_operation,omitempty"`
	GmailDispatch  *GmailDispatch `json:"gmail_dispatch,omitempty"`
	HubSpotPatch   *HubSpotPatch  `json:"hubspot_patch,omitempty"`
	Gates          *MergeGates    `json:"gate_reasons,omitempty"`
	Runner         *RunnerEvent   `json:"runner,omitempty"`
	PGID           int            `json:"pgid,omitempty"` // local launch permit; never used to signal on replay
	RunCommitment  []byte         `json:"run_commitment,omitempty"`
	Window         *windowOpening `json:"window,omitempty"`
	WindowSeq      int64          `json:"window_seq,omitempty"`
	WindowPart     bool           `json:"window_part,omitempty"`
	StartNonce     string         `json:"start_nonce,omitempty"`
	LimitBoot      string         `json:"limit_boot,omitempty"`
	LimitUptime    time.Duration  `json:"limit_uptime,omitempty"`
	Stop           *deliveryStop  `json:"stop,omitempty"`       // how a delivery stop was observed
	Loop           *loopFrame     `json:"loop,omitempty"`       // a review loop's step, end or local engine fact
	LoopGrant      int64          `json:"loop_grant,omitempty"` // a loop child's approval: the loop grant it was made under
	// ClickWindow marks a command permit allowed by a click under this approve-all window (DEC-112),
	// or, with WindowAuto, allowed by the window itself, with no click (DEC-124).
	ClickWindow int64 `json:"click_window,omitempty"`
	WindowAuto  bool  `json:"window_auto,omitempty"`
	// Interrupted marks a loop run's failure recorded after the service began shutting down: the
	// shutdown caused it, and replay keeps that classification.
	Interrupted bool `json:"interrupted,omitempty"`
}

// View is a detached snapshot of a proposal and any previously committed approval.
type View struct {
	Proposal
	Timeline             []IncomingStep `json:"-"` // display-only history, reconstructed from the journal
	Frozen               *Frozen
	StartedAt, UnknownAt time.Time
	Outcome              *Result
	GateReasons          MergeGates    `json:"-"`
	MergeReason          string        `json:"-"`
	RulesWaitingForLock  bool          `json:"-"` // durable evidence that a rules write was never attempted
	SlackOperation       string        `json:"-"` // durability marker, never part of a wire record
	GmailDispatch        GmailDispatch `json:"-"`
	GmailDispatchAt      time.Time     `json:"-"`
	HubSpotCloneAt       time.Time     `json:"-"`
	HubSpotPatch         HubSpotPatch  `json:"-"`
	RunnerState          RunnerKind
	RunOutcome           RunnerEvent
	RunPGID              int `json:"-"` // set only after registering the gated group
	asserted             bool
	WindowSequence       int64  `json:"-"`
	WindowPreflightCode  string `json:"-"` // last standing refusal; display only
	TransitionReason     string `json:"-"` // the fixed reason of the latest transition, such as a refusal code
	// CheckoutWait is set while a run is queued for its checkout. Local display and status only.
	CheckoutWait     *CheckoutWait `json:"-"`
	queuedRunExpired bool
	// A review loop's engine state and its children, local only (never a record field).
	LoopState    *LoopState        `json:"-"`
	LoopChildren []LoopChildStatus `json:"-"`
	LoopGrant    int64             `json:"-"` // a loop child: the loop grant it was approved under
	// DeclineNote is the person's note on a declined command permit, returned to the gate (DEC-112).
	DeclineNote string `json:"-"`
	// ClickWindow is the approve-all window a permit was allowed under by a click, for display.
	ClickWindow int64 `json:"-"`
	// WindowAuto marks a permit the open approve-all window allowed without a click (DEC-124).
	WindowAuto bool `json:"-"`
}

type proposalState struct {
	View
	order           int
	approvedAt      time.Time
	dispatched      bool // process-local; replay never dispatches a started action
	runCommitment   []byte
	runPermitAt     time.Time
	runLaunchedAt   time.Time
	runAt           time.Time
	runSeq          int64
	runEndIndex     int            // frame index of the recorded finish or failure, for the restart resume check
	incomingSteps   []IncomingStep // display-only action transitions, excluding runner events
	incomingSeq     int64
	incomingDraft   incomingDraft
	proposedSeq     int64
	windowNotReady  string
	windowRetry     windowPreflightRetry
	gmailReserved   bool
	hubSpotReserved bool
	loopGrant       int64  // a loop child: the loop grant (its frozen version) it was approved under
	failedStopping  bool   // a loop run that failed while the service was shutting down (process-local)
	runQueued       bool   // an approved run waiting for its checkout (a local run_queued frame)
	checkoutHolder  string // display only: the proposal last seen holding a queued run's checkout
}

// Journal owns the service's instance lock. It never dispatches an action. A failed append/sync poisons the
// instance: durability is then unknown and nothing may act on its in-memory view until replay.
type Journal struct {
	mu                      sync.Mutex
	dir                     string
	file                    *os.File
	lock                    *InstanceLock
	id                      string
	states                  map[string]*proposalState
	runsByID                map[string]*proposalState
	workLoopJobs            map[string]string // the work loop's supervisor job ID to its proposal ID (DEC-121)
	resumed                 map[string]bool   // runner IDs Beacon has already proposed to resume
	resumeChecked           int               // frame index of the latest resume check at startup
	active                  map[string]*proposalState
	order                   []*proposalState
	changed                 chan struct{}
	custody                 map[string]waitCustody // ended with the wait, under mu
	queue                   []*frame
	signalRecordActions     []Action // opt-ins for new proposals; replay uses each committed routing decision
	delivery                deliveryHead
	lastSeq                 int64
	delivered               int64
	draining                sync.Mutex
	stopping                bool
	stopRequested           atomic.Bool // BeginShutdown's mark, published without the lock
	failed                  bool
	frameIndex              int // committed disk frames after the header, including batch markers
	passkeys                passkeyScan
	window                  *approvalWindow
	windowEvents            []WindowEvent
	untrackedCoalitionBoots map[string]bool
	coalitionBootUnknown    bool
	runStarts               runStartHistory
	unknownBootRunStarts    runStartHistory
	windowLimits            windowLimits
	windowPermits           []time.Time // when approve-all allowed each permit, for its own limits (DEC-124)
	windowRetryLimit        time.Duration
	gmailReservations       []int64
	hubSpotReservations     []int64
	activeLoops             int                           // owner limit on review loops that are running or need reapproval
	steadyNow               func() time.Time              // steady clock for rolling dispatch limits
	windowNow               func() time.Time              // live service clock, sampled under mu
	windowClockSample       func() (time.Time, time.Time) // test seam for wall corrections
	hooks                   journalHooks
}

type journalHooks struct {
	newID func(string, time.Time) (string, error)
	nonce func() string
	sync  func(*os.File) error
}

// OpenJournal creates or replays journal.log. When after is given (an archived Swift journal id), refuse
// to create or open an id that does not sort strictly after it. Do not import or modify the archive.
func OpenJournal(dir string, at time.Time, after string) (*Journal, error) {
	return openJournal(dir, at, after, journalHooks{newID, nonce, syncJournal})
}

// JournalStartup runs under the instance lock. If startup or replay fails, onFailure runs
// before the lock is closed, even when startup also returned an error. A starter of a reaper
// must supply its shutdown function so failure can wait for the reaper before unlocking.
type JournalStartup func(*InstanceLock) (onFailure func() error, err error)

// OpenJournalBeforeReplay runs startup while holding instance.lock, before reading or creating the journal.
func OpenJournalBeforeReplay(dir string, at time.Time, after string, startup JournalStartup) (*Journal, error) {
	return OpenJournalBeforeReplayWaiting(dir, func() time.Time { return at }, after, startup, nil)
}

// OpenJournalBeforeReplayWaiting optionally waits for instance.lock, then runs startup and samples now for replay.
func OpenJournalBeforeReplayWaiting(dir string, now func() time.Time, after string, startup JournalStartup, wait InstanceWait) (*Journal, error) {
	return openJournalWithStartup(dir, now, after, journalHooks{newID, nonce, syncJournal}, startup, wait)
}

func openJournal(dir string, at time.Time, after string, hooks journalHooks) (*Journal, error) {
	return openJournalWithStartup(dir, func() time.Time { return at }, after, hooks, nil, nil)
}

func openJournalWithStartup(dir string, now func() time.Time, after string, hooks journalHooks, startup JournalStartup, wait InstanceWait) (*Journal, error) {
	if after != "" && !ValidID(after, "jrn") {
		return nil, ErrJournalAge
	}
	if err := PrivateDir(dir); err != nil {
		return nil, err
	}
	lock, err := LockInstanceWaiting(dir, wait)
	if err != nil {
		return nil, err
	}
	j := &Journal{dir: filepath.Clean(dir), lock: lock, states: make(map[string]*proposalState), active: make(map[string]*proposalState),
		runsByID: make(map[string]*proposalState), workLoopJobs: make(map[string]string), resumed: make(map[string]bool), changed: make(chan struct{}), hooks: hooks, steadyNow: time.Now,
		activeLoops:      DefaultActiveLoops,
		windowLimits:     windowLimits{perMinute: DefaultWindowStartsPerMinute, perHour: DefaultWindowStartsPerHour},
		windowRetryLimit: DefaultWindowPreflightRetrySeconds * time.Second}
	var onFailure func() error
	if startup != nil {
		onFailure, err = startup(lock)
	}
	if err == nil {
		err = j.load(filepath.Join(dir, journalName), now(), after)
	}
	if err != nil {
		var cleanupErr error
		if onFailure != nil {
			cleanupErr = onFailure()
		}
		if closeErr := errors.Join(cleanupErr, j.Close()); closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		return nil, err
	}
	liveJournals.Store(j.dir, j)
	return j, nil
}

func (j *Journal) load(path string, at time.Time, after string) error {
	f, err := OpenPrivate(path, os.O_RDWR|os.O_APPEND)
	if errors.Is(err, os.ErrNotExist) {
		id, err := j.hooks.newID("jrn", at)
		if err != nil || !ValidID(id, "jrn") || id <= after {
			return ErrJournalAge
		}
		if err := createJournal(path, id, j.hooks.sync); err != nil {
			return err
		}
		return j.load(path, at, after)
	}
	if err != nil {
		return err
	}
	j.file = f
	r := bufio.NewReader(f)
	h, offset, err := readFrame(r)
	if err != nil || h.Kind != "journal" || !ValidID(h.ID, "jrn") {
		return ErrCorrupt
	}
	j.id = h.ID
	if j.id <= after {
		return ErrJournalAge
	}
	var batch []frame
	batchAt := offset
	for {
		e, size, err := readFrame(r)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			// A torn final frame, or approved frames with no commit marker, is not a decision.
			cut := offset
			if len(batch) > 0 {
				cut = batchAt
			}
			if err == io.ErrUnexpectedEOF || len(batch) > 0 {
				if err := f.Truncate(cut); err != nil {
					return err
				}
				if err := j.hooks.sync(f); err != nil {
					return err
				}
			}
			break
		}
		if err != nil {
			return ErrCorrupt
		}
		if e.WindowPart {
			if len(batch) >= maxWindowParts || len(batch) > 0 && !batch[0].WindowPart {
				return ErrCorrupt
			}
			batch = append(batch, e)
			offset += size
			continue
		}
		if e.Kind == "window_commit" {
			if !j.foldWindowBatch(batch, e) {
				return ErrCorrupt
			}
			batch = nil
			offset += size
			batchAt = offset
			continue
		}
		if e.Kind == "approved" && len(e.BatchChallenge) > 0 {
			s := j.states[e.ID]
			if len(batch) >= 10 || len(batch) > 0 && batch[0].WindowPart || s == nil || s.Type != Merge && s.Type != Post && s.Type != CommandPermit && !s.BeaconResume ||
				s.LoopRun != "" || s.Loop != "" {
				return ErrCorrupt
			}
			// Command permits share a batch only with each other (DEC-112).
			if len(batch) > 0 && (j.states[batch[0].ID].Type == CommandPermit) != (s.Type == CommandPermit) {
				return ErrCorrupt
			}
			if len(batch) == 0 {
				batchAt = offset
			}
			batch = append(batch, e)
			offset += size
			continue
		}
		if e.Kind == "approved_commit" {
			if !batchCommitted(batch, e) {
				return ErrCorrupt
			}
			for _, part := range batch {
				if !j.fold(part) {
					return ErrCorrupt
				}
			}
			j.frameIndex++ // approved_commit is not an action
			batch = nil
			offset += size
			batchAt = offset
			continue
		}
		if len(batch) > 0 {
			return ErrCorrupt
		}
		if !j.fold(e) {
			return ErrCorrupt
		}
		offset += size
		batchAt = offset
	}
	// An unacknowledged attempt may have reached Signal before the process died.
	if j.delivery.inFlight {
		j.delivery.ambiguous = true
	}
	// A replayed opening has no live clock or custody to sweep. End it as a restart.
	if err := j.endWindows(WindowRestart, at); err != nil {
		return err
	}
	for _, s := range j.order {
		switch s.Status {
		case "waiting":
			if err := j.lapseMerge(s, at); err != nil {
				return err
			}
		case "approved":
			if err := j.transition(s.ID, "expired", "restart_before_start", at); err != nil {
				return err
			}
		case LoopRunning:
			if err := j.lapseLoop(s, at); err != nil {
				return err
			}
		case "started":
			// A permit's handler writes nothing outside Beacon; after a restart it simply did not finish.
			if s.Type == GmailSend && s.GmailDispatch.HistoryID == "" || s.Type == HubSpotDraft && s.HubSpotCloneAt.IsZero() || s.Type.PresenceApproved() {
				r := Result{ConfirmedBy: "pre_dispatch", Error: GmailRestartBeforeDispatch}
				if err := j.FailUnclaimed(s.ID, r, at); err != nil {
					return err
				}
				continue
			}
			if err := j.transition(s.ID, "outcome_unknown", "app_restarted", at); err != nil {
				return err
			}
		}
	}
	return j.sweep(at)
}

func (j *Journal) ID() string { return j.id }

// SetSignalRecordActions sets the owner-configured record opt-ins for future proposals.
// A proposal's complete lifecycle has one routing decision so replay cannot rewrite the outbox.
func (j *Journal) SetSignalRecordActions(actions []Action) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.signalRecordActions = slices.Clone(actions)
}

func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.lock == nil {
		return nil
	}
	liveJournals.Delete(j.dir)
	j.clearWindows()
	err := error(nil)
	if j.file != nil {
		err = j.file.Close()
		j.file = nil
	}
	err = errors.Join(err, CloseInstance(j.dir, j.lock))
	j.lock = nil
	j.notify()
	return err
}

func (j *Journal) notify() {
	j.endCustody()
	close(j.changed)
	j.changed = make(chan struct{})
}

// Changes is closed after a durable action entry, not after a delivery cursor change.
func (j *Journal) Changes() <-chan struct{} {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.changed
}

func (j *Journal) healthy() bool { return j.file != nil && !j.failed }

func (j *Journal) commit(e frame) error {
	if !j.healthy() {
		return ErrJournalIO
	}
	if appendFrame(j.file, e) != nil || j.hooks.sync(j.file) != nil || !j.fold(e) {
		j.failed = true
		j.clearWindows()
		j.notify()
		return ErrJournalIO
	}
	return nil
}

func (j *Journal) action(e frame, at time.Time) error {
	e.Seq, e.Nonce, e.At = j.lastSeq+1, j.hooks.nonce(), at.UnixMilli()
	if s := j.states[e.ID]; j.isStopping() && interruptibleFailure(s, e) {
		e.Interrupted = true // persisted with the failure, so replay keeps it
	}
	if err := j.commit(e); err != nil {
		return err
	}
	j.notify()
	return nil
}

// interruptibleFailure reports whether e records a failure of a loop's run: the only frame that
// carries Interrupted.
func interruptibleFailure(s *proposalState, e frame) bool {
	return s != nil && s.Type == Run && s.Loop != "" && (e.Kind == "failed" || e.Kind == string(RunnerFailed))
}

func (j *Journal) transition(id, kind, reason string, at time.Time) error {
	return j.action(frame{Kind: kind, ID: id, Reason: reason}, at)
}

// RecordLocal writes a local audit marker without allocating a record sequence. It takes no credential or payload.
func (j *Journal) RecordLocal(kind string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !localKind(kind) || kind == "passkey_added" {
		return Invalid("/kind")
	}
	var reason WindowEnd
	switch kind {
	case "settings_changed":
		reason = WindowSettingsChanged
	case "passkeys_reset", "passkey_removed":
		reason = WindowPasskeyReset
	case "origin_changed":
		reason = WindowPairingChanged
	}
	if reason != "" {
		if err := j.sweepWindows(at); err != nil {
			return err
		}
		if err := j.endWindows(reason, at); err != nil {
			return err
		}
	}
	return j.commit(frame{Kind: kind, At: at.UnixMilli()})
}

// RecordQuestionAnswer marks a verified attempt, not delivery. There is no
// question ID, credential, digest or content to replay or project to Signal.
func (j *Journal) RecordQuestionAnswer(at time.Time) error {
	return j.recordPresenceAttempt("question_answer_asserted", at)
}

// RecordPlaybookConfirmation marks a verified attempt without storing the
// selection, claim, or any data for replay or ordered delivery.
func (j *Journal) RecordPlaybookConfirmation(at time.Time) error {
	return j.recordPresenceAttempt("playbook_confirm_asserted", at)
}

func decisionAssertionKind(kind string) bool {
	return kind == PlaybookDecline || kind == PlaybookWithdraw
}

// RecordDecisionAssertion stores only the local kind and verification time.
func (j *Journal) RecordDecisionAssertion(kind string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !decisionAssertionKind(kind) || !j.healthy() || j.isStopping() || !j.passkeys.active() {
		return ErrTransition
	}
	return j.commit(frame{Kind: "decision_asserted", At: at.UnixMilli(), Note: kind})
}

func (j *Journal) recordPresenceAttempt(kind string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() || !j.passkeys.active() {
		return ErrTransition
	}
	return j.commit(frame{Kind: kind, At: at.UnixMilli()})
}

// EnrollPasskey keeps the eligibility check, exclusive publication, and hash commit
// under the live journal lock. Only the bytes handed to publish can establish
// enrollment. publish undoes partial writes; rollback is for journal IO failure.
func EnrollPasskey(dir string, resetIndex int, at time.Time, sealed []byte, publish func([]byte) error, rollback func() error) error {
	v, ok := liveJournals.Load(filepath.Clean(dir))
	if !ok {
		return ErrLocked
	}
	j := v.(*Journal)
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() {
		return ErrJournalUnhealthy
	}
	if j.passkeys.active() || resetIndex != j.passkeys.resetIndex {
		return ErrTransition
	}
	hash := sha256.Sum256(sealed)
	if err := publish(sealed); err != nil {
		return err
	}
	if err := j.commit(frame{Kind: "passkey_added", At: at.UnixMilli(), VaultHash: hash[:]}); err != nil {
		return errors.Join(err, rollback())
	}
	return nil
}

// CheckPasskeyVault compares one vault snapshot with the live journal, not a new read of
// journal.log. A mismatched active vault is durably reset before returning.
func CheckPasskeyVault(dir string, hash []byte, at time.Time) (bool, error) {
	v, ok := liveJournals.Load(filepath.Clean(dir))
	if !ok {
		return false, ErrLocked
	}
	j := v.(*Journal)
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() {
		return false, ErrJournalUnhealthy
	}
	if !j.passkeys.active() {
		return false, nil
	}
	if subtle.ConstantTimeCompare(hash, j.passkeys.hash) == 1 {
		return true, nil
	}
	if err := j.sweepWindows(at); err != nil {
		return false, err
	}
	if err := j.endWindows(WindowVaultChanged, at); err != nil {
		return false, err
	}
	return false, j.commit(frame{Kind: "passkeys_reset", At: at.UnixMilli(), Reason: "vault_mismatch"})
}

func localKind(kind string) bool {
	switch kind {
	case "passkey_added", "passkey_removed", "passkeys_reset", "settings_changed", "origin_changed":
		return true
	}
	return false
}

func (j *Journal) Add(r Request, peer PeerLabel, at time.Time) (Proposal, error) {
	return j.addRequest(r, peer, at, nil, nil, nil, nil)
}

// AddMerge writes the legacy proposal form, retained for compatibility tests.
// The service uses Add and writes new display labels only to the sidecar.
func (j *Journal) AddMerge(r Request, peer PeerLabel, at time.Time, label MergeDisplay) (Proposal, error) {
	if r.Type != Merge {
		return Proposal{}, Invalid("/type")
	}
	label = label.Clean()
	if label == (MergeDisplay{}) {
		return j.Add(r, peer, at)
	}
	return j.addRequest(r, peer, at, nil, &label, nil, nil)
}

// AddSlack commits the verified placement with the proposal. No later lookup can change its subject.
func (j *Journal) AddSlack(r Request, peer PeerLabel, at time.Time, placement SlackPlacement) (Proposal, error) {
	placement.PublicDay = ""
	if placement.Visibility == SlackPublic && r.Params["thread_ts"] == nil {
		placement.PublicDay = at.In(time.Local).Format(time.DateOnly)
	}
	if !placement.valid(r) {
		return Proposal{}, Invalid("/slack_placement")
	}
	return j.addRequest(r, peer, at, &placement, nil, nil, nil)
}

func (j *Journal) addRequest(r Request, peer PeerLabel, at time.Time, placement *SlackPlacement, label *MergeDisplay, gmail *GmailPlacement, hub *HubSpotPlacement) (Proposal, error) {
	p, err := j.newProposal(r, peer, at, placement, label, gmail, hub)
	if err != nil {
		return Proposal{}, err
	}
	return j.add(p)
}

func (j *Journal) newProposal(r Request, peer PeerLabel, at time.Time, placement *SlackPlacement, label *MergeDisplay, gmail *GmailPlacement, hub *HubSpotPlacement) (Proposal, error) {
	if err := r.check(); err != nil {
		return Proposal{}, err
	}
	if peer.RunID != "" && !ValidID(peer.RunID, "run") {
		return Proposal{}, Invalid("/peer")
	}
	r.Params = cloneParams(r.Params)
	if r.Type == ReviewLoop {
		r.Params = NormalizeReviewLoopParams(r.Params, time.UnixMilli(at.UnixMilli()).UTC())
	}
	if peer.Window != nil {
		proof := *peer.Window
		peer.Window = &proof
	}
	// Labels from the OS are not always valid UTF-8. Do not mutate action parameters this way.
	peer.Executable = strings.ToValidUTF8(peer.Executable, "�")
	at = time.UnixMilli(at.UnixMilli()).UTC()
	id, err := j.hooks.newID("apr", at)
	if err != nil {
		return Proposal{}, err
	}
	p := Proposal{Request: r, ID: id, Salt: nonce(), Peer: peer, Slack: placement, MergeLabel: label,
		ProposedAt: at, ExpiresAt: at.Add(Lifetime), Status: "pending", Version: 1}
	if r.WhenReady() {
		deadline := p.MergeDeadline()
		if deadline.IsZero() {
			deadline = at.Add(6 * time.Hour)
		}
		p.Params["deadline"], p.ExpiresAt = timestamp(deadline), deadline
		if !validMergeDeadline(p) {
			return Proposal{}, Invalid("/params/deadline")
		}
	}
	if r.Type == ReviewLoop {
		if err := CheckReviewLoopIntake(p.Params, at); err != nil {
			return Proposal{}, err
		}
		p.ExpiresAt = parseMergeDeadline(p.Params["deadline"])
	}
	if r.Type == GmailSend {
		if !gmail.valid(r, false) {
			return Proposal{}, Invalid("/gmail_placement")
		}
		p.Gmail = gmail
	}
	if r.Type == HubSpotDraft {
		if !hub.valid(r) || peer.RunID != "" {
			return Proposal{}, Invalid("/hubspot_placement")
		}
		p.HubSpot = hub
	}
	if r.Type == Run {
		p.RunnerID, err = j.hooks.newID("run", at)
		if err != nil {
			return Proposal{}, err
		}
	}
	p.ParamsHash, err = paramsDigest(r.Type, r.Params, p.Salt)
	if err != nil {
		return Proposal{}, err
	}
	return p, nil
}

func (j *Journal) add(p Proposal) (Proposal, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.addLocked(p)
}

func (j *Journal) addLocked(p Proposal) (Proposal, error) {
	if j.isStopping() {
		return Proposal{}, ErrStopping
	}
	if j.states[p.ID] != nil || p.Type == Run && j.runsByID[p.RunnerID] != nil || p.Type == WorkLoop && !validWorkLoopProposal(p) {
		return Proposal{}, ErrTransition
	}
	if p.BeaconResume && (!validResumeProposal(p) || !j.resumeCandidate(j.runsByID[text(p.Params, "continue")])) {
		return Proposal{}, ErrTransition
	}
	if (p.Type == ReviewLoop || p.Type == GmailSend) && p.Peer.RunID != "" && j.workLoopJobs[p.Peer.RunID] == "" {
		return Proposal{}, Refusal{Code: "forbidden"} // only the work loop's job, of all supervised runs (DEC-100, DEC-121, DEC-123)
	}
	if p.Type == ReviewLoop && !j.validLoopProposal(p) {
		return Proposal{}, ErrTransition
	}
	if p.Type == ReviewLoop {
		// The loop's delivery choice is fixed here; its children copy it (DEC-108).
		p.LoopRecords = slices.Contains(j.signalRecordActions, ReviewLoop)
	}
	p.LoopRun = j.proposingLoop(p.Peer)
	p.SignalLocalOnly = p.Type == HubSpotDraft || p.Type == CommandPermit || p.Type == WorkLoop || p.Type.RequiresSignalRecordOptIn() && !slices.Contains(j.signalRecordActions, p.Type)
	if p.WhenReady() {
		p.SignalLocalOnly = !slices.Contains(j.signalRecordActions, MergeWhenReadyRecords)
	}
	if p.loopLinked() {
		// A loop and its children follow only the loop's choice, never their own types' opt-ins.
		p.SignalLocalOnly = !p.LoopRecords
	}
	if err := j.action(frame{Kind: "proposed", ID: p.ID, Proposal: &p}, p.ProposedAt); err != nil {
		return Proposal{}, err
	}
	return j.states[p.ID].snapshot().Proposal, nil
}

// cloneFrozen copies a frozen approval so the copy shares no map or pointer with the original.
func cloneFrozen(f Frozen) Frozen {
	f.Params, f.Destination = cloneParams(f.Params), maps.Clone(f.Destination)
	// A loop statement's bound parts are pointers; a caller's copy must not alias the journal's.
	if f.Limits != nil {
		limits := *f.Limits
		f.Limits = &limits
	}
	if f.OriginalModels != nil {
		models := *f.OriginalModels
		f.OriginalModels = &models
	}
	if f.Directories != nil {
		dirs := *f.Directories
		f.Directories = &dirs
	}
	return f
}

func (s *proposalState) snapshot() View {
	v := s.View
	v.queuedRunExpired = s.runQueued && s.Status == "expired" &&
		(s.TransitionReason == StartWindowPassed || s.TransitionReason == "proposal_expired")
	v.LoopGrant = s.loopGrant
	v.RunOutcome.SessionID = "" // only RunContinuation may retrieve the local session ID
	v.Timeline = slices.Clone(s.incomingSteps)
	if run, ok := s.runSummary(); ok && run.State != s.Status {
		v.Timeline = append(v.Timeline, IncomingStep{State: run.State, At: run.At})
	}
	if v.Peer.Window != nil {
		proof := *v.Peer.Window
		v.Peer.Window = &proof
	}
	v.Params = cloneParams(v.Params)
	if v.Slack != nil {
		p := *v.Slack
		v.Slack = &p
	}
	if v.Gmail != nil {
		p := *v.Gmail
		v.Gmail = &p
	}
	if v.HubSpot != nil {
		p := *v.HubSpot
		v.HubSpot = &p
	}
	if v.MergeLabel != nil {
		label := *v.MergeLabel
		v.MergeLabel = &label
	}
	if f := v.Frozen; f != nil {
		cp := cloneFrozen(*f)
		v.Frozen = &cp
	}
	v.LoopState = s.LoopState.clone()
	if v.Outcome != nil {
		r := *v.Outcome
		v.Outcome = &r
	}
	return v
}

// Get returns a snapshot and a change notification from the same lock acquisition, for race-free waits.
func (j *Journal) Get(id string, at time.Time) (View, <-chan struct{}, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return View{}, nil, err
	}
	s := j.states[id]
	if s == nil {
		return View{}, nil, ErrNotFound
	}
	return j.view(s), j.changed, nil
}

func (j *Journal) Pending(at time.Time) ([]Proposal, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return nil, err
	}
	var pending []Proposal
	for _, s := range ordered(j.active) {
		if s.IndividuallyApprovable() {
			pending = append(pending, s.snapshot().Proposal)
		}
	}
	return pending, nil
}

// ProposalsBy lists the views of proposals a supervised run made, in journal order. The work loop reads it
// to wake itself when its own proposals end (DEC-116).
func (j *Journal) ProposalsBy(runID string) []View {
	j.mu.Lock()
	defer j.mu.Unlock()
	if runID == "" {
		return nil
	}
	var out []View
	for _, s := range j.order {
		if s.Peer.RunID == runID {
			out = append(out, s.snapshot())
		}
	}
	return out
}

// Expire updates the journal even with no client reading it. It also wakes waiters and delivery.
func (j *Journal) Expire(at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	return j.sweep(at)
}

func ordered(m map[string]*proposalState) []*proposalState {
	return slices.SortedFunc(maps.Values(m), func(a, b *proposalState) int { return a.order - b.order })
}

func (j *Journal) Withdraw(id, runID string, at time.Time) (Proposal, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return Proposal{}, err
	}
	s := j.states[id]
	if s == nil || s.Peer.RunID != runID {
		return Proposal{}, ErrNotFound
	}
	if j.isStopping() || !s.IndividuallyApprovable() || s.Type == ReviewLoop && s.Status != "pending" {
		return Proposal{}, ErrTransition
	}
	if err := j.transition(id, "withdrawn", "proposer_withdrew", at); err != nil {
		return Proposal{}, err
	}
	return s.snapshot().Proposal, nil
}

func (j *Journal) Decline(id, note string, at time.Time) error {
	return j.DeclineVersion(id, note, 0, at)
}

// DeclineVersion optionally requires the same pending version the browser displayed.
func (j *Journal) DeclineVersion(id, note string, version int64, at time.Time) error {
	if note != "" && !(field{max: maxNote}).matches(note) {
		return Invalid("/note")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return ErrStopping
	}
	if err := j.sweep(at); err != nil {
		return err
	}
	s := j.states[id]
	if s == nil {
		return ErrNotFound
	}
	if version != 0 && (s.Version != version || !s.Approvable()) {
		return ErrStale
	}
	if !s.Approvable() && s.Status != "waiting" || s.Loop != "" || s.Type == ReviewLoop && s.Status != "pending" {
		return ErrTransition // a child follows its loop; an approved loop ends only through Cancel loop
	}
	return j.action(frame{ID: id, Kind: "declined", Reason: "person_declined", Note: note}, at)
}

// Approve persists an already-authorized decision. The caller MUST verify the person's assertion over f
// before calling. This is not exposed over the proposal socket.
func (j *Journal) Approve(f Frozen, at time.Time) error {
	return j.ApproveAll([]Frozen{f}, nil, nil, at)
}

// ApproveAll commits every frozen approval or none of them. A batch is several approved frames plus a
// commit marker; replay applies the frames only when that marker is present. credentialID is recorded on
// each approved frame. batchChallenge is recorded only for a batch.
func (j *Journal) ApproveAll(items []Frozen, credentialID, batchChallenge []byte, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(items) == 0 || len(items) > 10 {
		return ErrTransition
	}
	frames, err := j.approvalFrames(items, credentialID, batchChallenge, at, false)
	if err != nil {
		return err
	}
	if len(frames) == 1 {
		return j.action(frames[0], at)
	}
	if len(batchChallenge) == 0 {
		return ErrTransition
	}
	ids := make([]string, len(frames))
	for i := range frames {
		ids[i] = frames[i].ID
	}
	marker := frame{Kind: "approved_commit", CredentialID: bytes.Clone(credentialID), BatchChallenge: bytes.Clone(batchChallenge), Batch: ids}
	j.stampBatch(frames, at)
	return j.commitBatch(frames, marker, func() bool {
		for _, f := range frames {
			if !j.fold(f) {
				return false
			}
		}
		j.frameIndex++
		return true
	})
}

// Check eligibility for new approvals. Replay still accepts decisions committed under older policy.
func (j *Journal) approvalFrames(items []Frozen, credentialID, batchChallenge []byte, at time.Time, window bool) ([]frame, error) {
	if j.isStopping() {
		return nil, ErrStopping
	}
	seen := map[string]bool{}
	checkouts := map[string]bool{}
	frames := make([]frame, 0, len(items))
	resumes, permits := 0, 0
	for _, f := range items {
		if seen[f.ID] {
			return nil, ErrTransition
		}
		seen[f.ID] = true
		if !window {
			if err := j.sweep(at); err != nil {
				return nil, err
			}
		}
		s := j.states[f.ID]
		if s == nil {
			return nil, ErrNotFound
		}
		// Window validation must not append expiry records for a rejected batch.
		if !s.Approvable() || window && s.Status != "pending" || !at.Before(s.ExpiresAt) {
			return nil, ErrTransition
		}
		p := s.Proposal
		if p.Loop != "" {
			return nil, ErrTransition // a loop child is approved only through its loop (DEC-100)
		}
		if window && !p.WindowEligible() || (p.Type == Rules || p.Type.PresenceApproved() || p.WhenReady()) && len(credentialID) == 0 ||
			p.Type == WorkLoop && (len(items) != 1 || len(batchChallenge) != 0) ||
			p.Type == GmailSend && (!s.gmailReserved || len(credentialID) == 0 || len(items) != 1) ||
			p.Type == HubSpotDraft && (!s.hubSpotReserved || len(credentialID) == 0 || len(items) != 1 || len(batchChallenge) != 0) {
			return nil, ErrTransition
		}
		if !window && len(items) > 1 && !p.BatchEligible() {
			return nil, ErrTransition
		}
		if p.Type == ReviewLoop {
			// One individual assertion over one frozen statement (DEC-100).
			if window || len(items) != 1 || len(credentialID) == 0 || len(batchChallenge) != 0 {
				return nil, ErrTransition
			}
			if err := j.loopCapacity(p.ID, p.Params, f.Directories); err != nil {
				return nil, err
			}
			bound := f
			if s.Status == "needs_reapproval" {
				// One fresh assertion over the persisted statement, extending nothing (DEC-108).
				if s.Frozen == nil || f.Version != s.Version || !sameLoopStatement(*s.Frozen, f) || at.Before(s.approvedAt) {
					return nil, ErrStale
				}
				bound = cloneFrozen(f)
			} else if refrozen, err := refreezeReviewLoop(p, f); err != nil || !reflect.DeepEqual(f, refrozen) || at.Before(p.ProposedAt) {
				return nil, ErrStale
			} else {
				bound = refrozen
			}
			frames = append(frames, frame{ID: f.ID, Kind: "approved", Frozen: &bound, CredentialID: bytes.Clone(credentialID)})
			continue
		}
		if p.BeaconResume {
			resumes++
		}
		if p.Type == CommandPermit {
			permits++
		}
		selected := ""
		if p.Type == Run && !window {
			selected = text(f.Params, "model")
		}
		if p.Type == Run && (window || len(items) > 1) {
			id := text(f.Destination, "checkout_id")
			if id == "" {
				return nil, ErrStale
			}
			if checkouts[id] {
				return nil, ErrTransition
			}
			checkouts[id] = true
		}
		bound, err := freezeApproval(p, f.Binding, selected, f.MergeEvidence)
		if err != nil || !reflect.DeepEqual(f, bound) || at.Before(p.ProposedAt) {
			return nil, ErrStale
		}
		part := frame{ID: f.ID, Kind: "approved", Frozen: &bound, CredentialID: bytes.Clone(credentialID)}
		if !window && len(items) > 1 {
			part.BatchChallenge = append([]byte(nil), batchChallenge...)
		}
		frames = append(frames, part)
	}
	// Runs Beacon proposed after a restart share a batch only with each other (DEC-89), and so do
	// command permits, which are approved without the write vault (DEC-112).
	if resumes != 0 && resumes != len(items) || permits != 0 && permits != len(items) {
		return nil, ErrTransition
	}
	return frames, nil
}

func (j *Journal) stampBatch(frames []frame, at time.Time) {
	for i := range frames {
		frames[i].Seq, frames[i].Nonce, frames[i].At = j.lastSeq+int64(i)+1, j.hooks.nonce(), at.UnixMilli()
	}
}

func (j *Journal) commitBatch(frames []frame, marker frame, apply func() bool) error {
	if !j.healthy() {
		return ErrJournalIO
	}
	for _, f := range frames {
		if appendFrame(j.file, f) != nil {
			return j.failBatch()
		}
	}
	if appendFrame(j.file, marker) != nil || j.hooks.sync(j.file) != nil || !apply() {
		return j.failBatch()
	}
	j.notify()
	return nil
}

func (j *Journal) failBatch() error {
	j.failed = true
	j.clearWindows()
	j.notify()
	return ErrJournalIO
}

// Start commits the no-retry barrier before the handler may perform a write. Once started, a process
// crash leaves the outcome unknown unless Beacon durably recorded that a rules write never began.
func (j *Journal) Start(id string, at time.Time) (Frozen, error) {
	v, err := j.start(id, at, false)
	if err != nil {
		return Frozen{}, err
	}
	return *v.Frozen, nil
}

// StartAsserted consumes a durably committed passkey approval for one handler, not a frozen preview.
// Only the assertion route calls the dispatcher; the credential ID in the approval is a further check.
func (j *Journal) StartAsserted(id string, at time.Time) (View, error) {
	return j.start(id, at, true)
}

func (j *Journal) start(id string, at time.Time, asserted bool) (View, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() {
		return View{}, ErrStopping
	}
	if err := j.require(id, "approved", at); err != nil {
		return View{}, err
	}
	s := j.states[id]
	if at.Before(s.approvedAt) || s.WindowSequence != 0 || asserted && !s.asserted || s.Type == ReviewLoop ||
		s.Loop != "" && (asserted || !j.loopChildLive(s, at)) {
		return View{}, ErrTransition // a loop never starts this way; a child starts only under its live loop
	}
	start := startFrame(s)
	if err := j.action(start, at); err != nil {
		return View{}, err
	}
	return s.snapshot(), nil
}

func startFrame(s *proposalState) frame {
	f := frame{Kind: "started", ID: s.ID}
	if s.Type == Post {
		f.SlackOperation = newSlackOperation()
	}
	return f
}

// MayDispatch checks whether the action can begin its final reads.
func (j *Journal) MayDispatch(id string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.dispatchable(j.states[id])
}

// ClaimDispatch is the one-shot barrier at the write, after final reads. It never holds the journal
// lock across a provider call. The durable start already prevents a replay after process death.
func (j *Journal) ClaimDispatch(id string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	// A loop child claims only through its loop-specific claim, which checks the loop's deadline
	// and, for the loop's PR creation, commits the claim durably first.
	if !j.dispatchable(s) || s.Type == Run || s.Type == GmailSend || s.Type == HubSpotDraft || s.Loop != "" {
		return false
	}
	s.dispatched = true
	return true
}

// FailUnclaimed records a definite failure for a start that has not claimed its write. An unhealthy
// journal is left unchanged so restart can still recover it. A claimed write is also left unchanged:
// the provider may already have accepted it.
func (j *Journal) FailUnclaimed(id string, result Result, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return ErrJournalUnhealthy
	}
	s := j.states[id]
	if s == nil || s.Status != "started" || s.dispatched {
		return ErrTransition
	}
	if err := result.check(s.Type); err != nil {
		return err
	}
	if !validPRCreateResult(s, result) {
		return Invalid("/result")
	}
	if s.Type == HubSpotDraft && !hubSpotResultAllowed(s, result) {
		return ErrTransition
	}
	return j.action(frame{ID: id, Kind: "failed", Result: &result}, at)
}

func (j *Journal) dispatchable(s *proposalState) bool {
	if !j.healthy() || j.isStopping() || s == nil || s.Status != "started" || s.dispatched {
		return false
	}
	if s.Loop != "" {
		// The live-parent rule, under the lock Cancel loop takes (DEC-100). Each claim also checks
		// the loop's deadline at its own time.
		return s.loopGrant != 0 && j.loopGrantLive(s.Loop, s.loopGrant)
	}
	return s.asserted || s.WindowSequence != 0
}

// Unknowns is a read-only recovery queue. It cannot produce a start.
func (j *Journal) Unknowns() []View {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []View
	for _, s := range j.order {
		if s.Status == "outcome_unknown" && s.ReadBackAllowed() {
			out = append(out, s.snapshot())
		}
	}
	return out
}

func (j *Journal) Unknown(id, reason string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !statusCode.matches(reason) || reason == rulesSetupLockWait {
		return Invalid("/reason")
	}
	if err := j.require(id, "started", at); err != nil {
		return err
	}
	return j.transition(id, "outcome_unknown", reason, at)
}

const rulesSetupLockWait = "rules_setup_lock_wait"

// DeferRulesForLock records that a passkey-approved rules start did not reach
// the write. The same approval can be resumed once the caller has the lock.
func (j *Journal) DeferRulesForLock(id string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if !j.dispatchable(s) || s.Type != Rules || !s.asserted || s.WindowSequence != 0 {
		return ErrTransition
	}
	return j.transition(id, "outcome_unknown", rulesSetupLockWait, at)
}

// ResumeRulesAfterLock consumes the no-write evidence before retrying. The
// caller holds the collector setup lock and must still check the frozen base
// and claim dispatch. A crash after this sync goes to read-back, not retry.
func (j *Journal) ResumeRulesAfterLock(id string, at time.Time) (View, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if j.isStopping() || s == nil || s.Status != "outcome_unknown" || !s.RulesWaitingForLock || at.Before(s.UnknownAt) {
		return View{}, ErrTransition
	}
	if err := j.transition(id, "started", rulesSetupLockWait, at); err != nil {
		return View{}, err
	}
	return s.snapshot(), nil
}

func (j *Journal) SetResult(id string, result Result, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if s == nil {
		return ErrNotFound
	}
	if s.Status != "started" && !(s.Status == "outcome_unknown" && result.ConfirmedBy == "read_back") ||
		result.ConfirmedBy == "read_back" && !s.ReadBackAllowed() {
		return ErrTransition
	}
	if err := result.check(s.Type); err != nil {
		return err
	}
	kind := "executed"
	if !validPRCreateResult(s, result) {
		return Invalid("/result")
	}
	if s.Type == GmailSend && !gmailResultAllowed(s, result) {
		return ErrTransition
	}
	if s.Type == HubSpotDraft && !hubSpotResultAllowed(s, result) {
		return ErrTransition
	}
	if result.Error != "" {
		kind = "failed"
	}
	if s.Type == HubSpotDraft && result.Error == HubSpotPartial {
		kind = HubSpotPartial
	}
	e := mergeGateFrame(id, kind, "", s.GateReasons)
	e.Result = &result
	return j.action(e, at)
}

// BeginShutdown marks the journal stopping when the service begins shutting down, before it stops
// the reaper and its runs. It publishes the mark without the journal lock, so a stalled journal
// write never delays stopping the reaper. A loop run that fails from then on is recorded as
// interrupted by the shutdown, whatever its failure says or when its loop lapses. Shutdown follows
// and drains under the lock.
func (j *Journal) BeginShutdown() {
	j.stopRequested.Store(true)
}

// isStopping reports whether the journal is stopping: the service began shutting down, or
// Shutdown ran.
func (j *Journal) isStopping() bool { return j.stopping || j.stopRequested.Load() }

func (j *Journal) Shutdown(at time.Time) error {
	j.stopRequested.Store(true)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.stopping = true
	if err := j.sweepWindows(at); err != nil {
		return err
	}
	if err := j.endWindows(WindowRestart, at); err != nil {
		return err
	}
	for _, s := range ordered(j.active) {
		if s.Status == "waiting" {
			if err := j.lapseMerge(s, at); err != nil {
				return err
			}
		}
		if s.Status == "approved" {
			if err := j.transition(s.ID, "expired", "quit_before_start", at); err != nil {
				return err
			}
		}
		if s.Status == LoopRunning {
			if err := j.lapseLoop(s, at); err != nil {
				return err
			}
		}
	}
	return nil
}

func (j *Journal) require(id, status string, at time.Time) error {
	if err := j.sweep(at); err != nil {
		return err
	}
	if s := j.states[id]; s == nil {
		return ErrNotFound
	} else if s.Status != status {
		return ErrTransition
	}
	return nil
}

func (j *Journal) sweep(at time.Time) error {
	if !j.healthy() {
		return ErrJournalIO
	}
	for _, s := range ordered(j.active) {
		var reason string
		switch {
		case s.WhenReady() && (s.Approvable() || s.Status == "waiting") && !at.Before(s.ExpiresAt):
			if err := j.action(mergeGateFrame(s.ID, "expired", "deadline_passed", s.GateReasons), at); err != nil {
				return err
			}
		case s.Type == ReviewLoop && (s.Status == LoopRunning || s.Status == "needs_reapproval") && !at.Before(s.ExpiresAt):
			if err := j.endLoop(s, LoopEnd{Outcome: "expired", Reason: "deadline", Head: s.LoopState.Head}, at); err != nil {
				return err
			}
		case s.Status == "pending" && !at.Before(s.ExpiresAt):
			reason = "proposal_expired"
		case s.Status == "approved" && at.Sub(s.approvedAt) > startWindow:
			reason = StartWindowPassed
		case s.Status == "approved" && s.runQueued && !at.Before(s.ExpiresAt):
			reason = "proposal_expired"
		}
		if reason != "" {
			if err := j.transition(s.ID, "expired", reason, at); err != nil {
				return err
			}
		}
	}
	return nil
}

// Replay checks the disk format and transition order, not today's intake parameter schema.
func (j *Journal) fold(e frame) bool {
	return j.foldFrame(e, false)
}

// The synthetic approval may only come from a validated physical window_dispatch frame.
func (j *Journal) foldFrame(e frame, windowApproval bool) bool {
	j.frameIndex++
	if (e.Kind == "window_dispatch" || e.Kind == "window_waiting") && !windowApproval {
		return j.foldWindowDispatch(e)
	}
	if windowApproval {
		if e.Kind != "approved" || e.WindowSeq <= 0 || len(e.CredentialID) != 0 {
			return false
		}
	} else if e.WindowSeq != 0 && e.Kind != "window_ended" {
		return false
	}
	if e.Kind == "window_coalition_untracked" {
		if e.Seq != 0 || e.ID != "" || e.Note != "" && !bootSessionID.matches(e.Note) {
			return false
		}
		if j.untrackedCoalitionBoots == nil {
			j.untrackedCoalitionBoots = make(map[string]bool)
		}
		if e.Note == "" {
			j.coalitionBootUnknown = true
		} else {
			j.untrackedCoalitionBoots[e.Note] = true
		}
		return true
	}
	if e.Kind == "window_coalition_boot_read" {
		if e.Seq != 0 || e.ID != "" || !j.coalitionBootUnknown {
			return false
		}
		j.coalitionBootUnknown = false
		j.unknownBootRunStarts = runStartHistory{}
		return true
	}
	if e.StartNonce != "" || e.WindowPart || e.Window != nil && e.Kind != "window_opened" || e.LimitBoot != "" || e.LimitUptime != 0 {
		return false
	}
	if e.Loop != nil && !loopFrameKind(e.Kind) || e.Loop == nil && loopFrameKind(e.Kind) || e.LoopGrant != 0 && e.Kind != "approved" {
		return false
	}
	if e.Interrupted && !interruptibleFailure(j.states[e.ID], e) {
		return false
	}
	if e.Kind == "question_answer_asserted" || e.Kind == "playbook_confirm_asserted" {
		return j.passkeys.active() && e.Seq == 0 && e.ID == "" && e.Nonce == ""
	}
	if e.Kind == workLoopMessageKind || e.Kind == workLoopMessageResultKind {
		return j.foldWorkLoopMessage(e)
	}
	if e.Kind == workLoopJobKind {
		return j.foldWorkLoopJob(e)
	}
	if e.Kind == "decision_asserted" {
		return j.passkeys.active() && e.Seq == 0 && e.ID == "" && e.Nonce == "" && decisionAssertionKind(e.Note)
	}
	if localKind(e.Kind) {
		if e.Seq != 0 || e.ID != "" {
			return false
		}
		j.passkeys.record(e, j.frameIndex)
		return true
	}
	if e.Kind == resumeCheckedKind {
		if e.Seq != 0 || e.ID != "" || e.Nonce != "" {
			return false
		}
		j.resumeChecked = j.frameIndex
		return true
	}
	if e.ID == "" {
		if e.Kind == "window_ended" {
			return j.foldWindowEnd(e)
		}
		return j.foldDelivery(e)
	}
	s := j.states[e.ID]
	if e.Kind == "window_preflight" {
		return j.foldWindowPreflight(e, s)
	}
	if e.Kind == "run_queued" {
		return j.foldRunQueued(e, s)
	}
	if e.Kind == "gmail_reserved" || e.Kind == "gmail_dispatch" {
		return j.foldGmail(e, s)
	}
	if e.Kind == "hubspot_reserved" || e.Kind == "hubspot_clone" || e.Kind == "hubspot_patch" {
		return j.foldHubSpot(e, s)
	}
	if e.GmailDispatch != nil || e.HubSpotPatch != nil {
		return false
	}
	if e.Kind == "run_permit" {
		if e.Seq != 0 || e.PGID <= 1 || s == nil || s.Type != Run || s.Status != "started" || !s.asserted && s.WindowSequence == 0 && s.loopGrant == 0 || s.RunPGID != 0 ||
			len(e.RunCommitment) != 0 && len(e.RunCommitment) != sha256.Size || s.Loop != "" && (!j.loopChildLive(s, time.UnixMilli(e.At)) || !j.loopRunsLeft(s)) {
			return false
		}
		if s.Loop != "" {
			j.states[s.Loop].LoopState.Runs++ // every launch of a loop's run counts toward caps.runs
		}
		s.RunPGID, s.dispatched = e.PGID, true
		s.runCommitment = e.RunCommitment
		s.runPermitAt = time.UnixMilli(e.At).UTC()
		j.recordRunStart(e.At)
		return true
	}
	if e.Kind == "loop_local" {
		return j.foldLoopLocal(e, s)
	}
	if e.Seq != j.lastSeq+1 || !replayNonce.matches(e.Nonce) || !ValidID(e.ID, "apr") {
		return false
	}
	if e.Kind == "proposed" {
		if s != nil || e.Proposal == nil || e.Proposal.ID != e.ID || e.Proposal.Params == nil ||
			e.Proposal.Status != "pending" || e.Proposal.Version != 1 || e.Proposal.Slack != nil && !e.Proposal.Slack.valid(e.Proposal.Request) {
			return false
		}
		if (e.Proposal.Type == GmailSend || e.Proposal.Gmail != nil) && (!e.Proposal.Gmail.valid(e.Proposal.Request, true) ||
			e.Proposal.Peer.RunID != "" && j.workLoopJobs[e.Proposal.Peer.RunID] == "") {
			return false
		}
		if (e.Proposal.Type == HubSpotDraft || e.Proposal.HubSpot != nil) && (!e.Proposal.HubSpot.valid(e.Proposal.Request) || e.Proposal.Peer.RunID != "" || !e.Proposal.SignalLocalOnly) {
			return false
		}
		if e.Proposal.Type == CommandPermit && (!e.Proposal.SignalLocalOnly || e.Proposal.loopLinked()) ||
			e.Proposal.Type == WorkLoop && (!e.Proposal.SignalLocalOnly || !validWorkLoopProposal(*e.Proposal)) {
			return false
		}
		if e.Proposal.loopLinked() && e.Proposal.SignalLocalOnly == e.Proposal.LoopRecords ||
			!e.Proposal.loopLinked() && e.Proposal.LoopRecords ||
			e.Proposal.SignalLocalOnly && !e.Proposal.loopLinked() && e.Proposal.Type != HubSpotDraft && !e.Proposal.Type.PresenceApproved() && !e.Proposal.WhenReady() && !e.Proposal.Type.RequiresSignalRecordOptIn() ||
			e.Proposal.WhenReady() && (!validMergeDeadline(*e.Proposal) || e.Proposal.Type.CheckParams(e.Proposal.Params) != nil) {
			return false
		}
		if e.Proposal.LoopRun != j.proposingLoop(e.Proposal.Peer) || e.Proposal.Type == ReviewLoop && !j.validLoopProposal(*e.Proposal) ||
			!j.foldLoopChild(e.Proposal) {
			return false
		}
		if e.Proposal.BeaconResume {
			if !validResumeProposal(*e.Proposal) {
				return false
			}
			j.resumed[text(e.Proposal.Params, "continue")] = true
		}
		s = &proposalState{View: View{Proposal: *e.Proposal}, order: len(j.order), proposedSeq: e.Seq}
		if s.Type == Run && ValidID(s.RunnerID, "run") {
			if j.runsByID[s.RunnerID] != nil {
				return false
			}
			j.runsByID[s.RunnerID] = s
		}
		s.incomingDraft = projectDraft(s.Proposal)
		j.states[s.ID], j.active[s.ID] = s, s
		j.order = append(j.order, s)
	} else if e.Runner != nil {
		if e.Kind != string(e.Runner.Kind) || e.Runner.check() != nil || !runnerTransition(s, e.Runner.Kind) {
			return false
		}
		s.RunnerState = e.Runner.Kind
		if s.RunnerState.terminal() {
			s.RunOutcome = *e.Runner
			s.runEndIndex = j.frameIndex
		}
		s.Version++
	} else if e.Kind == "loop_step" || e.Kind == "loop_ended" {
		if !j.foldLoopRecord(e, s) {
			return false
		}
	} else {
		// A click approval stands only if its window was open when it was recorded (DEC-112).
		if e.ClickWindow != 0 && (e.Kind != "approved" || !j.clickWindowOpen(e.ClickWindow, time.UnixMilli(e.At))) {
			return false
		}
		// Approve-all allows only a permit proposed after it opened (DEC-124).
		if e.WindowAuto && (e.ClickWindow == 0 || s == nil || s.ProposedAt.Before(j.window.openedAt.Truncate(time.Millisecond))) {
			return false
		}
		if s == nil || !foldTransition(s, e) {
			return false
		}
		if e.Kind == "approved" {
			// A loop child is approved only through its live loop; nothing else carries a loop grant.
			if (s.Loop != "") != (e.LoopGrant != 0) || s.Loop != "" && !j.loopLive(s.Loop, e.LoopGrant, time.UnixMilli(e.At)) {
				return false
			}
			s.loopGrant = e.LoopGrant
		}
		if e.Kind == "started" && s.Loop != "" && !j.loopChildLive(s, time.UnixMilli(e.At)) {
			return false // a child starts only under its live loop grant, before the loop's deadline
		}
		s.Status = e.Kind
		s.TransitionReason = e.Reason
		if e.Kind == "declined" && s.Type == CommandPermit {
			s.DeclineNote = e.Note
		}
		if e.Kind == "approved" {
			s.ClickWindow, s.WindowAuto = e.ClickWindow, e.WindowAuto
			if e.WindowAuto {
				j.windowPermits = append(j.windowPermits, time.UnixMilli(e.At))
			}
		}
		if s.Type == ReviewLoop {
			switch e.Kind {
			case "approved":
				s.Status = LoopRunning
				if s.LoopState == nil {
					s.LoopState = &LoopState{}
				}
			case "needs_reapproval":
				s.asserted = false
			}
		}
		if s.WhenReady() {
			s.MergeReason = e.Reason
			if e.Kind == "approved" {
				s.Status, s.GateReasons = "waiting", MergeGates{}
			} else if e.Gates != nil {
				s.GateReasons = *e.Gates
			}
			if e.Kind == "needs_reapproval" {
				s.asserted, s.WindowSequence, s.loopGrant = false, 0, 0
			}
		}
		s.Version++
		if !s.Approvable() && s.Status != "approved" && s.Status != "waiting" && s.Status != LoopRunning {
			delete(j.active, s.ID)
		}
	}
	if e.Runner == nil && e.Kind != "loop_step" {
		s.incomingSteps = append(s.incomingSteps, IncomingStep{State: s.Status, At: time.UnixMilli(e.At).UTC()})
		s.incomingSeq = e.Seq
	}
	if e.Interrupted {
		s.failedStopping = true // the shutdown caused it, whatever was recorded first
	}
	if s.Type == Run && e.Kind != string(RunnerClosed) {
		// Cleanup does not change the displayed outcome or its time.
		s.runAt, s.runSeq = time.UnixMilli(e.At).UTC(), e.Seq
		if e.Kind == "started" {
			j.recordRunStart(e.At)
		}
		if e.Kind == "executed" {
			s.runLaunchedAt = s.runAt
			if e.Result.ConfirmedBy == "read_back" {
				// Recovery's confirmation is not a launch time. Use the permit just before release.
				s.runLaunchedAt = s.runPermitAt
			}
		}
	}
	j.lastSeq++
	if s.queuesSignalRecord(e.Kind) {
		j.queue = append(j.queue, &e)
	}
	return true
}

func batchCommitted(parts []frame, marker frame) bool {
	if len(parts) < 2 || len(parts) > 10 || parts[0].WindowPart || len(marker.Batch) != len(parts) || len(marker.BatchChallenge) == 0 {
		return false
	}
	for i, part := range parts {
		if marker.Batch[i] != part.ID || !bytes.Equal(part.BatchChallenge, marker.BatchChallenge) || !bytes.Equal(part.CredentialID, marker.CredentialID) {
			return false
		}
	}
	return true
}

// PasskeyMarks reports the journal position of the latest passkey_added and passkeys_reset.
// Position is the frame's place in the file, starting at 1. Zero means that kind is absent.
// A missing journal is a first registration, not an error.
func PasskeyMarks(dir string) (addedIndex, resetIndex int, err error) {
	st, err := scanPasskeys(dir)
	return st.addedIndex, st.resetIndex, err
}

// PasskeyVault is the SHA-256 recorded on the latest passkey_added that no later passkeys_reset superseded.
// Later means a higher frame index, not a later wall-clock time.
func PasskeyVault(dir string) (hash []byte, active bool, err error) {
	st, err := scanPasskeys(dir)
	if err != nil || !st.active() || len(st.hash) != 32 {
		return nil, false, err
	}
	return append([]byte(nil), st.hash...), true, nil
}

type passkeyScan struct {
	addedIndex, resetIndex int
	hash                   []byte
}

func (s passkeyScan) active() bool { return s.addedIndex > s.resetIndex }

func (s *passkeyScan) record(e frame, index int) {
	switch e.Kind {
	case "passkey_added":
		s.addedIndex, s.hash = index, e.VaultHash
	case "passkeys_reset":
		s.resetIndex, s.hash = index, nil
	}
}

func scanPasskeys(dir string) (passkeyScan, error) {
	if v, ok := liveJournals.Load(filepath.Clean(dir)); ok {
		j := v.(*Journal)
		j.mu.Lock()
		defer j.mu.Unlock()
		if !j.healthy() || j.isStopping() {
			return passkeyScan{}, ErrJournalUnhealthy
		}
		return j.passkeys, nil
	}
	var st passkeyScan
	f, err := OpenPrivate(filepath.Join(dir, journalName), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	if _, _, err := readFrame(r); err != nil {
		return st, err
	}
	index := 0
	for {
		e, _, err := readFrame(r)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return st, nil
		}
		if err != nil {
			return passkeyScan{}, err
		}
		index++
		st.record(e, index)
	}
}

func foldTransition(s *proposalState, e frame) bool {
	if s.WhenReady() && (e.Reason != "" && !ValidMergeStopReason(e.Reason) ||
		e.Result != nil && e.Result.Error != "" && !ValidMergeStopReason(e.Result.Error)) {
		return false
	}
	if e.Gates != nil && (!s.WhenReady() || !e.Gates.Valid()) {
		return false
	}
	switch e.Kind {
	case "approved":
		if !s.Approvable() || e.Frozen == nil || e.Frozen.ID != s.ID || e.Frozen.Version != s.Version ||
			!e.Frozen.MergeEvidence.valid(s.Type) || s.Type == Rules && (len(e.CredentialID) == 0 || len(e.BatchChallenge) != 0 || e.WindowSeq != 0) ||
			s.Type == CommandPermit && ((len(e.CredentialID) == 0) != e.WindowAuto || e.WindowSeq != 0) ||
			e.WindowAuto && (s.Type != CommandPermit || e.ClickWindow == 0) ||
			s.Type == WorkLoop && (len(e.CredentialID) == 0 || len(e.BatchChallenge) != 0 || e.WindowSeq != 0 || e.ClickWindow != 0) ||
			e.ClickWindow != 0 && (s.Type != CommandPermit || len(e.BatchChallenge) != 0) {
			return false
		}
		if s.WhenReady() && !validateMergeApproval(s, e) {
			return false
		}
		if s.Type == ReviewLoop {
			if len(e.CredentialID) == 0 || len(e.BatchChallenge) != 0 || e.WindowSeq != 0 || !time.UnixMilli(e.At).Before(s.ExpiresAt) {
				return false
			}
			if s.Status == "needs_reapproval" {
				// Reapproval reuses the persisted statement exactly (DEC-108).
				if s.Frozen == nil || !sameLoopStatement(*s.Frozen, *e.Frozen) {
					return false
				}
			} else if f, err := refreezeReviewLoop(s.Proposal, *e.Frozen); err != nil || !reflect.DeepEqual(f, *e.Frozen) {
				return false
			}
		}
		if s.Type == GmailSend {
			if !s.gmailReserved || len(e.CredentialID) == 0 || len(e.BatchChallenge) != 0 || e.WindowSeq != 0 {
				return false
			}
			f, err := freezeSnapshot(s.Proposal, e.Frozen.Binding, "", "", true)
			if err != nil || !reflect.DeepEqual(f, *e.Frozen) {
				return false
			}
		}
		if s.Type == HubSpotDraft {
			if !s.hubSpotReserved || len(e.CredentialID) == 0 || len(e.BatchChallenge) != 0 || e.WindowSeq != 0 {
				return false
			}
			f, err := Freeze(s.Proposal, e.Frozen.Binding, "")
			if err != nil || !reflect.DeepEqual(f, *e.Frozen) {
				return false
			}
		}
		s.Frozen, s.approvedAt = e.Frozen, time.UnixMilli(e.At)
		// A permit approve-all allowed starts like an asserted one: the window's opening was the assertion (DEC-124).
		s.asserted = len(e.CredentialID) != 0 || e.WindowAuto
		s.WindowSequence = e.WindowSeq
		return true
	case "withdrawn":
		return s.Approvable() && (s.Type != ReviewLoop || s.Status == "pending")
	case MergeMergedOtherwise, MergeClosed:
		return s.Type == Merge && s.Status == "pending" && e.Reason == "" && e.Gates == nil &&
			e.Frozen == nil && e.Result == nil && s.retirementInLifetime(e.At)
	case "declined":
		// A loop that was approved ends with its own record, never an action decline.
		return s.Type == ReviewLoop && s.Status == "pending" || s.Type != ReviewLoop && (s.Approvable() || s.WhenReady() && s.Status == "waiting")
	case "expired":
		if s.Type == ReviewLoop {
			return s.Status == "pending"
		}
		if e.Reason == RunCancelled {
			return s.Status == "approved" && s.runQueued
		}
		return s.Approvable() || s.Status == "approved" || s.WhenReady() && s.Status == "waiting" && e.Reason == "deadline_passed"
	case RunRefused:
		return s.Type == Run && s.Status == "pending" && s.Loop == "" && IsFinalRunRefusal(e.Reason) &&
			e.Frozen == nil && e.Result == nil && e.Gates == nil && e.Note == ""
	case "needs_reapproval":
		if s.Type == ReviewLoop {
			return s.Status == LoopRunning && e.Reason == LoopRestart && e.Gates == nil && e.Frozen == nil && e.Result == nil
		}
		return s.WhenReady() && s.Status == "waiting" && e.Reason == "restart_before_dispatch"
	case "waiting", "blocked":
		return s.WhenReady() && s.Status == "waiting" && (e.Kind == "waiting" && e.Gates != nil && e.Reason == "" ||
			e.Kind == "blocked" && ValidMergeStopReason(e.Reason))
	case "started":
		resumed := e.Reason == rulesSetupLockWait && s.Type == Rules && s.Status == "outcome_unknown" && s.RulesWaitingForLock
		ready := s.WhenReady() && s.Status == "waiting" && e.Gates != nil && s.Frozen != nil && e.Gates.readyRecordedStart(s.Frozen.MergeEvidence) &&
			e.At >= s.approvedAt.UnixMilli() && e.At < s.ExpiresAt.UnixMilli()
		if !ready && !resumed && (s.Status != "approved" || e.Reason == rulesSetupLockWait) ||
			e.SlackOperation != "" && (s.Type != Post || !slackOperation.matches(e.SlackOperation)) {
			return false
		}
		if s.Slack != nil && e.SlackOperation == "" {
			return false // a verified Slack placement is new enough to require an operation UUID
		}
		s.StartedAt = time.UnixMilli(e.At)
		s.SlackOperation = e.SlackOperation
		s.RulesWaitingForLock = false
		return true
	case "outcome_unknown":
		waiting := e.Reason == rulesSetupLockWait
		if s.Status != "started" || waiting && (s.Type != Rules || !s.asserted || s.WindowSequence != 0 || s.dispatched) {
			return false
		}
		s.UnknownAt = time.UnixMilli(e.At)
		s.RulesWaitingForLock = waiting
		return true
	case "executed", "failed", HubSpotPartial:
		if e.Result == nil || !(s.Status == "started" || s.Status == "outcome_unknown" && e.Result.ConfirmedBy == "read_back") ||
			e.Result.ConfirmedBy == "read_back" && !s.ReadBackAllowed() { // as SetResult refuses it live
			return false
		}
		if s.Type == PRCreate && (!validPRCreateResult(s, *e.Result) || e.Result.check(s.Type) != nil || (e.Kind == "failed") != (e.Result.Error != "")) {
			return false
		}
		if s.Type == GmailSend && (!gmailResultAllowed(s, *e.Result) || e.Result.check(s.Type) != nil || (e.Kind == "failed") != (e.Result.Error != "")) {
			return false
		}
		if e.Kind == HubSpotPartial && s.Type != HubSpotDraft || s.Type == HubSpotDraft &&
			(!hubSpotResultAllowed(s, *e.Result) || e.Result.check(s.Type) != nil ||
				(e.Kind == "executed") != (e.Result.Error == "") || (e.Kind == HubSpotPartial) != (e.Result.Error == HubSpotPartial)) {
			return false
		}
		s.Outcome = e.Result
		s.RulesWaitingForLock = false
		return true
	}
	return false
}
