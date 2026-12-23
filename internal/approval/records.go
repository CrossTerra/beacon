package approval

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/signalpeer"
)

const maxRecord = 1 << 20

var (
	replayNonce = pattern(`[0-9a-f]{32}`)
)

// SignalIdentity is supplied by trusted Signal settings, never the proposer.
type SignalIdentity struct {
	Person string
	Handle string
}

func (s SignalIdentity) Valid() bool {
	return ValidID(s.Person, "act") && ValidSignalHandle(s.Handle)
}

// ValidSignalHandle checks the handle without its leading @.
func ValidSignalHandle(handle string) bool { return signalpeer.ValidHandle(handle) }

// RequiresSignalRecordOptIn identifies actions whose records are not sent by default.
func (a Action) RequiresSignalRecordOptIn() bool {
	return a != MergeWhenReadyRecords && a.ValidSignalRecordOptIn()
}

func (a Action) ValidSignalRecordOptIn() bool {
	return slices.Contains(SignalRecordOptIns(), string(a))
}

// SignalRecordOptIns enumerates the settings that can opt into record delivery.
func SignalRecordOptIns() []string {
	return []string{string(GmailSend), string(PRCreate), string(MergeWhenReadyRecords), string(ReviewLoop)}
}

// queuesSignalRecord also covers the loop engine's own kinds, "loop_step" and "loop_ended".
// Loop children are queued only when the loop's delivery choice, copied to them at intake, allows it.
func (p Proposal) queuesSignalRecord(kind string) bool {
	if p.loopLinked() && !p.LoopRecords {
		return false // default-deny: only an explicit loop opt-in delivers loop records
	}
	if p.SignalLocalOnly || mergeRetirement(kind) || p.Type == Rules || p.Type == HubSpotDraft || p.Type.PresenceApproved() {
		return false
	}
	switch {
	case kind == "loop_step" || kind == "loop_ended":
		return p.Type == ReviewLoop
	case p.Type == PRCreate:
		return kind == "executed"
	}
	return p.Type.loopRecordKind(kind)
}

type Result struct {
	ConfirmedBy string `json:"confirmed_by"`
	Native      string `json:"native,omitempty"`
	Error       string `json:"error,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Text        string `json:"result,omitempty"`
}

func (r Result) check(action Action) error {
	if r.ConfirmedBy != "reply" && r.ConfirmedBy != "read_back" && !(r.ConfirmedBy == "pre_dispatch" && r.Error != "") {
		return Invalid("/confirmed_by")
	}
	if action == HubSpotDraft {
		switch r.Error {
		case "":
			if r.Text == HubSpotDraftCreated && r.Evidence == "" && HubSpotDraftID(r.Native) != "" {
				return nil
			}
		case HubSpotPartial:
			if r.Text == HubSpotDraftIncomplete && (r.Evidence == "" || r.Evidence == "placeholder_unsupported" && r.ConfirmedBy == "reply") && HubSpotDraftID(r.Native) != "" {
				return nil
			}
		case "unavailable", "busy", "credential_unavailable", "template_changed", "template_not_found", "template_not_draft", "placeholder_unsupported", "clone_refused", "destination_changed", "stopped", "restart_before_dispatch":
			if r.Text == "" && r.Evidence == "" && r.Native == "" {
				return nil
			}
		}
		return Invalid("/result")
	}
	if r.Error != "" {
		if !statusCode.matches(r.Error) || r.Native != "" {
			return Invalid("/error")
		}
	} else if !(action == Merge && mergeNative.matches(r.Native) || action == PRCreate && GitHubPRNumber(r.Native) != 0 || action == Post && slackNative.matches(r.Native) || action == GmailSend && gmailNative.matches(r.Native) || action == ReviewThreadResolve && reviewThreadNative.matches(r.Native) || action.local() && r.Native == "") {
		return Invalid("/native")
	}
	if action == GmailSend && (r.Evidence != "" || r.Error == "" && r.Text != "Sent through Gmail." || r.Error != "" && r.Text != "") {
		return Invalid("/result")
	}
	for _, s := range []string{r.Evidence, r.Text} {
		if s != "" && !(field{max: maxNote}).matches(s) {
			return Invalid("/result")
		}
	}
	return nil
}

func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// record projects a journal entry into Signal's fixed envelope. Local-only data (including the OS label and
// caller-supplied context and display-only names) never crosses this boundary.
func record(id string, e *frame, s *proposalState, who SignalIdentity) ([]byte, error) {
	if !ValidID(who.Person, "act") {
		return nil, Invalid("/metadata/person")
	}
	if e.Kind == "window_opened" || e.Kind == "window_ended" {
		return windowRecord(id, e, who.Person)
	}
	if e.Kind == "loop_step" || e.Kind == "loop_ended" {
		if s == nil || e.Loop == nil {
			return nil, Invalid("/type")
		}
		if e.Kind == "loop_step" && e.Loop.Step != nil {
			return LoopStepRecord(id, e.Seq, time.UnixMilli(e.At), s.Proposal, who, *e.Loop.Step)
		}
		if e.Kind == "loop_ended" && e.Loop.End != nil {
			return LoopEndRecord(id, e.Seq, time.UnixMilli(e.At), s.Proposal, who, *e.Loop.End)
		}
		return nil, Invalid("/type")
	}
	if !s.Type.loopRecordKind(e.Kind) || s.loopLinked() && !s.validLoopChild() {
		return nil, Invalid("/type")
	}
	m := Object{"proposal": s.ID, "person": who.Person, "action": string(s.Type)}
	sealed := Object{}
	subject := "signal:actor:" + who.Person
	switch s.Type {
	case Rules, HubSpotDraft, CommandPermit, WorkLoop:
		return nil, Invalid("/type")
	case Merge:
		if n, ok := s.Params["number"].(int64); ok {
			subject = "github:pr:" + text(s.Params, "repo") + "#" + strconv.FormatInt(n, 10)
		}
	case PRCreate:
		// Only confirmed results have a PR subject. Drafts and approval details stay local.
		if e.Kind != "executed" || e.Result == nil || GitHubPRNumber(e.Result.Native) == 0 {
			return nil, Invalid("/subject")
		}
		if s.Loop != "" && e.Result.ConfirmedBy != "reply" {
			return nil, Invalid("/confirmed_by") // a loop never adopts a PR by read-back (DEC-100)
		}
		subject = e.Result.Native
	case Post:
		if s.Slack != nil {
			if public := s.Slack.publicSubject(s.Params); public != "" {
				subject = public
			}
		}
	case GmailSend:
		if thread := text(s.Params, "thread_id"); thread != "" {
			if !ValidSignalHandle(who.Handle) || !ValidGmailID(thread) {
				return nil, Invalid("/subject")
			}
			subject = "gmail:" + who.Handle + ":thread:" + thread
		}
	case ReviewLoop:
		var err error
		if subject, err = reviewLoopSubject(s.Proposal, who); err != nil {
			return nil, err
		}
	case ReviewThreadResolve:
		if subject = reviewThreadSubject(s.Params); subject == "" {
			return nil, Invalid("/subject")
		}
	case Run:
		if !ValidSignalHandle(who.Handle) || !ValidID(s.RunnerID, "run") {
			return nil, Invalid("/subject")
		}
		subject = "agent-run:" + who.Handle + ":" + strings.TrimPrefix(s.RunnerID, "run_")
	}
	if !contextName.matches(subject) {
		return nil, Invalid("/subject")
	}
	recordType := "app.action." + e.Kind
	switch e.Kind {
	case "proposed":
		m["params_hash"], m["expires_at"] = s.ParamsHash, timestamp(s.ExpiresAt)
		proposer := Object{"agent": s.Agent, "verified": s.Peer.RunID != ""}
		setText(proposer, "session", s.Session)
		setText(proposer, "runner_id", s.Peer.RunID)
		setText(proposer, "loop", s.Loop)
		m["proposer"] = proposer
		setText(m, "runner_id", s.RunnerID)
		sealed = Object{"params": s.Params, "salt": s.Salt, "reason": s.Reason}
	case "approved":
		f := e.Frozen
		if s.WhenReady() {
			m["deadline"] = f.Params["deadline"]
		}
		m["approved_params_hash"], m["approved_hash"] = f.ParamsHash, f.Hash
		m["edited"] = []any{}
		if e.WindowSeq != 0 {
			m["via"], m["window"] = "window", recordKey(id, e.WindowSeq)
		}
		if s.Loop != "" {
			if e.WindowSeq != 0 || f.OriginalModel != "" {
				return nil, Invalid("/metadata/via")
			}
			m["via"] = "loop"
		}
		sealed = Object{"params": f.Params, "salt": s.Salt, "origin": originValue(f.Origin), "account": f.Account, "destination": f.Destination}
		if f.OriginalModel != "" {
			m["edited"] = []any{"model"}
			sealed["original_model"] = f.OriginalModel
		}
		if s.Type == ReviewLoop {
			if f.Limits == nil || e.WindowSeq != 0 { // a loop is never approved through a window (DEC-100)
				return nil, Invalid("/limits")
			}
			m["deadline"], m["edited"] = f.Params["deadline"], f.reviewLoopEdited()
			sealed["limits"] = f.Limits.object()
			if f.OriginalModels != nil {
				sealed["original_models"] = f.OriginalModels.object()
			}
		}
	case RunRefused:
		// The record contract has no refusal type. A run Beacon closed before approval is a decline
		// whose reason is the fixed refusal code; the person's own decline is person_declined.
		recordType, m["reason"] = "app.action.declined", e.Reason
	case "declined", "withdrawn", "expired", "outcome_unknown", "blocked", "needs_reapproval":
		m["reason"] = e.Reason
		if e.Reason == BugbotNotSuccessful {
			m["reason"] = "gates_blocked" // the Bugbot gate reason carries the detail in Signal's vocabulary
		}
		if s.Type != ReviewThreadResolve {
			setText(sealed, "note", e.Note)
		}
	case "started":
		m["approved_hash"] = s.Frozen.Hash
	case "waiting":
		// The approved record establishes the deadline; these updates carry gate reasons only.
	case "executed", "failed":
		m["confirmed_by"] = e.Result.ConfirmedBy
		if e.Kind == "failed" {
			m["error"] = e.Result.Error
		} else if s.Type == Run {
			m["runner_id"] = s.RunnerID
		} else {
			m["native"] = e.Result.Native
		}
		if s.Type == ReviewThreadResolve {
			break // fixed codes only: Beacon writes no thread text and sends none
		}
		evidence := e.Result.Evidence
		if s.Type == Merge && s.Frozen != nil {
			evidence = appendMergeEvidence(evidence, s.Frozen.MergeEvidence)
		}
		setText(sealed, "evidence", evidence)
		if s.Type != PRCreate {
			setText(sealed, "result", e.Result.Text)
		}
	default:
		if e.Runner == nil || s.Type != Run {
			return nil, Invalid("/type")
		}
		recordType = "app.runner." + strings.TrimPrefix(e.Kind, "runner_")
		m["runner_id"] = s.RunnerID
		switch e.Runner.Kind {
		case RunnerWaiting:
			sealed["question"] = e.Runner.Text
		case RunnerStalled:
			sealed["last_output"] = e.Runner.Text
		case RunnerFinished:
			sealed["report"] = e.Runner.Text
		case RunnerFailed:
			m["error"] = e.Runner.Error
			setText(sealed, "detail", e.Runner.Text)
		}
		if e.Runner.Kind != RunnerClosed && e.Runner.Kind != RunnerWorking {
			m["from"] = "runner"
		}
	}
	if e.Gates != nil {
		m["gate_reasons"] = e.Gates.signalWire()
	}
	// Every record of a loop child names its loop: a proposal in proposer.loop, any other in loop.
	if s.Loop != "" && e.Kind != "proposed" {
		m["loop"] = s.Loop
	}
	r := Object{"version": int64(1), "key": "beacon:" + id + ":" + strconv.FormatInt(e.Seq, 10),
		"type": recordType, "subject": subject, "occurred_at": timestamp(time.UnixMilli(e.At)), "metadata": m}
	if len(sealed) > 0 {
		level := "owner+agents"
		if s.Gmail != nil && s.Gmail.Owner {
			level = "owner"
		}
		r["sealed"] = Object{"level": level, "replay_nonce": e.Nonce, "metadata": sealed}
	}
	return boundedRecord(r)
}

func boundedRecord(r Object) ([]byte, error) {
	b, err := Canonical(r)
	if err != nil || len(b) > maxRecord {
		return nil, Invalid("/body")
	}
	return b, nil
}

func (w windowOpening) approvedList() []any {
	out := make([]any, 0, len(w.Approved))
	for _, a := range w.Approved {
		out = append(out, Object{"proposal": a.Proposal, "approved_hash": a.Hash})
	}
	return out
}

func (w windowOpening) statement(journal, person string) Object {
	return Object{"approved": w.approvedList(), "journal": journal, "kind": "window", "not_after": w.NotAfter,
		"person": person, "salt": w.Salt, "scope": w.Scope, "v": int64(1)}
}

func recordKey(journal string, seq int64) string {
	return "beacon:" + journal + ":" + strconv.FormatInt(seq, 10)
}

func windowRecord(journal string, e *frame, person string) ([]byte, error) {
	m := Object{"person": person}
	r := Object{"version": int64(1), "key": recordKey(journal, e.Seq), "type": "app.window.ended",
		"subject": "signal:actor:" + person, "occurred_at": timestamp(time.UnixMilli(e.At)), "metadata": m}
	if e.Kind == "window_ended" {
		m["window"], m["reason"] = recordKey(journal, e.WindowSeq), e.Reason
	} else {
		w := e.Window
		hash, err := digest(w.statement(journal, person))
		if err != nil {
			return nil, err
		}
		r["type"] = "app.window.opened"
		m["scope"], m["not_after"], m["approved"], m["statement_hash"] = w.Scope, w.NotAfter, w.approvedList(), hash
		r["sealed"] = Object{"level": "owner+agents", "replay_nonce": e.Nonce, "metadata": Object{"salt": w.Salt}}
	}
	return boundedRecord(r)
}

func appendMergeEvidence(evidence string, mode MergeEvidence) string {
	var note string
	switch mode {
	case MergeEvidenceJobs:
		note = "Reviewed without check runs: GitHub merge state, Actions jobs and commit statuses."
	case MergeEvidenceWorkflowRuns:
		note = "Reviewed without check runs: GitHub merge state, Actions workflow runs and commit statuses."
	case MergeEvidenceBugbotRollup:
		note = "Reviewed using GitHub merge state, Actions workflow runs, commit statuses and the Bugbot check from GitHub’s status rollup."
	case MergeEvidenceWriteTokenCheckRuns:
		note = "Reviewed using GitHub merge state, Actions workflow runs and commit statuses; Bugbot's check runs were read with the write token."
	default:
		return evidence
	}
	if evidence == "" {
		return note
	}
	// Signal allows maxNote Unicode scalars. Reserve room for the fixed sentence and its separator.
	prefix := []rune(evidence)
	limit := maxNote - 1 - len(note) // note is ASCII
	if len(prefix) > limit {
		prefix = append(prefix[:limit-1], '…')
	}
	return string(prefix) + " " + note
}

func setText(o Object, key, s string) {
	if s != "" {
		o[key] = s
	}
}
