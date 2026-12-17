package approval

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

type IncomingStep struct {
	State string
	At    time.Time
}

// IncomingItem is one proposal's lifecycle, with the current runner summary on the same
// item after a run launch or launch attempt. Only homepage display fields cross this boundary.
type IncomingItem struct {
	ID, Agent string
	Type      Action
	Steps     []IncomingStep // action transitions in journal order
	Changed   IncomingStep   // current displayed state, which may be from the runner
	Seq       int64          // sequence of Changed, for timestamp ties and paging

	Merge                           *IncomingMerge
	Slack                           *IncomingSlack
	Run                             *RunSummary
	ProposedCheckout, ProposedModel string
	Excerpt, Reason, FailureCode    string
	FailureLabel                    string // fixed application text, never a provider response or result detail
	SlackChannel, SlackTS           string
	SlackSpecial                    bool
	BatchEligible, WindowEligible   bool
	WindowSequence                  int64
	WindowEvent                     *WindowEvent
	Permit                          Object // a command permit's parsed command, for the row's title and summary
	Queued                          bool   // an approved run waiting for its checkout
}

type IncomingMerge struct {
	Repo, Base, Origin, Commit string
	Number                     int64
	MergeDisplay
	LabelState   MergeLabelState
	LabelFailure MergeLabelCode
	LabelRetry   bool
	head         string // used only to join display sidecar data by pin
}

type IncomingSlack struct {
	Conversation, Workspace string
	Visibility              SlackVisibility
}

type IncomingSnapshot struct {
	Items   []IncomingItem // proposal order, including pending actions
	LastSeq int64
}

type incomingDraft struct {
	merge                            *IncomingMerge
	excerpt, reason, checkout, model string
	special                          bool
}

var slackSpecial = regexp.MustCompile(`(?i)<!((here|channel|everyone)([>|])|subteam\^)|\B@(here|channel|everyone)\b`)

func projectDraft(p Proposal) (d incomingDraft) {
	// The reason is the agent's local statement, never text from sealed delivery.
	if p.Type != Rules {
		d.reason = reasonExcerpt(p.Reason)
	}
	switch p.Type {
	case Merge:
		repo, base, number := text(p.Params, "repo"), text(p.Params, "base"), p.Params["number"]
		if MergeRepository(repo) && paramsSchemas[Merge]["base"].matches(base) && positive.matches(number) {
			d.merge = &IncomingMerge{Repo: repo, Base: displayExcerpt(base, 1, 80), Number: number.(int64), head: text(p.Params, "head")}
			if p.MergeLabel != nil {
				d.merge.MergeDisplay = p.MergeLabel.Clean()
			}
		}
	case Post:
		body := normalizeDisplay(text(p.Params, "text"))
		d.special = slackSpecial.MatchString(body)
		d.excerpt = draftExcerpt(body, 4, 640)
	case Run:
		d.excerpt = draftExcerpt(normalizeDisplay(text(p.Params, "prompt")), 1, 240)
		d.checkout, d.model = runDisplayParam(p.Params, "checkout"), runDisplayParam(p.Params, "model")
		d.model = displayExcerpt(d.model, 1, modelMax)
	}
	return d
}

var runnerExitCode = regexp.MustCompile(`^(exit|signal)_[0-9]{1,3}$`)

// Only application-defined codes may escape to the homepage, not arbitrary strings that
// happen to satisfy the journal's status-code grammar (or older, less constrained records).
func incomingFailureCode(code string, runner bool) string {
	switch code {
	case "account_mismatch", "already_merged", "base_changed", "busy", "changes_requested", "channel_archived", "channel_not_found",
		"check_evidence_weaker", "checkout_busy", "checkout_changed", "checkout_missing", "checks_not_green", "credential_unavailable",
		"continue_unknown", "continue_running", "continue_other_target", "continue_no_session",
		"destination_changed", "forbidden", "head_moved", "interrupted", "launch_failed", "login_shell_failed", "mergeability_unknown", "merged_otherwise", "message_too_long",
		"metadata_refused", "missing_scope", "model_unavailable", "not_a_user", "not_configured", "not_found", "not_in_channel", "not_launched",
		"not_mergeable", "not_merged", "not_open", "opencode_missing", "opencode_unsafe", "output_changed", "output_too_large", "output_unavailable",
		"rate_limited", "read_scope_not_allowed", "rejected", "repository_changed", "same_credential", "slack_refused", "slack_unavailable", "stopped",
		"stopped_at_quit", "supervisor_ended", "supervisor_not_ready", "supervisor_unavailable", "thread_not_found", "unavailable",
		"unknown_checkout", "visibility_unknown", "workspace_mismatch", "collector_unavailable", "gmail_headers_only", "rules_changed",
		"rules_invalid", "rules_pending", "private_list_invalid", "not_applied":
		return code
	// Window reasons are display-only diagnostics, not provider result errors.
	case "asked", "audit_unavailable", "attribution_unavailable", "before_open", "binding_unavailable",
		"coalition_history_unavailable", "coalition_self_check_failed", "outside_session", "peer_changed",
		"peer_coalition_unavailable", "peer_not_holder", "run", "service_coalition_unavailable",
		"unsupported", "untracked_service_this_boot",
		"ended_by_person", "expired", "locked", "pairing_changed", "passkey_reset", "replaced", "restart",
		"settings_changed", "tripwire", "vault_changed":
		return code
	}
	if runner && runnerExitCode.MatchString(code) {
		return code
	}
	return "other"
}

// Incoming snapshots committed action states under one lock, with the same expiry sweep
// as Pending. It does not read run files, inspect processes, or expose full proposals or results.
func (j *Journal) Incoming(at time.Time) (IncomingSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return IncomingSnapshot{}, err
	}
	out := IncomingSnapshot{Items: make([]IncomingItem, 0, len(j.order)), LastSeq: j.lastSeq}
	for _, s := range j.order {
		item := IncomingItem{ID: s.ID, Type: s.Type, Steps: slices.Clone(s.incomingSteps),
			Changed: s.incomingSteps[len(s.incomingSteps)-1], Seq: s.incomingSeq, WindowSequence: s.WindowSequence,
			BatchEligible: s.BatchEligible(), WindowEligible: s.WindowEligible()}
		draft := s.incomingDraft
		item.Excerpt, item.SlackSpecial = draft.excerpt, draft.special
		item.Reason = draft.reason
		if s.Type == CommandPermit {
			// The gate's fixed reason says it is holding the command, which is wrong once answered.
			item.Permit, item.Reason = cloneParams(s.Params), ""
			if s.WindowAuto {
				item.WindowSequence = s.ClickWindow // listed with approve-all's dispatches (DEC-124)
			}
		}
		if s.Type != Rules {
			item.Agent = displayExcerpt(normalizeDisplay(s.Agent), 1, 200)
		}
		item.ProposedCheckout, item.ProposedModel = draft.checkout, draft.model
		if draft.merge != nil {
			merge := *draft.merge
			if s.Frozen != nil {
				merge.Origin = s.Frozen.Origin
			}
			if s.Status == "executed" && s.Outcome != nil &&
				(s.Outcome.ConfirmedBy == "reply" || s.Outcome.ConfirmedBy == "read_back") && mergeNative.matches(s.Outcome.Native) {
				merge.Commit = strings.TrimPrefix(s.Outcome.Native, "github:merge:")
			}
			item.Merge = &merge
		}
		if s.Type != Rules && s.Status == "failed" && s.Outcome != nil {
			code := s.Outcome.Error
			if s.Type == PRCreate {
				// PR creation has its own allowlist, including bounded HTTP status codes.
				item.FailureCode = "other"
				if label := prCreateFailureLabel(code); label != "" {
					item.FailureCode, item.FailureLabel = code, label
				}
			} else {
				item.FailureCode = incomingFailureCode(code, false)
			}
		}
		if s.Status == RunRefused {
			item.FailureCode = incomingFailureCode(s.TransitionReason, false)
		}
		if s.Type == Run && s.Status == "approved" && s.runQueued {
			item.Queued = true
		}
		if s.Type == Post && s.Status == "executed" && s.Outcome != nil &&
			(s.Outcome.ConfirmedBy == "reply" || s.Outcome.ConfirmedBy == "read_back") && slackNative.matches(s.Outcome.Native) {
			channel, ts, _ := strings.Cut(strings.TrimPrefix(s.Outcome.Native, "slack:message:"), ":")
			if channel == text(s.Params, "channel") {
				item.SlackChannel, item.SlackTS = channel, ts
			}
		}
		if run, ok := s.runSummary(); ok {
			run.Model = displayExcerpt(run.Model, 1, modelMax)
			item.Run, item.Changed, item.Seq = &run, IncomingStep{State: run.State, At: run.At}, run.seq
			if run.State == string(RunnerFailed) {
				item.FailureCode = incomingFailureCode(s.RunOutcome.Error, true)
			}
		} else {
			if s.Type == Post && s.Slack != nil {
				item.Slack = &IncomingSlack{Conversation: displayExcerpt(normalizeDisplay(s.Slack.Conversation), 1, 200),
					Workspace:  displayExcerpt(normalizeDisplay(s.Slack.WorkspaceLabel), 1, 80),
					Visibility: s.Slack.Visibility}
			}
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}
