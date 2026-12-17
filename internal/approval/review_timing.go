package approval

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type reviewTimingKey struct{}

// ReviewTiming belongs to the request goroutine. The vault worker does not touch it;
// a timed-out or cancelled wait is measured only until the caller stops waiting.
type ReviewTiming struct {
	Actions   int
	Deadline  bool // the current resolver selected a fixed deadline refusal
	Cancelled bool // cancellation was observed before the server's decision
	start     time.Time
	code      string
	vault     timingBucket
	vaultEnd  VaultTiming
	reads     [len(reviewSteps)]timingBucket
	bugbot    string // review's Bugbot evidence decision, or empty
	rollup    string
	intake    Action // the proposal type of a refused socket intake, or empty
}

var (
	bugbotEvidenceCodes = map[string]bool{"check_runs": true, "rollup": true, "review": true, "write_token_check_runs": true, "none": true}
	rollupCodes         = map[string]bool{"not_read": true, "absent": true, "forbidden": true, "nodes_refused": true, "incomplete": true, "complete": true, "unavailable": true, "unrecognised_reply": true}
)

// RecordReviewBugbot keeps the last when-ready merge review's Bugbot evidence
// decision and rollup classification. Only fixed codes are kept.
func RecordReviewBugbot(ctx context.Context, evidence, rollup string) {
	if t := ReviewTimingFrom(ctx); t != nil && bugbotEvidenceCodes[evidence] && rollupCodes[rollup] {
		t.bugbot, t.rollup = evidence, rollup
	}
}

func WithReviewTiming(ctx context.Context) (context.Context, *ReviewTiming) {
	t := &ReviewTiming{start: time.Now()}
	return context.WithValue(ctx, reviewTimingKey{}, t), t
}

func ReviewTimingFrom(ctx context.Context) *ReviewTiming {
	t, _ := ctx.Value(reviewTimingKey{}).(*ReviewTiming)
	return t
}

func MarkReviewDeadline(ctx context.Context) {
	if t := ReviewTimingFrom(ctx); t != nil {
		t.Deadline = true
	}
}

type VaultTiming uint8

const (
	VaultOK VaultTiming = iota
	VaultFailed
	VaultCutShort
	VaultTimeout
	VaultPanic
)

func (t *ReviewTiming) RecordVault(elapsed time.Duration, end VaultTiming) {
	t.vault.add(elapsed)
	if end <= VaultPanic {
		t.vaultEnd = max(t.vaultEnd, end)
	}
}

type timingBucket struct {
	n          int
	total, max time.Duration
}

func (b *timingBucket) add(d time.Duration) {
	b.n++
	b.total += d
	b.max = max(b.max, d)
}

func (b *timingBucket) merge(o timingBucket) {
	b.n += o.n
	b.total += o.total
	b.max = max(b.max, o.max)
}

// Merge adds one item's measurements, taken on its own goroutine and finished,
// to t. Callers merge items in batch order, so t keeps the last Bugbot codes.
func (t *ReviewTiming) Merge(item *ReviewTiming) {
	t.vault.merge(item.vault)
	t.vaultEnd = max(t.vaultEnd, item.vaultEnd)
	for i := range t.reads {
		t.reads[i].merge(item.reads[i])
	}
	if item.bugbot != "" {
		t.bugbot, t.rollup = item.bugbot, item.rollup
	}
}

type reviewStep struct{ label, token string }

const githubSteps = 13

// Translate only these local labels, never an HTTP path or a provider-supplied string.
var reviewSteps = [...]reviewStep{
	{"account", "account"}, {"pull request", "pull_request"}, {"reviews", "reviews"},
	{"branch rules", "branch_rules"}, {"base branch", "base_branch"}, {"check runs", "check_runs"},
	{"Actions runs", "actions_runs"}, {"commit statuses", "commit_statuses"}, {"pull request gates", "pull_request_gates"},
	{"repository", "repository"}, {"head branch", "head_branch"}, {"open pull requests", "open_pull_requests"},
	{"commit comparison", "commit_comparison"},
	{"auth.test", "auth_test"}, {"conversations.info", "conversations_info"},
	{"conversations.members", "conversations_members"}, {"users.info", "users_info"},
	{"conversations.history", "conversations_history"}, {"conversations.replies", "conversations_replies"},
}

func (t *ReviewTiming) RecordRead(label string, elapsed time.Duration) {
	for i, step := range reviewSteps {
		if step.label == label {
			t.reads[i].add(elapsed)
			return
		}
	}
}

func (t *ReviewTiming) readTotals(lo, hi int) (b timingBucket, slowest reviewStep) {
	for i := lo; i < hi; i++ {
		r := t.reads[i]
		if r.n != 0 && (b.n == 0 || r.max > b.max) {
			b.max, slowest = r.max, reviewSteps[i]
		}
		b.n += r.n
		b.total += r.total
	}
	return b, slowest
}

// Refused records only Beacon's fixed review codes, not an arbitrary error or detail.
func (t *ReviewTiming) Refused(code string) {
	if ValidPreflightCode(code) {
		t.code = code
	} else {
		t.code = ""
	}
}

// Intake marks the line as a socket intake of a known proposal type.
func (t *ReviewTiming) Intake(action Action) {
	if action.ParamsSchema() != nil {
		t.intake = action
	}
}

// IntakeRefused records a refused socket intake. The line always carries a code: one outside the fixed
// review vocabulary is logged as other.
func (t *ReviewTiming) IntakeRefused(action Action, code string) {
	t.Intake(action)
	t.code = "other"
	if ValidPreflightCode(code) {
		t.code = code
	}
}

// IntakeCancelled records an intake that stopped because the request or service was cancelled, whatever
// the handler then answered.
func (t *ReviewTiming) IntakeCancelled(action Action) {
	t.Intake(action)
	t.Cancelled = true
	t.code = IntakeCancelledCode
}

// IntakeCancelledCode is the fixed code of a cancelled intake line.
const IntakeCancelledCode = "cancelled"

// IntakeKey identifies a socket intake line by its fixed type, outcome and code, so identical lines can
// be coalesced. It is empty for review lines.
func (t *ReviewTiming) IntakeKey() string {
	if t.intake == "" {
		return ""
	}
	return string(t.intake) + " " + strconv.FormatBool(t.Cancelled) + " " + t.code
}

// ValidPreflightCode limits local logs and status to fixed Beacon codes. Every
// code admitted here also has an explanation for the person reviewing it.
func ValidPreflightCode(code string) bool { return PreflightExplanation(code) != "" }

func PreflightExplanation(code string) string { return preflightExplanations[code] }

const BugbotResultNotReadable = "bugbot_result_not_readable"
const BugbotUnreadableMessage = "Bugbot result not readable with this token"

var preflightExplanations = map[string]string{
	"account_mismatch":           "the token belongs to a different account.",
	"already_merged":             "pull request is already merged.",
	"base_changed":               "pull request base moved.",
	"base_missing":               "the base branch no longer exists.",
	BugbotResultNotReadable:      BugbotUnreadableMessage + ".",
	"busy":                       "Beacon is busy.",
	"changes_requested":          "changes requested.",
	"channel_archived":           "the Slack channel is archived.",
	"channel_not_found":          "Slack could not find the channel.",
	"check_evidence_local_only":  "this check evidence is not supported for Signal records.",
	"check_evidence_weaker":      "Beacon could not verify checks as strongly as approved.",
	"checkout_busy":              "checkout busy.",
	"checkout_changed":           "checkout changed.",
	"checkout_missing":           "the checkout could not be opened.",
	"checks_not_green":           "checks not passing.",
	"collector_unavailable":      "the collector is unavailable.",
	"continue_no_session":        "the earlier run has no session to continue.",
	"continue_other_target":      "the earlier run used a different checkout or worktree.",
	"continue_running":           "the earlier run has not finished.",
	"continue_unknown":           "Beacon could not find the earlier run.",
	"credential_unavailable":     "Beacon could not open the read credential.",
	"destination_changed":        "the destination changed.",
	"forbidden":                  "the token does not have permission to read what Beacon needs.",
	"gmail_headers_only":         "the Gmail grant can read headers only.",
	"head_missing":               "the head branch no longer exists.",
	"head_moved":                 "pull request head moved.",
	"invalid":                    "the request is invalid.",
	"mergeability_unknown":       "GitHub has not determined mergeability.",
	"message_too_long":           "the message is too long.",
	"metadata_refused":           "the provider refused the message metadata.",
	"missing_scope":              "the token is missing a required permission.",
	"model_unavailable":          "the requested model is unavailable.",
	"no_passkey":                 "no passkey is enrolled.",
	"no_rules_change":            "there is no change to the rules.",
	"not_a_user":                 "the token does not belong to a user account.",
	"not_checkout_worktree":      "the worktree does not belong to this checkout.",
	"not_configured":             "this action is not configured.",
	"not_found":                  "the provider could not find the requested resource. It may not be visible to this token.",
	"not_in_channel":             "the Slack account is not in the channel.",
	"not_mergeable":              "GitHub does not report a mergeable state.",
	"not_open":                   "the pull request is closed.",
	"login_shell_failed":         "your login shell did not give Beacon an environment within 20 seconds.",
	"opencode_missing":           "Beacon could not find OpenCode.",
	"opencode_unsafe":            "Beacon could not verify the configured OpenCode executable.",
	"pr_exists":                  "a pull request already exists for this head branch.",
	"private_list_invalid":       "the private list does not meet the rules requirements.",
	"rate_limited":               "the provider is limiting requests. Try again later.",
	"read_scope_not_allowed":     "the read token has permissions Beacon does not accept.",
	"repository_changed":         "the repository no longer matches the request.",
	"repository_not_configured":  "this repository is not enabled for the action.",
	"rules_changed":              "the saved rules changed since the request was made.",
	"rules_invalid":              "the proposed rules are invalid.",
	"rules_pending":              "another rules change is pending.",
	"selection_changed":          "the selected requests changed. Start the review again.",
	"sender_not_enrolled":        "the requested sender is not enrolled.",
	"slack_refused":              "Slack refused the request.",
	"slack_unavailable":          "Slack could not be reached or verified.",
	"stale":                      "the request has changed or expired. Start the review again.",
	"supervisor_not_ready":       "Beacon is not ready to start a run.",
	"thread_changed":             "the reply thread changed.",
	"thread_not_found":           "the reply thread could not be found.",
	"unauthorized":               "the provider did not accept the token.",
	"unavailable":                "Beacon could not complete the checks for this request.",
	"unknown_checkout":           "the requested checkout is not configured.",
	"visibility_unknown":         "Beacon could not verify who can see the destination.",
	"workspace_mismatch":         "the token belongs to a different workspace.",
	"worktree_backlink_invalid":  "Beacon could not verify the worktree’s link to its checkout.",
	"worktree_missing":           "the requested worktree could not be opened.",
	"worktree_outside_root":      "the worktree is outside the configured directory.",
	"worktree_root_unconfigured": "there is no worktree directory configured for this checkout.",
	"worktree_symlink":           "the worktree path contains a symbolic link.",
}

func (t *ReviewTiming) Line(ready bool) string {
	outcome := "refused"
	if t.Cancelled {
		outcome = "cancelled"
	} else if ready {
		outcome = "ok"
	}
	vault := [...]string{"ok", "failed", "cut_short", "timeout", "panic"}[t.vaultEnd]
	reads, slowest := t.readTotals(0, len(reviewSteps))
	line := fmt.Sprintf("review_preflight actions=%d vault_reads=%d vault_ms=%d vault_ms_max=%d vault=%s reads=%d read_ms=%d read_ms_max=%d step_max=%s batch_ms=%d outcome=%s code=%s",
		t.Actions, t.vault.n, t.vault.total.Milliseconds(), t.vault.max.Milliseconds(), vault,
		reads.n, reads.total.Milliseconds(), reads.max.Milliseconds(), slowest.token, time.Since(t.start).Milliseconds(), outcome, t.code)
	if t.bugbot != "" {
		line += " bugbot_evidence=" + t.bugbot + " rollup=" + t.rollup
	}
	if t.intake != "" {
		line += " intake=" + string(t.intake)
	}
	return line
}

func (t *ReviewTiming) TimeoutDetail() string {
	var detail strings.Builder
	fmt.Fprintf(&detail, "Vault %.1f s", t.vault.total.Seconds())
	github, slowGH := t.readTotals(0, githubSteps)
	if github.n != 0 {
		fmt.Fprintf(&detail, " · GitHub reads %.1f s (slowest: %s)", github.total.Seconds(), slowGH.label)
	}
	slack, slowSlack := t.readTotals(githubSteps, len(reviewSteps))
	if slack.n != 0 {
		fmt.Fprintf(&detail, " · Slack reads %.1f s (slowest: %s)", slack.total.Seconds(), slowSlack.label)
	}
	return detail.String()
}
