package approval

import (
	"context"
	"fmt"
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

type reviewStep struct{ label, token string }

const githubSteps = 9

// Translate only these local labels, never an HTTP path or a provider-supplied string.
var reviewSteps = [...]reviewStep{
	{"account", "account"}, {"pull request", "pull_request"}, {"reviews", "reviews"},
	{"branch rules", "branch_rules"}, {"base branch", "base_branch"}, {"check runs", "check_runs"},
	{"Actions runs", "actions_runs"}, {"commit statuses", "commit_statuses"}, {"pull request gates", "pull_request_gates"},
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

// ValidPreflightCode limits local logs and status to fixed Beacon codes.
func ValidPreflightCode(code string) bool {
	switch code {
	case "account_mismatch", "already_merged", "base_changed", "busy", "changes_requested", "channel_archived",
		"channel_not_found", "checkout_busy", "checkout_changed", "checkout_missing", "checks_not_green", "credential_unavailable",
		"collector_unavailable", "continue_unknown", "continue_running", "continue_other_target", "continue_no_session",
		"destination_changed", "head_moved", "mergeability_unknown", "message_too_long", "metadata_refused", "missing_scope", "model_unavailable",
		"gmail_headers_only", "no_passkey", "no_rules_change", "not_a_user", "not_configured", "not_in_channel", "not_mergeable", "not_open", "opencode_missing", "opencode_unsafe",
		"private_list_invalid", "rules_changed", "rules_invalid", "rules_pending",
		"rate_limited", "read_scope_not_allowed", "repository_changed", "selection_changed", "slack_refused", "slack_unavailable",
		"sender_not_enrolled", "supervisor_not_ready", "thread_not_found", "thread_changed", "unavailable", "unknown_checkout", "visibility_unknown", "workspace_mismatch",
		"base_missing", "check_evidence_local_only", "check_evidence_weaker", "forbidden", "head_missing", "invalid", "not_checkout_worktree", "not_found", "pr_exists", "repository_not_configured", "stale",
		"unauthorized", "worktree_backlink_invalid", "worktree_missing", "worktree_outside_root", "worktree_root_unconfigured", "worktree_symlink":
		return true
	}
	return false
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
	return fmt.Sprintf("review_preflight actions=%d vault_reads=%d vault_ms=%d vault_ms_max=%d vault=%s reads=%d read_ms=%d read_ms_max=%d step_max=%s batch_ms=%d outcome=%s code=%s",
		t.Actions, t.vault.n, t.vault.total.Milliseconds(), t.vault.max.Milliseconds(), vault,
		reads.n, reads.total.Milliseconds(), reads.max.Milliseconds(), slowest.token, time.Since(t.start).Milliseconds(), outcome, t.code)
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
