// Package logs writes Beacon's log: JSON lines with fixed event names.
//
// A log line never holds item content, a rule's match on content, a key, a token, a request body or an error's
// text. The attribute helpers below take only counts, source names, outcomes, status codes, Signal's error codes and
// fixed reason codes, so a call site cannot pass content by accident.
package logs

import (
	"io"
	"log/slog"
	"regexp"
	"time"

	"github.com/CrossTerra/beacon/internal/signal"
)

// Event is a log event name. Every name Beacon logs is declared here.
type Event string

// Events.
const (
	RunStarted      Event = "run_started"
	RunFinished     Event = "run_finished"
	CollectFailed   Event = "collect_failed"
	Collected       Event = "collected"
	ItemInvalid     Event = "item_invalid"
	ProjectFailed   Event = "project_failed"
	Decided         Event = "decided"
	LeaseHeld       Event = "lease_held"
	LeaseNotHeld    Event = "lease_not_held"
	LeaseFailed     Event = "lease_failed"
	SendResult      Event = "send_result"
	SendStopped     Event = "send_stopped"
	DryRunNoSending Event = "dry_run"
	LeaseExpired    Event = "lease_expired"
	RunFailed       Event = "run_failed"
	// RunStopped is a poll loop that exited after SIGTERM. It is not a failure.
	RunStopped Event = "run_stopped"
	// Retry is the summary of beacon outbox retry. Its attributes are counts only.
	Retry Event = "retry"
	// Withheld is a personal source whose send items were held or not recorded, because its subject prefix is not
	// restricted in Signal or the restrictions could not be read.
	Withheld Event = "withheld"
	// HistoryGap is a source that could not read every change since its cursor, and re-read what it could.
	HistoryGap Event = "history_gap"
	// ReadCut is a source whose read stopped at its limit, so older items in its window were not read.
	ReadCut Event = "read_cut"
	// ReadPaused is a source whose read stopped at a rate limit and will continue next pass. Not a failure.
	ReadPaused Event = "read_paused"
	// RateLimited is what an API said when its rate limit stopped a source: the status, the API's reason code, the
	// Retry-After it named, and the units the source had spent in the last minute when it keeps a budget.
	RateLimited Event = "rate_limited"
	// RestrictionsUnread is a send pass that could not read Signal's restricted prefixes.
	RestrictionsUnread Event = "restrictions_unread"
	// NamesUnavailable is a source that collected without display names: its token lacks the scopes
	// (names_scope), or a lookup failed (names_failed). Items carry no names or titles; nothing else changes.
	NamesUnavailable Event = "names_unavailable"
	// Retitled is a send pass's retitle of threads Beacon opened: counts only.
	Retitled Event = "retitled"
	// Sealed is how many items a pass decided to seal, by level: counts only (DEC-30).
	Sealed Event = "sealed"
	// Raised is how many items the local check or the subject floor raised: a count, never why (DEC-33, DEC-34).
	Raised Event = "raised"
	// SealHeld is how many items a pass held instead of sending, for body_needs_seal (DEC-32) or sensitive_shared
	// (DEC-33).
	SealHeld Event = "seal_held"
	// Woke is the machine waking from sleep: how long it slept, in seconds. Every source then makes a pass at once.
	Woke Event = "woke"
	// Coverage is a source's coverage snapshot written to Signal: the source, its status and Signal's answer.
	Coverage Event = "coverage"
	// StatusReport is a system snapshot delivery outcome, without the snapshot contents.
	StatusReport Event = "status_report"
	// HeartbeatFailed is a source's heartbeat lease that Signal did not renew, with a fixed reason.
	HeartbeatFailed Event = "heartbeat_failed"
)

// Reason is why something failed, as a fixed code. Errors are never logged as text: their text can name keys, paths
// and rule patterns.
type Reason string

// Reasons.
const (
	ReasonConfig         Reason = "config"
	ReasonSource         Reason = "source_failed"
	ReasonUnauthorized   Reason = "unauthorized"
	ReasonUnavailable    Reason = "unavailable"
	ReasonLeaseRefused   Reason = "lease_refused"
	ReasonLeaseExpired   Reason = "lease_expired"
	ReasonEgress         Reason = "egress_denied"
	ReasonLocked         Reason = "outbox_locked"
	ReasonState          Reason = "state_files"
	ReasonCredential     Reason = "credential_unavailable"
	ReasonVaultLocked    Reason = "vault_locked"
	ReasonVaultKey       Reason = "vault_key_missing"
	ReasonVault          Reason = "vault_unreadable"
	ReasonVaultAmbiguous Reason = "vault_ambiguous"
	ReasonCanceled       Reason = "canceled"
	ReasonInternal       Reason = "internal"
	ReasonRateLimit      Reason = "rate_limited"
	ReasonSourceAuth     Reason = "source_unauthorized"
	ReasonScope          Reason = "scope_denied"
	ReasonIdentity       Reason = "identity_mismatch"
	ReasonItem           Reason = "item_invalid"
	ReasonProject        Reason = "project_failed"
	// ReasonUnrestricted is a personal subject prefix Signal does not restrict: its events would be readable by
	// every reader key.
	ReasonUnrestricted Reason = "prefix_unrestricted"
	// ReasonUnconfirmed is a reported restriction the person has not confirmed locally.
	ReasonUnconfirmed Reason = "prefix_unconfirmed"
	// ReasonBindingMissing means the local Signal binding needed to check a personal subject is unavailable.
	ReasonBindingMissing Reason = "binding_missing"
	// ReasonRestrictionsUnknown is a pass that could not read Signal's restricted prefixes.
	ReasonRestrictionsUnknown Reason = "restrictions_unknown"
	// ReasonNoRead is a Signal key without the read scope, which listing the restrictions needs.
	ReasonNoRead Reason = "no_read_scope"
	// ReasonNamesScope is a source token without the scopes display names need.
	ReasonNamesScope Reason = "names_scope"
	// ReasonNamesFailed is a display name lookup that failed this pass.
	ReasonNamesFailed Reason = "names_failed"
	// ReasonBodyNeedsSeal is a personal body a rule would send plain: held instead (DEC-32).
	ReasonBodyNeedsSeal Reason = "body_needs_seal"
	// ReasonSensitiveShared is an item on a shared subject that would be sealed: Signal seals only a person's own
	// subjects, so it is held instead (DEC-33).
	ReasonSensitiveShared Reason = "sensitive_shared"
)

// Attr is a log attribute built by one of the helpers below.
type Attr struct{ a slog.Attr }

// Count is a number of things.
func Count(name string, n int) Attr { return Attr{slog.Int(name, n)} }

// Source is a source name from the config.
func Source(name string) Attr { return Attr{slog.String("source", name)} }

// Mode is the send mode.
func Mode(m string) Attr { return Attr{slog.String("mode", m)} }

// Outcome is a send outcome.
func Outcome(o string) Attr { return Attr{slog.String("outcome", o)} }

// Status is an HTTP status.
func Status(s int) Attr { return Attr{slog.Int("status", s)} }

// Code records an allowlisted Signal error code, or an empty field when there was no error.
func Code(c string) Attr {
	if c != "" {
		c = signal.SafeErrorCode(c)
	}
	return Attr{slog.String("code", c)}
}

// Period is a lease period number.
func Period(p int64) Attr { return Attr{slog.Int64("period", p)} }

// Until is a time.
func Until(t time.Time) Attr { return Attr{slog.Time("until", t)} }

// Kind is an outbox kind.
func Kind(k string) Attr { return Attr{slog.String("kind", k)} }

// LimitReason is an API's own rate-limit reason code. Anything but a short identifier is logged as "other", so a
// source cannot put text in the log through it.
func LimitReason(r string) Attr {
	if !limitReason.MatchString(r) {
		r = "other"
	}
	return Attr{slog.String("limit_reason", r)}
}

var limitReason = regexp.MustCompile(`^[A-Za-z_]{0,40}$`)

// RetryAfter is a Retry-After in whole seconds, rounded up; -1 when the answer named none.
func RetryAfter(d time.Duration) Attr {
	s := int64(-1)
	if d >= 0 {
		s = int64((d + time.Second - 1) / time.Second)
	}
	return Attr{slog.Int64("retry_after", s)}
}

// Family is the family of a request path a source's scope refused, as a template of fixed words and placeholders.
// Anything else is logged as "other", so a source cannot put a URL, a name or an id in the log through it.
func Family(f string) Attr {
	if !family.MatchString(f) {
		f = "other"
	}
	return Attr{slog.String("family", f)}
}

var family = regexp.MustCompile(`^[a-z][a-z_/{}-]{0,119}$`)

// CoverageStatus is a source's coverage status: ok, failing or limited. Anything else is logged as "other".
func CoverageStatus(s string) Attr {
	switch s {
	case "ok", "failing", "limited":
	default:
		s = "other"
	}
	return Attr{slog.String("status", s)}
}

// Millis is how long something took, in whole milliseconds, as "ms".
func Millis(d time.Duration) Attr { return Attr{slog.Int64("ms", d.Milliseconds())} }

// Seconds is a span of time in whole seconds.
func Seconds(name string, d time.Duration) Attr { return Attr{slog.Int64(name, int64(d/time.Second))} }

// Why is a failure's reason code.
func Why(r Reason) Attr { return Attr{slog.String("reason", string(r))} }

// Logger writes events.
type Logger struct{ l *slog.Logger }

// New returns a logger writing JSON lines to w.
func New(w io.Writer) *Logger {
	return &Logger{l: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))}
}

// Discard returns a logger that writes nothing.
func Discard() *Logger { return New(io.Discard) }

// Log writes one event.
func (l *Logger) Log(e Event, attrs ...Attr) {
	args := make([]any, 0, len(attrs))
	for _, a := range attrs {
		args = append(args, a.a)
	}
	l.l.Info(string(e), args...)
}
