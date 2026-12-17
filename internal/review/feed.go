package review

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const feedPageSize = 25

type feedCursor struct {
	millis, seq, watermark int64
}

func parseFeedCursor(query string) (feedCursor, bool) {
	var value string
	found := false
	// Malformed unrelated parameters must not invalidate the page or its cursor.
	for field := range strings.SplitSeq(query, "&") {
		key, raw, _ := strings.Cut(field, "=")
		if name, err := url.QueryUnescape(key); err != nil || name != "before" {
			continue
		}
		if found {
			return feedCursor{}, false
		}
		var err error
		value, err = url.QueryUnescape(raw)
		if err != nil || len(value) > 60 {
			return feedCursor{}, false
		}
		found = true
	}
	if !found {
		return feedCursor{}, true
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return feedCursor{}, false
	}
	millis, e1 := strconv.ParseInt(parts[0], 10, 64)
	seq, e2 := strconv.ParseInt(parts[1], 10, 64)
	watermark, e3 := strconv.ParseInt(parts[2], 10, 64)
	return feedCursor{millis, seq, watermark}, e1 == nil && e2 == nil && e3 == nil && seq > 0 && watermark >= seq
}

type feedRow struct {
	ID, Title, Agent, State, Reason string
	At                              time.Time
	When                            feedTimeText
	Badge                           string
	seq                             int64
	Previous                        []feedStep
	Run                             *runRow
	Content                         feedContent
	WindowEvent, UnderWindow        bool
}

type feedStep struct {
	State string
	When  feedTimeText
}

func (r feedRow) Summary() rowSummary {
	title := r.Title
	meta := r.When.Relative
	if r.Run != nil {
		title = joinSummary(title, r.Run.Checkout)
		meta = joinSummary(r.Run.Model, r.Run.Duration, r.Run.Spend)
	}
	if r.Agent != "" {
		meta = joinSummary(meta, "requested by "+r.Agent+" (claimed)")
	}
	return rowSummary{Title: title, Meta: summaryText(meta), State: r.State, Badge: r.Badge, When: r.When}
}

func (r feedRow) Description() string {
	return joinSummary(displaySummaryText(r.Content.FailureLabel), displaySummaryText(r.Content.Excerpt), displaySummaryText(r.Reason))
}

func incomingPage(snapshot approval.IncomingSnapshot, at time.Time, before feedCursor, githubOrigin string) ([]feedRow, string) {
	items := snapshot.Items
	watermark := snapshot.LastSeq
	if before.seq != 0 {
		watermark = before.watermark
		// The exclusive key is the boundary as seen on the previous page, not the
		// movable item. New or changed items belong to a fresh visit to the feed,
		// even if the wall clock went backwards since that visit began.
		items = slices.DeleteFunc(items, func(item approval.IncomingItem) bool {
			ms := item.Changed.At.UnixMilli()
			return item.Seq > watermark || ms > before.millis || ms == before.millis && item.Seq >= before.seq
		})
	}
	slices.SortFunc(items, func(a, b approval.IncomingItem) int {
		return newestChange(a.Changed.At, b.Changed.At, a.Seq, b.Seq)
	})
	var next string
	if len(items) > feedPageSize {
		items = items[:feedPageSize]
		last := items[len(items)-1]
		next = fmt.Sprintf("%d.%d.%d", last.Changed.At.UnixMilli(), last.Seq, watermark)
	}
	rows := make([]feedRow, 0, len(items))
	for _, item := range items {
		rows = append(rows, makeFeedRow(item, at, githubOrigin))
	}
	return rows, next
}

func newestChange(a, b time.Time, seqA, seqB int64) int {
	return cmp.Or(b.Compare(a), cmp.Compare(seqB, seqA))
}

func makeFeedRow(item approval.IncomingItem, at time.Time, githubOrigin string) feedRow {
	if e := item.WindowEvent; e != nil {
		row := feedRow{At: e.At, seq: e.Seq, When: displayFeedTime(e.At, at), WindowEvent: true,
			Title: "Approve-all opened", State: "Opened", Badge: "progress"}
		if e.End != "" {
			row.Title, row.State, row.Badge = "Approve-all ended: "+windowEndLabel(e.End), "Ended", "done"
			if e.End == approval.WindowTripwire {
				row.Badge = "problem"
			}
		}
		return row
	}
	underWindow := item.WindowSequence != 0
	row := feedRow{ID: item.ID, Title: incomingTitle(item), Agent: item.Agent, Reason: item.Reason, At: item.Changed.At, seq: item.Seq,
		When: displayFeedTime(item.Changed.At, at), State: proposalStateLabel(item.Type, item.Changed.State, underWindow), Badge: stateBadge(item), Content: itemContent(item, githubOrigin),
		UnderWindow: underWindow && item.Changed.State != "approved"}
	if item.Run != nil {
		run := formatRun(*item.Run, at)
		row.Run = &run
	}
	if item.Permit != nil {
		_, row.Reason = commandSummary(item.Permit)
	}
	if item.Queued {
		row.State = "Approved · queued: checkout in use"
	}
	for i, step := range item.Steps {
		if i == len(item.Steps)-1 && step.State == item.Changed.State && step.At.Equal(item.Changed.At) {
			break
		}
		row.Previous = append(row.Previous, feedStep{State: proposalStateLabel(item.Type, step.State, underWindow), When: displayFeedTime(step.At, at)})
	}
	return row
}

func proposalStateLabel(kind approval.Action, state string, underWindow bool) string {
	if state == "approved" && underWindow {
		return "Approved by approve-all"
	}
	return timelineStateLabel(kind, state)
}

func stateBadge(item approval.IncomingItem) string {
	switch item.Changed.State {
	case "pending", "needs_reapproval":
		return "waiting"
	case "approved", "started", "waiting", string(approval.RunnerWorking), string(approval.RunnerWaiting):
		return "progress"
	case "executed":
		if item.Run != nil {
			return "progress" // execution confirms launch, not the run outcome
		}
		return "done"
	case "declined", "withdrawn", "merged_otherwise", "closed", string(approval.RunnerFinished):
		return "done"
	default:
		return "problem" // expired, failed, stalled or unknown
	}
}

func incomingTitle(item approval.IncomingItem) string {
	if m := item.Merge; m != nil {
		return fmt.Sprintf("Merge %s #%d → %s", m.Repo, m.Number, m.Base)
	}
	if p := item.Slack; p != nil {
		if item.Changed.State == "executed" {
			return "Posted in Slack " + p.Conversation + " · " + p.Visibility.Label() + " · " + p.Workspace
		}
		return slackTitle(p.Conversation, p.Visibility, p.Workspace)
	}
	if item.SlackChannel != "" {
		return "Posted in Slack · " + item.SlackChannel
	}
	if item.Type == approval.Run && item.Run == nil && item.ProposedCheckout != "" {
		return "Run an agent · " + item.ProposedCheckout
	}
	if item.Permit != nil {
		title, _ := commandSummary(item.Permit)
		return summaryText(title)
	}
	return actionName(item.Type)
}

func actionStateLabel(state string) string {
	switch state {
	case "pending":
		return "Requested"
	case "waiting":
		return "Waiting for merge gates"
	case "needs_reapproval":
		return "Needs reapproval"
	case "blocked":
		return "Blocked"
	case "approved":
		return "Approved"
	case "started":
		return "Started"
	case "executed":
		return "Executed"
	case "failed":
		return "Failed"
	case approval.HubSpotPartial:
		return "Draft incomplete"
	case "outcome_unknown":
		return "Outcome unknown"
	case "declined":
		return "Declined"
	case "expired":
		return "Expired"
	case "withdrawn":
		return "Withdrawn"
	case "merged_otherwise":
		return "Merged elsewhere"
	case "closed":
		return "Pull request closed"
	case approval.RunRefused:
		return "Refused"
	default:
		return "Unknown state"
	}
}

type runRow struct {
	Checkout, Model, Duration, Spend string
}

func formatRun(summary approval.RunSummary, at time.Time) runRow {
	end := summary.At
	running := summary.Running()
	if running {
		end = at
	}
	row := runRow{Checkout: summary.Checkout, Model: summary.Model, Duration: "Unavailable", Spend: "Not reported"}
	if !summary.LaunchedAt.IsZero() && !end.Before(summary.LaunchedAt) {
		row.Duration = "<1s"
		if elapsed := end.Sub(summary.LaunchedAt); elapsed >= time.Second {
			row.Duration = elapsed.Truncate(time.Second).String()
		}
	}
	if running {
		row.Duration += " (running)"
	}
	switch {
	case summary.SpendUSD >= 0.01:
		row.Spend = fmt.Sprintf("$%.2f", summary.SpendUSD)
	case summary.SpendUSD > 0:
		row.Spend = "<$0.01"
	}
	return row
}

func timelineStateLabel(kind approval.Action, state string) string {
	if kind != approval.Run {
		return actionStateLabel(state)
	}
	switch state {
	case "executed":
		return "Launch confirmed"
	case string(approval.RunnerWorking):
		return "Running"
	case string(approval.RunnerWaiting):
		return "Waiting for input"
	case string(approval.RunnerStalled):
		return "Stalled"
	case string(approval.RunnerFinished):
		return "Finished"
	case string(approval.RunnerFailed):
		return "Failed"
	case "failed":
		return "Launch failed"
	case "outcome_unknown":
		return "Launch unknown"
	default:
		return actionStateLabel(state)
	}
}
