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
	q, err := url.ParseQuery(query)
	if err != nil {
		return feedCursor{}, false
	}
	values, ok := q["before"]
	if !ok {
		return feedCursor{}, true
	}
	if len(values) != 1 || len(values[0]) > 60 {
		return feedCursor{}, false
	}
	parts := strings.Split(values[0], ".")
	if len(parts) != 3 {
		return feedCursor{}, false
	}
	millis, e1 := strconv.ParseInt(parts[0], 10, 64)
	seq, e2 := strconv.ParseInt(parts[1], 10, 64)
	watermark, e3 := strconv.ParseInt(parts[2], 10, 64)
	return feedCursor{millis, seq, watermark}, e1 == nil && e2 == nil && e3 == nil && seq > 0 && watermark >= seq
}

type feedRow struct {
	ID, Title, Agent, State string
	At                      time.Time
	Previous                []approval.IncomingStep
	Run                     *runRow
}

func incomingPage(snapshot approval.IncomingSnapshot, at time.Time, before feedCursor) ([]feedRow, string) {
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
		return cmp.Or(b.Changed.At.Compare(a.Changed.At), cmp.Compare(b.Seq, a.Seq))
	})
	var next string
	if len(items) > feedPageSize {
		items = items[:feedPageSize]
		last := items[len(items)-1]
		next = fmt.Sprintf("%d.%d.%d", last.Changed.At.UnixMilli(), last.Seq, watermark)
	}
	rows := make([]feedRow, 0, len(items))
	for _, item := range items {
		row := feedRow{ID: item.ID, Title: incomingTitle(item), Agent: item.Agent, At: item.Changed.At,
			State: actionStateLabel(item.Changed.State), Previous: item.Steps}
		if item.Run != nil {
			run := formatRun(*item.Run, at)
			row.Run, row.State = &run, runStateLabel(item.Run.State)
		}
		if item.Steps[len(item.Steps)-1].State == item.Changed.State {
			row.Previous = row.Previous[:len(row.Previous)-1]
		}
		rows = append(rows, row)
	}
	return rows, next
}

func incomingTitle(item approval.IncomingItem) string {
	if p := item.Slack; p != nil {
		return slackTitle(p.Conversation, p.Visibility, p.Workspace)
	}
	return actionName(item.Type)
}

func actionStateLabel(state string) string {
	switch state {
	case "pending":
		return "Requested"
	case "approved":
		return "Approved"
	case "started":
		return "Started"
	case "executed":
		return "Executed"
	case "failed":
		return "Failed"
	case "outcome_unknown":
		return "Outcome unknown"
	case "declined":
		return "Declined"
	case "expired":
		return "Expired"
	case "withdrawn":
		return "Withdrawn"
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

func runStateLabel(state string) string {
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
		return "Unknown state"
	}
}
