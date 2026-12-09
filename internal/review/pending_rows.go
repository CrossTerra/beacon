package review

import (
	"fmt"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type sourceFailure struct{ Name, Capability string }

type rowSummary struct {
	Title, Meta, State, Badge string
	When                      feedTimeText
	Age                       bool
}

type pendingRow struct {
	rowSummary
	ID, URL, Fragment string
	Detail            *detail
	MergeContext      *feedContent
	Question          *questionCard
	Restriction       *restrictionRowContent
	RequiresPasskey   bool
	Select            bool
	reapproval        bool
	expires, opened   time.Time
}

type restrictionRowContent struct {
	Stem, Handle, Origin, CSRF string
	CanChange                  bool
}

func (r pendingRow) Summary() rowSummary { return r.rowSummary }

// If an individual view cannot be loaded, use only the journal's feed summary.
// A summary-only row deliberately has neither approval controls nor batch selection.
func pendingSummaryOnly(item approval.IncomingItem, at time.Time, githubOrigin string) pendingRow {
	row := makeFeedRow(item, at, githubOrigin)
	summary := row.Summary()
	meta := joinSummary(row.Content.FailureLabel, row.Content.Excerpt, row.Reason)
	if row.Run != nil {
		meta = joinSummary(summary.Meta, meta)
	}
	if row.Agent != "" {
		meta = joinSummary(meta, "requested by "+row.Agent+" (claimed)")
	}
	if meta != "" {
		summary.Meta = summaryText(meta)
	}
	summary.Age = true
	opened := item.Changed.At
	if len(item.Steps) != 0 {
		opened = item.Steps[0].At
	}
	return pendingRow{rowSummary: summary, ID: item.ID, URL: "/p/" + item.ID,
		reapproval: item.Changed.State == "needs_reapproval", opened: opened}
}

func comparePending(a, b pendingRow) int {
	if a.reapproval != b.reapproval {
		if a.reapproval {
			return -1
		}
		return 1
	}
	knownFirst := func(a, b time.Time) int {
		if a.IsZero() && !b.IsZero() {
			return 1
		}
		if !a.IsZero() && b.IsZero() {
			return -1
		}
		return a.Compare(b)
	}
	if cmp := knownFirst(a.expires, b.expires); cmp != 0 {
		return cmp
	}
	return knownFirst(a.opened, b.opened)
}

func actionRow(v approval.View, item approval.IncomingItem, at time.Time) pendingRow {
	row := pendingRow{ID: item.ID, URL: "/p/" + item.ID, expires: v.ExpiresAt, opened: v.ProposedAt,
		reapproval: v.Status == "needs_reapproval", rowSummary: rowSummary{
			Title: actionName(v.Type), State: actionStateLabel(v.Status), Badge: "waiting", When: displayFeedTime(v.ProposedAt, at), Age: true,
		}}
	param := func(key string) string {
		text, _ := v.Params[key].(string)
		return summaryText(text)
	}
	switch v.Type {
	case approval.Merge:
		if m := item.Merge; m != nil {
			row.Title = fmt.Sprintf("Merge · %s#%d", m.Repo, m.Number)
			head := param("head")
			row.Meta = fmt.Sprintf("into %s at %.7s · %s", m.Base, head, param("method"))
			if v.WhenReady() {
				row.Meta += " · when ready, by " + displayFeedTime(v.ExpiresAt, at).Local
			}
		}
	case approval.PRCreate:
		row.Title = "Open a pull request · " + param("repo")
		row.Meta = param("head") + " → " + param("base") + " · title (author’s text): " + param("title")
	case approval.Post:
		if sl := item.Slack; sl != nil {
			row.Title = "Post to Slack · " + sl.Conversation + " (" + sl.Workspace + ")"
		} else {
			row.Title = "Post to Slack · " + param("channel") + " (" + param("workspace") + ")"
		}
		row.Meta = "top level"
		if v.Params["thread_ts"] != nil {
			row.Meta = "in thread"
		}
		row.Meta = joinSummary(row.Meta, summaryText(item.Excerpt))
	case approval.GmailSend:
		subject := param("subject")
		if subject == "" {
			subject = "(no subject specified)"
		}
		row.Title = "Send mail · " + subject
		var n int
		for _, key := range []string{"to", "cc", "bcc"} {
			addresses, _ := v.Params[key].([]any)
			n += len(addresses)
		}
		account := "account checked at review"
		if v.Gmail != nil && v.Gmail.Account != "" {
			account = "from " + summaryText(v.Gmail.Account)
		}
		row.Meta = fmt.Sprintf("to %d recipients (Bcc counted) · %s", n, account)
	case approval.Run:
		row.Title = "Run an agent · " + item.ProposedCheckout
		mode := "new run"
		if param("continue") != "" {
			mode = "continues a run"
		}
		row.Meta = joinSummary(item.ProposedModel, mode, summaryText(item.Excerpt))
	case approval.Rules:
		row.Title = "Change your rules"
		row.Meta = "Changes and any widening checked at review"
	}
	if item.Agent != "" {
		row.Meta = joinSummary(row.Meta, "requested by "+item.Agent+" (claimed)")
	}
	row.Title, row.Meta = summaryText(row.Title), summaryText(row.Meta)
	return row
}

func draftRow(ask approval.PlaybookAsk, at time.Time, dispositions bool) pendingRow {
	opened := approval.IDTime(ask.ID, "evt")
	path := "/playbook/" + ask.Scope
	meta := joinSummary("Untrusted title · proposed, not a rule", ask.Proposer)
	if dispositions {
		meta = joinSummary("Publish or decline", meta)
	}
	return pendingRow{ID: ask.ID, URL: path + "#" + ask.ID, Fragment: path + "?draft=" + ask.ID, opened: opened,
		rowSummary: rowSummary{Title: joinSummary("Playbook draft", ask.Scope, visibleText(ask.Title)),
			Meta:  meta,
			State: "Draft", Badge: "waiting", When: displayFeedTime(opened, at), Age: true}}
}

func questionRow(q questionCard, at time.Time) pendingRow {
	row := pendingRow{ID: q.ID, Question: &q, opened: q.OpenedAt, rowSummary: rowSummary{
		Title: "Question", State: "Waiting", Badge: "waiting", When: displayFeedTime(q.OpenedAt, at), Age: true,
	}}
	if q.Sealed {
		row.Meta = "Sealed — answer in Signal"
		return row
	}
	if len(q.Prompts) != 0 {
		row.Title = joinSummary(row.Title, visibleText(q.Prompts[0].Header))
	}
	row.Meta = joinSummary(visibleText(q.Asker), visibleText(q.ThreadTitle), "agent's text, untrusted")
	return row
}

func restrictionRow(stem, handle, origin, csrf string, canChange bool) pendingRow {
	return pendingRow{ID: "restriction-" + stem, Restriction: &restrictionRowContent{stem, handle, origin, csrf, canChange},
		rowSummary: rowSummary{Title: "Confirm a private prefix · " + stem + "*", Meta: "for @" + handle + " at " + origin,
			State: "Waiting", Badge: "waiting"}}
}

func joinSummary(parts ...string) string {
	out := ""
	for _, part := range parts {
		if part != "" {
			if out != "" {
				out += " · "
			}
			out += part
		}
	}
	return out
}

func summaryText(s string) string {
	if end := strings.IndexAny(s, "\r\n\u0085\u2028\u2029"); end >= 0 {
		s = s[:end]
	}
	return displaySummaryText(s)
}

func displaySummaryText(s string) string {
	s = approval.RedactDisplayTokens(approval.StripDisplayControls(s))
	return strings.Join(strings.Fields(s), " ")
}
