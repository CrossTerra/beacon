package review

import (
	"fmt"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/service"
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
	Notice            *noticeRowContent
	Resume            *resumeCard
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
				if v.Frozen != nil && v.Frozen.MergeEvidence == approval.MergeEvidenceWriteTokenCheckRuns {
					row.Meta += " · Bugbot checked with the write token"
				}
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
	case approval.CommandPermit:
		row.Title, row.Meta = commandSummary(v.Params)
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

// noticeRowContent is fixed Beacon wording with counts, names and codes. It has no controls.
type noticeRowContent struct {
	Lines         []string
	Text, Command string
}

// deliveryRow names the blocked record by its fixed types and stop time only, never its content or refusal.
func deliveryRow(b approval.BlockedDelivery, at time.Time) pendingRow {
	how, cause := "how it stopped is unknown", "unknown"
	switch b.StoppedBy {
	case approval.StoppedByServer:
		how = "refused with HTTP " + b.StatusClass
		cause = how
	case approval.StoppedLocally:
		how = "Beacon stopped it before sending"
		cause = how
	}
	// The expanded body repeats every fact: a narrow summary line can clip the cause or the time.
	lines := []string{"Record type: " + b.Type}
	if b.Action != "" {
		lines = append(lines, "Action: "+string(b.Action))
	}
	lines = append(lines, "How it stopped: "+cause)
	if b.Since.IsZero() {
		lines = append(lines, "Stopped at: unknown")
	} else {
		lines = append(lines, "Stopped at: "+b.Since.UTC().Format(time.RFC3339))
	}
	row := pendingRow{ID: "record-delivery", opened: b.Since, rowSummary: rowSummary{
		Title: "Record delivery to Signal is blocked", Meta: joinSummary("at "+b.Type, string(b.Action), how),
		State: "Blocked", Badge: "problem",
	}, Notice: &noticeRowContent{Lines: lines,
		Text:    "Delivery stopped at this record, and every later record waits in order. " + approval.RecordDeliveryGuidance(b.StoppedBy),
		Command: "beacon act resume-delivery",
	}}
	if !b.Since.IsZero() {
		row.When, row.Age = displayFeedTime(b.Since, at), true
	} else {
		row.Meta = joinSummary(row.Meta, "stop time unknown")
	}
	return row
}

var heldReasonLabels = map[string]string{
	service.HeldRule:               "held by a hold rule",
	service.HeldUnlabelled:         "no recorded reason (a failed projection, or an older row)",
	service.HeldBodyNeedsSeal:      "a body that would leave unsealed",
	service.HeldSensitiveShared:    "a private-list match on a shared subject",
	service.WithheldUnrestricted:   "prefix not restricted in Signal",
	service.WithheldUnconfirmed:    "prefix not confirmed in Beacon",
	service.WithheldBindingMissing: "Signal pairing not verified",
}

// heldRow counts the hold queue by source and reason. It shows no keys, rules or content. When the pass record's
// breakdown is incomplete, each listed pair is still exact, but a source's subtotal may be missing pairs, so
// subtotals are labelled as lower bounds and the unlisted remainder is shown.
func heldRow(h service.Held) pendingRow {
	bySource := map[string]int{}
	var sources []string
	listed := 0
	lines := make([]string, 0, len(h.By)+1)
	for _, c := range h.By {
		if bySource[c.Source] == 0 {
			sources = append(sources, c.Source)
		}
		bySource[c.Source] += c.Items
		listed += c.Items
		lines = append(lines, fmt.Sprintf("%s: %d, %s (%s)", c.Source, c.Items, heldReasonLabels[c.Reason], c.Reason))
	}
	meta := make([]string, 0, len(sources)+1)
	if h.Incomplete {
		// First, so a long summary line cannot clip the marker out of view.
		meta = append(meta, "breakdown incomplete")
	}
	for _, name := range sources {
		if h.Incomplete {
			meta = append(meta, fmt.Sprintf("%s at least %d", name, bySource[name]))
		} else {
			meta = append(meta, fmt.Sprintf("%s %d", name, bySource[name]))
		}
	}
	if h.Incomplete {
		lines = append(lines, fmt.Sprintf("Breakdown incomplete: %d held items are not listed by source and reason. The total counts every held item.", h.Items-listed))
	}
	return pendingRow{ID: "held-items", rowSummary: rowSummary{
		Title: fmt.Sprintf("Held items · %d not sent", h.Items), Meta: joinSummary(meta...), State: "Held", Badge: "waiting",
	}, Notice: &noticeRowContent{Lines: lines,
		Text: "Held items stay on this Mac and are not sent to Signal. Beacon cannot release them yet; counts are from the collector's last pass."}}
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
