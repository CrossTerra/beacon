package hubspot

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

const (
	emailScope        = "marketing.email.read"
	emailPageSize     = 25 // Replies include the email body even though Beacon doesn't decode it.
	emailPageLimit    = 400
	emailCursorLimit  = 200
	emailDay          = 24 * time.Hour
	emailRetention    = 37 * emailDay
	checkpointCapCode = "hubspot_email_checkpoint_cap"
)

// Only fields used for an item or filtering are decoded, even on a detail read.
type marketingEmail struct {
	ID, UpdatedByID, PublishedByID      wireString
	Name, State, Type, URL              string
	PublishDate, PublishedAt, UpdatedAt emailTime
	Stats                               struct {
		Counters struct {
			Sent, Delivered, Open, Opened, Click, Clicked, Bounce, Bounced, Unsubscribe, Unsubscribed *int64
		}
	}
}

type emailTime struct{ time.Time }

func (t *emailTime) UnmarshalJSON(b []byte) error {
	var v string
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	t.Time, _ = time.Parse(time.RFC3339Nano, v)
	return nil
}

type emailPage struct {
	Results []marketingEmail `json:"results"`
	Paging  paging           `json:"paging"`
}

func (p *pass) listEmails(ctx context.Context, floor time.Time, limit int, after string) (emailPage, error) {
	q := url.Values{"limit": {number(int64(limit))}, "updatedAfter": {floor.UTC().Format(time.RFC3339Nano)}, "archived": {"false"}}
	if after != "" {
		q.Set("after", after)
	}
	var page emailPage
	if err := p.get(ctx, emails+"?"+q.Encode(), emailScope, &page); err != nil {
		return emailPage{}, err
	}
	if page.Results == nil || len(page.Results) > limit {
		return emailPage{}, errBadReply
	}
	return page, nil
}

type checkpoints struct {
	PublishedAt time.Time `json:"published_at"`
	Day1        bool      `json:"1d,omitempty"`
	Day7        bool      `json:"7d,omitempty"`
}

func (c checkpoints) nextDue() time.Time {
	if !c.Day1 {
		return c.PublishedAt.Add(emailDay)
	}
	if !c.Day7 {
		return c.PublishedAt.Add(7 * emailDay)
	}
	return time.Time{}
}

// Scheduled and Sent store only event markers and fixed flags. Never put reply fields or item text in the cursor.
type emailCursorState struct {
	FirstObserved time.Time              `json:"first_observed,omitzero"`
	Scheduled     map[string]time.Time   `json:"scheduled,omitempty"`
	Sent          map[string]checkpoints `json:"sent,omitempty"`
}

type emailCursor struct {
	Portal string           `json:"portal"`
	Stamp  string           `json:"stamp"`
	Email  emailCursorState `json:"email"`
}

func (s *Source) readCursor(b []byte) (time.Time, emailCursorState, error) {
	if len(b) == 0 {
		return time.Time{}, emailCursorState{}, nil
	}
	c := emailCursor{Stamp: string(b)} // Legacy timestamp-only cursors remain valid.
	if b[0] == '{' {
		if json.Unmarshal(b, &c) != nil || c.Portal != s.portal || len(c.Email.Sent) > emailCursorLimit || len(c.Email.Scheduled) > emailCursorLimit {
			return time.Time{}, emailCursorState{}, source.ErrClock
		}
		for id, entry := range c.Email.Sent {
			if !numericID.MatchString(id) || entry.PublishedAt.IsZero() {
				return time.Time{}, emailCursorState{}, source.ErrClock
			}
		}
		for id, scheduled := range c.Email.Scheduled {
			if !numericID.MatchString(id) || scheduled.IsZero() {
				return time.Time{}, emailCursorState{}, source.ErrClock
			}
		}
	}
	t, err := time.Parse(time.RFC3339, c.Stamp)
	if err != nil || t.IsZero() {
		return time.Time{}, emailCursorState{}, source.ErrClock
	}
	return t, c.Email, nil
}

func (p *pass) emailItems(ctx context.Context, floor time.Time, state *emailCursorState) ([]source.Item, error) {
	now := p.observed()
	oldest := now.Add(-emailRetention)
	first := state.FirstObserved.IsZero()
	if first {
		// Retain this cutoff even if an old send wasn't listed on the first pass or is evicted later.
		state.FirstObserved = now
		for id, c := range state.Sent {
			if !c.PublishedAt.After(now) {
				c.Day1, c.Day7 = true, true
				state.Sent[id] = c
			}
		}
	}
	if state.Scheduled == nil {
		state.Scheduled = map[string]time.Time{}
	}
	if state.Sent == nil {
		state.Sent = map[string]checkpoints{}
	}
	maps.DeleteFunc(state.Sent, func(_ string, c checkpoints) bool { return c.PublishedAt.Before(oldest) })
	maps.DeleteFunc(state.Scheduled, func(_ string, at time.Time) bool { return at.Before(oldest) })
	prior := maps.Clone(state.Sent)
	var items []source.Item
	seen := map[string]bool{}
	seenTokens := map[string]bool{}
	after := ""
	for pageNumber := 0; ; pageNumber++ {
		if pageNumber == emailPageLimit {
			return nil, errBadReply
		}
		page, err := p.listEmails(ctx, floor, emailPageSize, after)
		if err != nil {
			return nil, err
		}
		for _, m := range page.Results {
			id := string(m.ID)
			if !numericID.MatchString(id) {
				return nil, errBadReply
			}
			if seen[id] || m.UpdatedAt.IsZero() || m.UpdatedAt.Before(floor) || m.UpdatedAt.After(now) {
				continue
			}
			seen[id] = true
			oldSchedule := state.Scheduled[id]
			switch {
			case m.scheduled() && !m.PublishDate.IsZero():
				if !m.PublishDate.Before(oldest) {
					state.Scheduled[id] = m.PublishDate.Time
				}
				if !m.PublishDate.Equal(oldSchedule) && (!first || !m.PublishDate.Before(now)) {
					it := p.emailEvent(m, "email_scheduled", "Marketing email scheduled", m.UpdatedAt.Time)
					it.Key, it.Version = emailKey(it.Subject, "scheduled", m.PublishDate.Time)
					items = append(items, it)
				}
			case m.sent():
				if m.PublishedAt.IsZero() || m.PublishedAt.After(now) {
					continue
				}
				delete(state.Scheduled, id)
				if m.PublishedAt.Before(oldest) || state.Sent[id].PublishedAt.Equal(m.PublishedAt.Time) {
					continue
				}
				// UpdatedAt selects candidates, not the time of the send. Publication may have taken
				// longer than the update lookback and need not have had a schedule.
				baseline := !m.PublishedAt.After(state.FirstObserved)
				state.Sent[id] = checkpoints{PublishedAt: m.PublishedAt.Time, Day1: baseline, Day7: baseline}
				if !baseline {
					it := p.emailEvent(m, "email_sent", "Marketing email sent", m.PublishedAt.Time)
					it.Key, it.Version = emailKey(it.Subject, "sent", m.PublishedAt.Time)
					items = append(items, it)
				}
			case m.State == "DRAFT" || m.State == "DRAFT_AB" || m.State == "DRAFT_AB_VARIANT":
				delete(state.Scheduled, id) // An explicit return to draft clears the schedule, unlike processing.
			}
		}
		after = string(page.Paging.Next.After)
		if after == "" {
			break
		}
		if len(page.Results) == 0 || seenTokens[after] || !emailAfter.MatchString(after) {
			return nil, errBadReply
		}
		seenTokens[after] = true
	}
	if state.trim() && p.s.log != nil {
		p.s.log(checkpointCapCode)
	}
	// Authorize only due IDs already in the committed cursor, not IDs learned on this pass.
	p.checkpointDue = map[string]bool{}
	for id, c := range state.Sent {
		if due := c.nextDue(); !due.IsZero() && !due.After(now) && prior[id].PublishedAt.Equal(c.PublishedAt) {
			p.checkpointDue[id] = true
		}
	}
	for _, id := range sortedIDs(p.checkpointDue) {
		c := state.Sent[id]
		var m marketingEmail
		err := p.get(ctx, emails+"/"+id+"?includeStats=true", emailScope, &m)
		if errors.Is(err, errMissing) {
			delete(state.Sent, id)
			continue
		}
		if err != nil {
			return nil, err
		}
		if string(m.ID) != id {
			return nil, errBadReply
		}
		if !m.sent() || !m.PublishedAt.Equal(c.PublishedAt) {
			delete(state.Sent, id)
			continue
		}
		for _, cp := range []struct {
			age            time.Duration
			version, title string
			done           *bool
		}{
			{emailDay, "1d", "Marketing email statistics (1 day)", &c.Day1},
			{7 * emailDay, "7d", "Marketing email statistics (7 days)", &c.Day7},
		} {
			at := c.PublishedAt.Add(cp.age)
			if *cp.done || now.Before(at) {
				continue
			}
			it := p.emailEvent(m, "email_stats", cp.title, at)
			it.Key, it.Version = source.FitKey(it.Subject+":"+number(c.PublishedAt.UnixMilli())+":stats:"+cp.version, cp.version)
			items = append(items, it)
			*cp.done = true
		}
		state.Sent[id] = c
	}
	return items, nil
}

func (s *emailCursorState) trim() bool {
	count := len(s.Scheduled) + len(s.Sent)
	if count <= emailCursorLimit {
		return false
	}
	// Evict far-off schedules first, then the oldest completed sends. Keep pending checkpoints
	// ahead of both, ordered by their next deadline rather than just their publication time.
	const (
		scheduled = iota
		completed
		pending
	)
	type marker struct {
		id   string
		at   time.Time
		kind int
	}
	entries := make([]marker, 0, count)
	for id, at := range s.Scheduled {
		entries = append(entries, marker{id, at, scheduled})
	}
	for id, c := range s.Sent {
		if due := c.nextDue(); due.IsZero() {
			entries = append(entries, marker{id, c.PublishedAt, completed})
		} else {
			entries = append(entries, marker{id, due, pending})
		}
	}
	slices.SortFunc(entries, func(a, b marker) int {
		if a.kind != b.kind {
			return a.kind - b.kind
		}
		if n := a.at.Compare(b.at); n != 0 {
			if a.kind == completed {
				return n
			}
			return -n
		}
		return compareIDs(a.id, b.id)
	})
	for _, m := range entries[:count-emailCursorLimit] {
		if m.kind == scheduled {
			delete(s.Scheduled, m.id)
		} else {
			delete(s.Sent, m.id)
		}
	}
	return true
}

func emailKey(subject, kind string, at time.Time) (string, string) {
	v := number(at.UnixMilli())
	return source.FitKey(subject+":"+kind+":"+v, v)
}

func (m marketingEmail) scheduled() bool { return m.State == "SCHEDULED" || m.State == "SCHEDULED_AB" }

func (m marketingEmail) sent() bool {
	switch m.State {
	case "SENT", "PUBLISHED", "PUBLISHED_AB", "PUBLISHED_AB_VARIANT", "BLOG_EMAIL_PUBLISHED", "RSS_TO_EMAIL_PUBLISHED":
		return true
	}
	return false
}

func (p *pass) emailEvent(m marketingEmail, kind, title string, at time.Time) source.Item {
	id := string(m.ID)
	base := source.Item{Source: p.s.name, Subject: "hubspot:" + p.s.portal + ":email:" + id,
		Fields: map[string]string{"object_type": "email", "object_id": id}, State: map[string]string{"state": m.State}}
	path := "/email/" + p.s.portal + "/details/" + id + "/performance"
	if u, err := url.Parse(m.URL); err == nil && u.Scheme == "https" && u.User == nil && hubspotDomain(u.Host) != "" && u.Path == path && u.EscapedPath() == path {
		base.Fields["url"] = "https://" + u.Host + path
	} else if p.domain != "" {
		base.Fields["url"] = "https://" + p.domain + path
	}
	if emailType(m.Type) {
		base.Fields["email_type"] = m.Type
	}
	c := m.Stats.Counters
	for _, counter := range []struct {
		name   string
		values []*int64
	}{
		{"sent", []*int64{c.Sent}}, {"delivered", []*int64{c.Delivered}}, {"opened", []*int64{c.Opened, c.Open}},
		{"clicked", []*int64{c.Clicked, c.Click}}, {"bounced", []*int64{c.Bounced, c.Bounce}},
		{"unsubscribed", []*int64{c.Unsubscribed, c.Unsubscribe}},
	} {
		for _, v := range counter.values {
			if v != nil && *v >= 0 {
				base.State[counter.name] = number(*v)
				break
			}
		}
	}
	who := m.PublishedByID
	if who == "" {
		who = m.UpdatedByID
	}
	it := p.event(kind, title, base, change{At: at, User: who}, false)
	if p.s.titles != nil && p.s.titles(it) {
		if name := label(m.Name); name != "" {
			it.Fields[FieldTitle] = name
			it.Local = &source.Local{Text: map[string]string{FieldTitle: name}}
		}
	}
	return it
}

func emailType(v string) bool {
	// PublicEmail.type is an enum. Don't move arbitrary reply text into a projectable field.
	const types = "AB_EMAIL AUTOMATED_AB_EMAIL AUTOMATED_EMAIL BATCH_EMAIL BLOG_EMAIL BLOG_EMAIL_CHILD " +
		"FEEDBACK_CES_EMAIL FEEDBACK_CUSTOM_EMAIL FEEDBACK_CUSTOM_SURVEY_EMAIL FEEDBACK_NPS_EMAIL FOLLOWUP_EMAIL " +
		"LEADFLOW_EMAIL LOCALTIME_EMAIL MANAGE_PREFERENCES_EMAIL MARKETING_SINGLE_SEND_API MEMBERSHIP_EMAIL_VERIFICATION_EMAIL " +
		"MEMBERSHIP_FOLLOW_UP_EMAIL MEMBERSHIP_OTP_LOGIN_EMAIL MEMBERSHIP_PASSWORD_RESET_EMAIL MEMBERSHIP_PASSWORD_SAVED_EMAIL " +
		"MEMBERSHIP_PASSWORDLESS_AUTH_EMAIL MEMBERSHIP_REGISTRATION_EMAIL MEMBERSHIP_REGISTRATION_FOLLOW_UP_EMAIL " +
		"MEMBERSHIP_VERIFICATION_EMAIL OPTIN_EMAIL OPTIN_FOLLOWUP_EMAIL RESUBSCRIBE_EMAIL RSS_EMAIL RSS_EMAIL_CHILD SINGLE_SEND_API SMTP_TOKEN TICKET_EMAIL"
	return v != "" && !strings.Contains(v, " ") && strings.Contains(" "+types+" ", " "+v+" ")
}
