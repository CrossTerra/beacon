package actionexec

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const gmailSearchWindow = 5 * time.Minute

func (h *gmailHandler) Due(v approval.View) bool {
	return v.Status == "outcome_unknown" && v.GmailDispatch.HistoryID != "" && h.now().Sub(v.GmailDispatchAt) <= gmailSearchWindow+time.Minute
}

// Reconcile never sends or unseals anything, and can only confirm positive evidence.
func (h *gmailHandler) Reconcile(ctx context.Context, j *approval.Journal, id string) error {
	v, leave, ok := h.readView(ctx, j, id, approval.GmailSend)
	if !ok {
		return nil
	}
	defer leave()
	d, err := h.snapshot(v)
	if err != nil || !approval.ValidGmailHistoryID(v.GmailDispatch.HistoryID) {
		return nil
	}
	var match string
	err = h.readGmail(ctx, h.recovery, false, func(ctx context.Context, a gmailAPI) error {
		if _, err := a.profile(ctx); err != nil {
			return err
		}
		match = a.findSent(ctx, d, v)
		return nil
	})
	if err != nil || match == "" {
		return nil
	}
	return h.sent(j, id, match, "read_back")
}

func (a gmailAPI) sentIDs(ctx context.Context, history string) ([]string, bool) {
	q := url.Values{"startHistoryId": {history}, "historyTypes": {"messageAdded"}, "labelId": {"SENT"}, "maxResults": {"25"},
		"fields": {"history(messagesAdded(message(id)),id),nextPageToken"}}
	seen := map[string]bool{}
	var ids []string
	for range 4 {
		var p struct {
			NextPageToken string
			History       []struct {
				MessagesAdded []struct{ Message struct{ ID string } }
			}
		}
		if _, err := a.get(ctx, "/history", q, &p); err != nil {
			return nil, false
		}
		for _, event := range p.History {
			for _, add := range event.MessagesAdded {
				id := add.Message.ID
				if !approval.ValidGmailID(id) {
					return nil, false
				}
				if !seen[id] {
					ids = append(ids, id)
					seen[id] = true
					if len(ids) > 32 {
						return nil, false
					}
				}
			}
		}
		if p.NextPageToken == "" {
			return ids, true
		}
		if len(p.NextPageToken) > 1024 || p.NextPageToken == q.Get("pageToken") {
			return nil, false
		}
		q.Set("pageToken", p.NextPageToken)
	}
	return nil, false
}

func (a gmailAPI) findSent(ctx context.Context, d gmailDraft, v approval.View) string {
	ids, ok := a.sentIDs(ctx, v.GmailDispatch.HistoryID)
	if !ok {
		return ""
	}
	mark := ""
	var candidates []gmailMessage
	const fields = "id,threadId,labelIds,internalDate"
	q := url.Values{"format": {"metadata"}, "fields": {fields + ",payload(headers)"},
		"metadataHeaders": {"From", "To", "Cc", "Bcc", "Subject", "Message-ID"}}
	for _, id := range ids {
		var m gmailMessage
		if _, err := a.get(ctx, "/messages/"+id, q, &m); err != nil || m.ID != id {
			return ""
		}
		if !m.sentInWindow(v, d.thread) {
			continue
		}
		from, uniqueFrom := m.header("From")
		if !uniqueFrom || !sameGmailSender(from, a.h.g.Account()) {
			continue
		}
		if header, unique := m.header("Message-ID"); unique && strings.TrimSpace(header) == v.GmailDispatch.MessageID {
			if mark != "" {
				return ""
			}
			mark = id
		}
		if exact, unique := m.header("Subject"); unique && len(exact) <= 4096 && (d.thread != "" || m.ThreadID == m.ID) && d.recipientsMatch(m.header) {
			candidates = append(candidates, m)
		}
	}
	if mark != "" || len(candidates) == 0 {
		return mark
	}
	subject := d.subject
	if d.thread != "" {
		d.parent = v.Gmail.Parent
		reply, err := a.thread(ctx, d, "") // the sent reply itself may now be latest
		if err != nil {
			return ""
		}
		subject = reply.subject
	}
	for _, candidate := range candidates {
		s, _ := candidate.header("Subject")
		if decoded, err := new(mime.WordDecoder).DecodeHeader(s); err != nil || decoded != subject {
			continue
		}
		var raw gmailMessage
		// gmail.metadata normally refuses raw. Do not broaden the action grant or
		// borrow another credential: without body evidence this candidate is unknown.
		if _, err := a.get(ctx, "/messages/"+candidate.ID, url.Values{"format": {"raw"}, "fields": {fields + ",raw"}}, &raw); err != nil ||
			raw.ID != candidate.ID || raw.ThreadID != candidate.ThreadID || !raw.sentInWindow(v, d.thread) {
			return ""
		}
		if rawMatches(raw.Raw, d, a.h.g.Account(), subject) {
			if mark != "" {
				return ""
			}
			mark = candidate.ID
		}
	}
	return mark
}

func (m gmailMessage) sentInWindow(v approval.View, thread string) bool {
	at := m.date()
	return slices.Contains(m.LabelIDs, "SENT") && approval.ValidGmailID(m.ThreadID) && (thread == "" || m.ThreadID == thread) &&
		!at.Before(v.GmailDispatchAt.Add(-time.Minute)) && !at.After(v.GmailDispatchAt.Add(gmailSearchWindow))
}

// Gmail folds case in both parts of the enrolled ASCII address. Still require
// one parsed mailbox, not an alias or a Unicode lookalike.
func sameGmailSender(header, account string) bool {
	addresses, err := mail.ParseAddressList(header)
	return err == nil && len(addresses) == 1 && approval.ValidGmailAddress(addresses[0].Address) &&
		strings.EqualFold(addresses[0].Address, account)
}

func sameAddresses(header string, want []string) bool {
	if len(want) == 0 {
		return header == ""
	}
	addresses, err := mail.ParseAddressList(header)
	if err != nil || len(addresses) != len(want) {
		return false
	}
	// Exact sets per header: no aliases, additions, substitutions or omitted Bcc.
	got := make([]string, 0, len(addresses))
	for _, addr := range addresses {
		got = append(got, addr.Address)
	}
	return slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(want)))
}

func (d gmailDraft) recipientsMatch(header func(string) (string, bool)) bool {
	to, a := header("To")
	cc, b := header("Cc")
	bcc, c := header("Bcc")
	return a && b && c && sameAddresses(to, d.to) && sameAddresses(cc, d.cc) && sameAddresses(bcc, d.bcc)
}

func rawMatches(raw string, d gmailDraft, from, subject string) bool {
	if len(raw) > 512<<10 {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	defer clear(b)
	if err != nil {
		return false
	}
	m, err := mail.ReadMessage(bytes.NewReader(b))
	if err != nil {
		return false
	}
	header := func(key string) (string, bool) {
		values := m.Header[key]
		return m.Header.Get(key), len(values) <= 1
	}
	actual, a := header("Subject")
	sender, bOK := header("From")
	ct, c := header("Content-Type")
	cte, e := header("Content-Transfer-Encoding")
	decoded, err := new(mime.WordDecoder).DecodeHeader(actual)
	if !a || !bOK || !c || !e || err != nil || decoded != subject || !sameGmailSender(sender, from) || !d.recipientsMatch(header) {
		return false
	}
	media, params, err := mime.ParseMediaType(ct)
	if err != nil || media != "text/plain" || !strings.EqualFold(params["charset"], "utf-8") {
		return false
	}
	var reader io.Reader = m.Body
	switch strings.ToLower(cte) {
	case "quoted-printable":
		reader = quotedprintable.NewReader(reader)
	case "base64":
		reader = base64.NewDecoder(base64.StdEncoding, reader)
	case "", "7bit", "8bit":
	default:
		return false
	}
	const max = 100_000
	body, err := io.ReadAll(io.LimitReader(reader, max+1))
	defer clear(body)
	return err == nil && len(body) <= max && sha256.Sum256([]byte(gmailLF.Replace(string(body)))) == sha256.Sum256([]byte(gmailLF.Replace(d.body)))
}
