package actionexec

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
)

type gmailDraft struct {
	to, cc, bcc                   []string
	subject, body, thread, parent string
}

func gmailDraftFrom(p approval.Object) (gmailDraft, error) {
	if err := approval.GmailSend.CheckParams(p); err != nil {
		return gmailDraft{}, err
	}
	list := func(k string) (out []string) {
		l, _ := p[k].([]any)
		for _, v := range l {
			out = append(out, v.(string))
		}
		return
	}
	return gmailDraft{list("to"), list("cc"), list("bcc"), paramText(p, "subject"), paramText(p, "body"), paramText(p, "thread_id"), paramText(p, "in_reply_to")}, nil
}

func paramText(p approval.Object, k string) string { s, _ := p[k].(string); return s }

func (d gmailDraft) addresses() []string {
	out := append([]string{}, d.to...)
	out = append(out, d.cc...)
	return append(out, d.bcc...)
}

type gmailHeader struct{ Name, Value string }

type gmailMessage struct {
	ID, ThreadID, InternalDate, Raw string
	LabelIDs                        []string
	Payload                         struct{ Headers []gmailHeader }
}

func (m gmailMessage) header(name string) (string, bool) {
	var value string
	found := false
	for _, h := range m.Payload.Headers {
		if strings.EqualFold(h.Name, name) {
			if found {
				return "", false
			}
			found, value = true, h.Value
		}
	}
	return value, true // absent is empty
}

func (m gmailMessage) date() time.Time {
	n, err := strconv.ParseInt(m.InternalDate, 10, 64)
	if err != nil || n <= 0 || n > 253402300799999 {
		return time.Time{}
	}
	return time.UnixMilli(n).UTC()
}

type gmailReply struct {
	latest, parent               gmailMessage
	subject, original, inReplyTo string
	references                   []string
	participants, labels         map[string]bool
}

var rfcMessageID = regexp.MustCompile(`^<[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+>$`)

func (a gmailAPI) thread(ctx context.Context, d gmailDraft, latest string) (gmailReply, error) {
	var t struct {
		ID       string
		Messages []gmailMessage
	}
	if !approval.ValidGmailID(d.thread) {
		return gmailReply{}, refusal("thread_not_found")
	}
	status, err := a.get(ctx, "/threads/"+d.thread, url.Values{"format": {"metadata"},
		"metadataHeaders": {"Subject", "From", "To", "Cc", "Bcc", "Reply-To", "Message-ID", "References", "In-Reply-To"},
		"fields":          {"id,messages(id,threadId,internalDate,labelIds,payload(headers))"}}, &t)
	if status == http.StatusNotFound {
		return gmailReply{}, refusal("thread_not_found")
	}
	if err != nil {
		return gmailReply{}, err
	}
	if t.ID != d.thread || len(t.Messages) == 0 {
		return gmailReply{}, refusal("thread_not_found")
	}
	r := gmailReply{participants: map[string]bool{}, labels: map[string]bool{}}
	seen := map[string]gmailMessage{}
	for _, m := range t.Messages {
		at := m.date()
		if !approval.ValidGmailID(m.ID) || m.ThreadID != d.thread || seen[m.ID].ID != "" || at.IsZero() {
			return gmailReply{}, refusal("thread_not_found")
		}
		seen[m.ID] = m
		if !at.Before(r.latest.date()) {
			r.latest = m // Gmail's thread order breaks equal internal timestamps
		}
		for _, k := range []string{"From", "To", "Cc", "Bcc", "Reply-To"} {
			s, ok := m.header(k)
			if ok {
				addresses, _ := mail.ParseAddressList(s)
				for _, addr := range addresses {
					r.participants[strings.ToLower(addr.Address)] = true
				}
			}
		}
		for _, label := range m.LabelIDs {
			r.labels[label] = true
		}
	}
	if latest != "" && r.latest.ID != latest {
		return gmailReply{}, refusal("thread_changed")
	}
	parent := d.parent
	if parent == "" {
		parent = r.latest.ID
	}
	r.parent = seen[parent]
	if r.parent.ID == "" || !r.derive() {
		return gmailReply{}, refusal("thread_not_found")
	}
	return r, nil
}

func (r *gmailReply) derive() bool {
	var ok bool
	r.inReplyTo, ok = r.parent.header("Message-ID")
	r.inReplyTo = strings.TrimSpace(r.inReplyTo)
	if !ok || len(r.inReplyTo) > 250 || !rfcMessageID.MatchString(r.inReplyTo) {
		return false
	}
	subject, ok := r.parent.header("Subject")
	decoded, err := new(mime.WordDecoder).DecodeHeader(subject)
	if !ok || err != nil || !approval.ValidGmailSubject(decoded) {
		return false
	}
	r.original, r.subject = decoded, decoded
	if len(decoded) < 3 || !strings.EqualFold(decoded[:3], "Re:") {
		r.subject = "Re: " + decoded
	}
	refs, ok := r.parent.header("References")
	if !ok {
		return false
	}
	if refs == "" {
		parent, unique := r.parent.header("In-Reply-To")
		if unique && rfcMessageID.MatchString(strings.TrimSpace(parent)) {
			refs = parent
		}
	}
	for _, ref := range strings.Fields(refs) {
		if len(ref) > 250 || !rfcMessageID.MatchString(ref) {
			return false
		}
	}
	r.references = strings.Fields(refs)
	if len(r.references) > 20 {
		// Keep the root and most recent ancestors, within a bounded header.
		r.references = append(r.references[:1], r.references[len(r.references)-19:]...)
	}
	r.references = append(r.references, r.inReplyTo)
	return true
}

func (d gmailDraft) review(account string, reply gmailReply) *approval.GmailReview {
	v := &approval.GmailReview{Subject: d.subject, Body: d.body}
	if d.thread != "" {
		v.Subject, v.ThreadSubject, v.LastAt = reply.subject, reply.original, reply.latest.date()
		from, _ := reply.latest.header("From")
		v.LastSender = oneLine(from, 250)
	}
	_, domain, _ := strings.Cut(account, "@")
	for _, entry := range []struct {
		kind string
		list []string
	}{{"To", d.to}, {"Cc", d.cc}, {"Bcc", d.bcc}} {
		for _, addr := range entry.list {
			_, recipientDomain, _ := strings.Cut(addr, "@")
			v.Recipients = append(v.Recipients, approval.GmailRecipient{Kind: entry.kind, Address: addr,
				Outside: !strings.EqualFold(domain, recipientDomain), New: d.thread != "" && !reply.participants[strings.ToLower(addr)]})
		}
	}
	return v
}

var gmailLF = strings.NewReplacer("\r\n", "\n", "\r", "\n")

func (d gmailDraft) message(from string, reply gmailReply, id string, at time.Time) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", from)
	for _, entry := range []struct {
		name string
		list []string
	}{{"To", d.to}, {"Cc", d.cc}, {"Bcc", d.bcc}} {
		if len(entry.list) != 0 {
			fmt.Fprintf(&b, "%s: %s\r\n", entry.name, strings.Join(entry.list, ",\r\n "))
		}
	}
	subject := d.subject
	if d.thread != "" {
		subject = reply.subject
	}
	fmt.Fprintf(&b, "Subject: %s\r\nDate: %s\r\nMessage-ID: %s\r\n", encodedSubject(subject), at.UTC().Format(time.RFC1123Z), id)
	if d.thread != "" {
		fmt.Fprintf(&b, "In-Reply-To: %s\r\nReferences: %s\r\n", reply.inReplyTo, strings.Join(reply.references, "\r\n "))
	}
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(gmailLF.Replace(d.body)))
	_ = w.Close()
	return b.Bytes()
}

func encodedSubject(s string) string {
	// Always encode, including ASCII; the standard encoder skips ASCII and may
	// leave a long unbroken header. Fold only between RFC 2047 encoded words.
	var words []string
	for s != "" {
		n := min(42, len(s))
		for n < len(s) && !utf8.RuneStart(s[n]) {
			n--
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}
