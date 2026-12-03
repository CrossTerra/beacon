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
	redirects                    map[string]bool // differing Reply-To targets, not thread participation
}

const messageIDAtom = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
const messageIDDotAtom = messageIDAtom + `(?:\.` + messageIDAtom + `)*`

var rfcMessageID = regexp.MustCompile(`^<` + messageIDDotAtom + `@` + messageIDDotAtom + `>$`)

func safeMessageID(s string) bool {
	return len(s) <= 250 && !strings.Contains(s, "=?") && rfcMessageID.MatchString(s)
}

// Only RFC header folding can hide a line break. Treat any other control in a
// threading header as malformed rather than normalizing it into valid syntax.
var gmailHeaderUnfolder = strings.NewReplacer("\r\n ", " ", "\r\n\t", "\t")

func gmailAddresses(header string) []string {
	parsed, err := mail.ParseAddressList(header)
	if err != nil {
		return nil
	}
	var addresses []string
	for _, a := range parsed {
		addresses = append(addresses, strings.ToLower(a.Address))
	}
	return addresses
}

// Compare mailbox addresses, not display names. A malformed value is never
// treated as proof that Reply-To and From agree.
func (m gmailMessage) replyToDiffers() (header string, differs bool) {
	value, unique := m.header("Reply-To")
	if !unique {
		return "(multiple Reply-To headers)", true
	}
	if value == "" {
		return "", false
	}
	from, unique := m.header("From")
	if unique {
		a, err := mail.ParseAddress(from)
		b, replyErr := mail.ParseAddress(value)
		if err == nil && replyErr == nil && approval.ValidGmailAddress(a.Address) && strings.EqualFold(a.Address, b.Address) {
			return "", false
		}
	}
	return value, true
}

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
	r := gmailReply{participants: map[string]bool{}, labels: map[string]bool{}, redirects: map[string]bool{}}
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
		for _, k := range []string{"From", "To", "Cc", "Bcc"} {
			s, ok := m.header(k)
			if ok {
				for _, addr := range gmailAddresses(s) {
					r.participants[addr] = true
				}
			}
		}
		if replyTo, differs := m.replyToDiffers(); differs {
			for _, addr := range gmailAddresses(replyTo) {
				r.redirects[addr] = true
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
	r.inReplyTo = strings.Trim(gmailHeaderUnfolder.Replace(r.inReplyTo), " \t")
	if !ok || !safeMessageID(r.inReplyTo) {
		return false
	}
	subject, ok := r.parent.header("Subject")
	subject = gmailHeaderUnfolder.Replace(subject)
	decoded, err := new(mime.WordDecoder).DecodeHeader(subject)
	if !ok || strings.ContainsAny(subject, "\r\n") || err != nil || !approval.ValidGmailSubject(decoded) {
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
		parent = strings.Trim(gmailHeaderUnfolder.Replace(parent), " \t")
		if unique && safeMessageID(parent) {
			refs = parent
		}
	}
	refs = gmailHeaderUnfolder.Replace(refs)
	r.references = strings.FieldsFunc(refs, func(c rune) bool { return c == ' ' || c == '\t' })
	for _, ref := range r.references {
		if !safeMessageID(ref) {
			return false
		}
	}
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
		if value, differs := reply.parent.replyToDiffers(); differs {
			v.ParentReplyTo = oneLine(value, 250)
			if v.ParentReplyTo == "" {
				v.ParentReplyTo = "(blank or malformed Reply-To)"
			}
			sender, _ := reply.parent.header("From")
			v.ParentSender = oneLine(sender, 250)
		}
	}
	_, domain, _ := strings.Cut(account, "@")
	for _, entry := range []struct {
		kind string
		list []string
	}{{"To", d.to}, {"Cc", d.cc}, {"Bcc", d.bcc}} {
		for _, addr := range entry.list {
			_, recipientDomain, _ := strings.Cut(addr, "@")
			key := strings.ToLower(addr)
			v.Recipients = append(v.Recipients, approval.GmailRecipient{Kind: entry.kind, Address: addr,
				Outside: !strings.EqualFold(domain, recipientDomain), New: d.thread != "" && !reply.participants[key], ReplyToDiffers: reply.redirects[key]})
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
