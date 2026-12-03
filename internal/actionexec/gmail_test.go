package actionexec

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/vault"
)

type gmailFake struct {
	t                                                      *testing.T
	j                                                      *approval.Journal
	proposal, mode, raw, marker                            string
	sentFrom                                               string
	threadHeaders                                          []gmailHeader
	at                                                     time.Time
	sends, historyReads, rawReads, unseals, writeRefreshes int
	changed, wrongSender, missingThread                    bool
}

type gmailRecordSink struct{ body bytes.Buffer }

func (s *gmailRecordSink) PostRecord(_ context.Context, b []byte) approval.RecordAnswer {
	s.body.Write(b)
	return approval.RecordAnswer{EventID: "evt_01m6a6ft00e81840g2081040g3"}
}

func gmailJSON(status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}
}

func (f *gmailFake) trip(r *http.Request) (*http.Response, error) {
	t := f.t
	if r.URL.Host == "oauth2.googleapis.com" && r.URL.Path == "/token" {
		noGoogleError(t, r.ParseForm())
		var access string
		var scopes []string
		switch r.FormValue("refresh_token") {
		case googleFixtureRefresh:
			access, scopes = googleReadAccess, googleReadScopes()
		case googleFixtureWrite:
			f.writeRefreshes++
			access, scopes = googleWriteAccess, []string{googleSendScope, "https://www.googleapis.com/auth/calendar.events.owned"}
		default:
			t.Fatal("unexpected refresh grant")
		}
		return gmailJSON(200, map[string]any{"access_token": access, "scope": strings.Join(scopes, " "), "token_type": "Bearer"}), nil
	}
	if r.URL.Host != "gmail.googleapis.com" || !strings.HasPrefix(r.URL.Path, gmailMe) {
		t.Fatal("unexpected Gmail endpoint")
	}
	path := strings.TrimPrefix(r.URL.Path, gmailMe)
	if path == "/messages/send" {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+googleWriteAccess || r.GetBody != nil {
			t.Fatal("send was not one-shot with write access")
		}
		f.sends++
		var got struct{ Raw, ThreadID string }
		noGoogleError(t, json.NewDecoder(r.Body).Decode(&got))
		f.raw = got.Raw
		msg, err := base64.RawURLEncoding.DecodeString(got.Raw)
		noGoogleError(t, err)
		mail, err := mail.ReadMessage(bytes.NewReader(msg))
		noGoogleError(t, err)
		f.marker = mail.Header.Get("Message-ID")
		v, _, err := f.j.Get(f.proposal, f.at)
		noGoogleError(t, err)
		if v.GmailDispatch.HistoryID != "6789" || v.GmailDispatch.MessageID != f.marker || got.ThreadID != "ab" ||
			mail.Header.Get("From") != googleFixtureAccount || mail.Header.Get("In-Reply-To") != "<original@example.test>" ||
			mail.Header.Get("References") != "<root@example.test> <original@example.test>" || !rawMatches(got.Raw,
			gmailDraft{to: []string{"known@example.test"}, cc: []string{"coworker@example.test"}, bcc: []string{"hidden@other.test"}, body: "hello <script>\nhello 🌍"}, googleFixtureAccount, "Re: fixture <thread>") {
			t.Fatal("post did not match the reviewed mail or preceding durable marker")
		}
		switch f.mode {
		case "success":
			return gmailJSON(200, map[string]string{"id": "a3", "threadId": "ab"}), nil
		case "wrong-thread":
			return gmailJSON(200, map[string]string{"id": "a3", "threadId": "ff"}), nil
		case "missing-id":
			return gmailJSON(200, map[string]string{"threadId": "ab"}), nil
		case "refused":
			return gmailJSON(403, map[string]string{"error": googleWriteAccess}), nil
		default:
			return nil, fmt.Errorf("lost reply: %s", googleWriteAccess)
		}
	}
	if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+googleReadAccess {
		t.Fatal("read didn't use the read grant")
	}
	q := r.URL.Query()
	switch path {
	case "/profile":
		account := googleFixtureAccount
		if f.wrongSender {
			account = "wrong@example.test"
		}
		return gmailJSON(200, map[string]string{"emailAddress": account, "historyId": "6789"}), nil
	case "/threads/ab":
		if q.Get("format") != "metadata" {
			t.Fatal("thread read was not metadata only")
		}
		if f.missingThread {
			return gmailJSON(404, nil), nil
		}
		m := gmailMessage{ID: "a1", ThreadID: "ab", InternalDate: fmt.Sprint(f.at.UnixMilli()), LabelIDs: []string{"Label_42"}}
		m.Payload.Headers = []gmailHeader{{"From", "<known@example.test>"}, {"Subject", "fixture <thread>"},
			{"Message-ID", "<original@example.test>"}, {"References", "<root@example.test>"}}
		if f.threadHeaders != nil {
			m.Payload.Headers = f.threadHeaders
		}
		messages := []gmailMessage{m}
		if f.changed {
			m.ID = "a2"
			messages = append(messages, m)
		}
		return gmailJSON(200, map[string]any{"id": "ab", "messages": messages}), nil
	case "/labels":
		return gmailJSON(200, map[string]any{"labels": []map[string]string{{"id": "Label_42", "name": "Sensitive label"}}}), nil
	case "/history":
		f.historyReads++
		if q.Get("labelId") != "SENT" || q.Get("startHistoryId") != "6789" || q.Get("historyTypes") != "messageAdded" {
			t.Fatal("incorrect history search")
		}
		if f.mode == "negative" || f.mode == "wrong-thread" || f.mode == "missing-id" {
			return gmailJSON(200, struct{}{}), nil
		}
		return gmailJSON(200, map[string]any{"history": []any{map[string]any{"messagesAdded": []any{map[string]any{"message": map[string]string{"id": "a3"}}}}}}), nil
	case "/messages/a3":
		id := f.marker
		if f.mode != "marker" && f.mode != "restart" {
			id = "<rewritten@example.test>"
		}
		from := f.sentFrom
		if from == "" {
			from = googleFixtureAccount
		}
		m := gmailMessage{ID: "a3", ThreadID: "ab", InternalDate: fmt.Sprint(f.at.UnixMilli()), LabelIDs: []string{"SENT"}}
		m.Payload.Headers = []gmailHeader{{"From", from}, {"Subject", "Re: fixture <thread>"}, {"To", "known@example.test"},
			{"Cc", "coworker@example.test"}, {"Bcc", "hidden@other.test"}, {"Message-ID", id}}
		switch q.Get("format") {
		case "metadata":
		case "raw":
			f.rawReads++
			if f.mode == "metadata-only" {
				return gmailJSON(403, nil), nil
			}
			original, err := base64.RawURLEncoding.DecodeString(f.raw)
			noGoogleError(t, err)
			original = bytes.ReplaceAll(original, []byte(f.marker), []byte(id))
			original = bytes.Replace(original, []byte("From: "+googleFixtureAccount+"\r\n"), []byte("From: "+from+"\r\n"), 1)
			if f.mode == "different-body" {
				original = append(original, 'x')
			}
			m.Raw = base64.RawURLEncoding.EncodeToString(original)
		default:
			t.Fatal("unexpected Gmail format")
		}
		return gmailJSON(200, m), nil
	default:
		t.Fatalf("unexpected Gmail path %s", path)
	}
	return nil, nil
}

func (f *gmailFake) handler(t *testing.T) *gmailHandler {
	t.Helper()
	dir := t.TempDir()
	noGoogleError(t, os.Chmod(dir, 0o700))
	p, err := New(Settings{Google: &GoogleSettings{Account: googleFixtureAccount}}, dir, func() time.Time { return f.at },
		func([]string) http.RoundTripper { return tripFunc(f.trip) })
	noGoogleError(t, err)
	h := p.gmail
	h.openRead = func() (keychain.Secret, keychain.Secret, string, error) {
		refresh, err := keychain.FromString(googleFixtureRefresh)
		return fixtureGoogleClient(t, googleFixtureClient), refresh, googleFixtureClient, err
	}
	h.unseal = func(b vault.Binding, key []byte) (keychain.Secret, error) {
		f.unseals++
		if !strings.HasPrefix(b.Workspace, googleFixtureClient+"/calendar.events.owned/") || len(key) != 32 {
			t.Fatal("unbound unseal")
		}
		return keychain.FromString(googleFixtureWrite)
	}
	h.private = func() (*seal.OwnerList, bool) { return &seal.OwnerList{Labels: []string{"Sensitive label"}}, true }
	return h
}

func gmailRequest() approval.Request {
	return approval.Request{Type: approval.GmailSend, Agent: "fixture", Reason: "Fixture reason", Params: approval.Object{
		"to": []any{"known@example.test"}, "cc": []any{"coworker@example.test"}, "bcc": []any{"hidden@other.test"},
		"body": "hello <script>\nhello 🌍", "thread_id": "ab"}}
}

func (f *gmailFake) start(t *testing.T, h *gmailHandler, j *approval.Journal) approval.View {
	t.Helper()
	f.j = j
	r := gmailRequest()
	placement, err := h.place(t.Context(), r)
	noGoogleError(t, err)
	p, err := j.AddGmail(r, approval.PeerLabel{}, f.at, placement)
	noGoogleError(t, err)
	f.proposal = p.ID
	resolved, err := h.Resolve(t.Context(), p)
	noGoogleError(t, err)
	frozen, err := resolved.Freeze(p, "")
	noGoogleError(t, err)
	noGoogleError(t, j.ReserveGmailSend(frozen, f.at, 10))
	noGoogleError(t, j.ApproveAll([]approval.Frozen{frozen}, []byte{1}, nil, f.at))
	v, err := j.StartAsserted(p.ID, f.at)
	noGoogleError(t, err)
	return v
}

func TestGmailRestartAtDispatchBarrier(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		marker       bool
		reads        int
	}{
		{"before marker", "failed", false, 0},
		{"after marker before send", "outcome_unknown", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &gmailFake{t: t, mode: "negative", at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			h := f.handler(t)
			dir := t.TempDir()
			noGoogleError(t, os.Chmod(dir, 0o700))
			j, err := approval.OpenJournal(dir, f.at, "")
			noGoogleError(t, err)
			defer j.Close()
			v := f.start(t, h, j)
			const marker = "<beacon.00000000000000000000000000000001@beacon.invalid>"
			if tc.marker {
				noGoogleError(t, j.ClaimGmailDispatch(v.ID, "6789", marker, f.at))
			}
			// Crash without giving the fake transport a chance to send or record a result.
			noGoogleError(t, j.Close())
			f.at = f.at.Add(time.Second)
			j, err = approval.OpenJournal(dir, f.at, "")
			noGoogleError(t, err)
			defer j.Close()
			f.j = j
			v, _, err = j.Get(v.ID, f.at)
			noGoogleError(t, err)
			if v.Status != tc.status || h.Due(v) != tc.marker || j.MayDispatch(v.ID) {
				t.Fatalf("incorrect restart state: %s", v.Status)
			}
			if tc.marker {
				if v.GmailDispatch.MessageID != marker || v.Outcome != nil {
					t.Fatal("replay lost the dispatch marker or invented an outcome")
				}
			} else if v.Outcome == nil || v.Outcome.ConfirmedBy != "pre_dispatch" || v.Outcome.Error != approval.GmailRestartBeforeDispatch {
				t.Fatalf("missing definite restart failure: %+v", v.Outcome)
			}
			noGoogleError(t, h.Reconcile(t.Context(), j, v.ID))
			v, _, err = j.Get(v.ID, f.at)
			noGoogleError(t, err)
			if v.Status != tc.status || f.historyReads != tc.reads || f.sends != 0 || f.unseals != 0 || f.writeRefreshes != 0 {
				t.Fatal("recovery changed outcome without evidence or tried to send")
			}
		})
	}
}

func TestGmailReplyToReviewAndPrivateParticipants(t *testing.T) {
	f := &gmailFake{t: t, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), threadHeaders: []gmailHeader{
		{"From", "Executive <executive@private.test>"}, {"To", "known@example.test"},
		{"Reply-To", "Other <hidden@other.test>"}, {"Message-ID", "<original@example.test>"}, {"Subject", "fixture"},
	}}
	h := f.handler(t)
	for _, tc := range []struct {
		sender string
		owner  bool
	}{
		{"private.test", true}, {"unknown.test", false},
	} {
		h.private = func() (*seal.OwnerList, bool) { return &seal.OwnerList{Senders: []string{tc.sender}}, true }
		r := gmailRequest() // sender is not a draft recipient; Reply-To is in Bcc
		p, err := h.place(t.Context(), r)
		noGoogleError(t, err)
		if p.Owner != tc.owner {
			t.Fatal("incorrect sealing from thread participants")
		}
		view, err := h.Resolve(t.Context(), approval.Proposal{Request: r, Gmail: &p})
		noGoogleError(t, err)
		v := view.GmailReview
		if v.Recipients[0].New || v.Recipients[0].ReplyToDiffers || !v.Recipients[2].New || !v.Recipients[2].ReplyToDiffers ||
			v.ParentReplyTo != "Other <hidden@other.test>" || v.ParentSender != "Executive <executive@private.test>" {
			t.Fatal("Reply-To was counted as a participant or not flagged")
		}
	}
	f.threadHeaders[2].Value = "Another display name <Executive@PRIVATE.TEST>"
	r := gmailRequest()
	p, err := h.place(t.Context(), r)
	noGoogleError(t, err)
	view, err := h.Resolve(t.Context(), approval.Proposal{Request: r, Gmail: &p})
	noGoogleError(t, err)
	if view.GmailReview.ParentReplyTo != "" || view.GmailReview.Recipients[2].ReplyToDiffers {
		t.Fatal("matching mailboxes flagged as a redirect")
	}
}

func TestGmailRefusesHostileThreadHeaders(t *testing.T) {
	for _, bad := range []gmailHeader{
		{"Subject", "=?UTF-8?Q?hello=0D=0ABcc=3A_bad=40example.test?="},
		{"Message-ID", "<id@example.test>\r\nBcc: bad@example.test"},
		{"Message-ID", "<bad..id@example.test>"},
		{"Message-ID", "<=?utf-8?q?id?=@example.test>"},
		{"References", "<ref@example.test>\r\n<unfolded@example.test>"},
		{"References", "<ref@example.test> not-a-message-id"},
	} {
		t.Run(bad.Name+"/"+strings.Split(bad.Value, "\r")[0], func(t *testing.T) {
			f := &gmailFake{t: t, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			h := f.handler(t)
			f.threadHeaders = []gmailHeader{{"Subject", "valid subject"}, {"Message-ID", "<id@example.test>"}, {"References", "<ref@example.test>"}}
			for i, header := range f.threadHeaders {
				if header.Name == bad.Name {
					f.threadHeaders[i] = bad
				}
			}
			if _, err := h.place(t.Context(), gmailRequest()); err != (approval.Refusal{Code: "thread_not_found"}) {
				t.Fatalf("unsafe header did not refuse: %v", err)
			}
			if f.sends != 0 || f.writeRefreshes != 0 || f.unseals != 0 {
				t.Fatal("invalid reply used a write credential")
			}
		})
	}
}

func TestGmailRFC5322Golden(t *testing.T) {
	d := gmailDraft{to: []string{"one@example.test", "two@example.test"}, cc: []string{"cc@example.test"}, bcc: []string{"hidden@example.test"},
		thread: "ab", body: "Plain <b> café\rSecond=line\n"}
	r := gmailReply{parent: gmailMessage{}}
	r.parent.Payload.Headers = []gmailHeader{{"Message-ID", "<parent@example.test>"}, {"Subject", "résumé ☕"},
		{"References", "<root@example.test>\r\n\t<older@example.test>"}, {"Reply-To", "redirect@other.test"}}
	if !r.derive() {
		t.Fatal("refused valid folded reply headers")
	}
	const id = "<beacon.00000000000000000000000000000001@beacon.invalid>"
	at := time.Date(2026, 1, 1, 9, 8, 7, 0, time.UTC)
	want := strings.Join([]string{
		"From: owner@example.test",
		"To: one@example.test,",
		" two@example.test",
		"Cc: cc@example.test",
		"Bcc: hidden@example.test",
		"Subject: =?UTF-8?B?UmU6IHLDqXN1bcOpIOKYlQ==?=",
		"Date: Thu, 01 Jan 2026 09:08:07 +0000",
		"Message-ID: " + id,
		"In-Reply-To: <parent@example.test>",
		"References: <root@example.test>",
		" <older@example.test>",
		" <parent@example.test>",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Transfer-Encoding: quoted-printable",
		"",
		"Plain <b> caf=C3=A9",
		"Second=3Dline",
		"",
	}, "\r\n")
	if got := string(d.message(googleFixtureAccount, r, id, at)); got != want {
		t.Fatalf("RFC 5322 wire bytes differ\ngot  %q\nwant %q", got, want)
	}
}

func TestGmailDispatchAndReadBack(t *testing.T) {
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(previous) })
	for _, test := range []struct {
		name, mode, sentFrom, status, by string
		rawReads                         int
	}{
		{"success", "success", "", "executed", "reply", 0},
		{"marker", "marker", "", "executed", "read_back", 0},
		{"marker with mixed-case sender", "marker", "Display Name <OwNeR@EXample.TeSt>", "executed", "read_back", 0},
		{"marker with different sender", "marker", "OwNeR+alias@EXample.TeSt", "outcome_unknown", "", 0},
		{"marker with lookalike sender", "marker", "OwNeR@EXample.Teſt", "outcome_unknown", "", 0},
		{"rewritten", "rewritten", "", "executed", "read_back", 1},
		{"rewritten with mixed-case sender", "rewritten", "Display Name <OwNeR@EXample.TeSt>", "executed", "read_back", 1},
		{"negative", "negative", "", "outcome_unknown", "", 0},
		{"metadata-only", "metadata-only", "", "outcome_unknown", "", 1},
		{"different-body", "different-body", "", "outcome_unknown", "", 1},
		{"wrong-thread", "wrong-thread", "", "outcome_unknown", "", 0},
		{"missing-id", "missing-id", "", "outcome_unknown", "", 0},
		{"refused", "refused", "", "failed", "reply", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := &gmailFake{t: t, mode: test.mode, sentFrom: test.sentFrom, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
			h := f.handler(t)
			dir := filepath.Join(t.TempDir(), "state")
			j, err := approval.OpenJournal(dir, f.at, "")
			noGoogleError(t, err)
			defer j.Close()
			f.j = j
			r := gmailRequest()
			placement, err := h.place(t.Context(), r)
			noGoogleError(t, err)
			if !placement.Owner || placement.Latest != "a1" || f.unseals != 0 || f.writeRefreshes != 0 {
				t.Fatal("incorrect read-only placement")
			}
			p, err := j.AddGmail(r, approval.PeerLabel{}, f.at, placement)
			noGoogleError(t, err)
			f.proposal = p.ID
			resolved, err := h.Resolve(t.Context(), p)
			noGoogleError(t, err)
			if v := resolved.GmailReview; v.Recipients[0].New || !v.Recipients[2].New || !v.Recipients[2].Outside || v.Subject != "Re: fixture <thread>" {
				t.Fatal("incorrect reply review")
			}
			frozen, err := resolved.Freeze(p, "")
			noGoogleError(t, err)
			noGoogleError(t, j.ReserveGmailSend(frozen, f.at, 10))
			token, err := h.Unlock(&frozen, make([]byte, 32))
			noGoogleError(t, err)
			noGoogleError(t, j.ApproveAll([]approval.Frozen{frozen}, []byte{1}, nil, f.at))
			v, err := j.StartAsserted(p.ID, f.at)
			noGoogleError(t, err)
			noGoogleError(t, h.Run(t.Context(), j, v, token))
			v, _, err = j.Get(p.ID, f.at)
			noGoogleError(t, err)
			if v.Status != test.status || v.Outcome != nil && v.Outcome.ConfirmedBy != test.by || f.sends != 1 || f.rawReads != test.rawReads || keychain.ActionToken(token) {
				t.Fatalf("unexpected outcome %s (%+v), sends %d, raw reads %d", v.Status, v.Outcome, f.sends, f.rawReads)
			}
			if test.status == "outcome_unknown" {
				noGoogleError(t, j.Close())
				j, err = approval.OpenJournal(dir, f.at.Add(time.Second), "")
				noGoogleError(t, err)
				defer j.Close()
				noGoogleError(t, h.Reconcile(t.Context(), j, p.ID))
				if f.sends != 1 {
					t.Fatal("replay resent mail")
				}
			}
			journal, err := os.ReadFile(filepath.Join(dir, "journal.log"))
			noGoogleError(t, err)
			sink := &gmailRecordSink{}
			_, err = j.Drain(t.Context(), approval.SignalIdentity{Person: "act_01m6a6ft00e81840g2081040g3", Handle: "fixture"}, sink)
			noGoogleError(t, err)
			for _, secret := range []string{googleFixtureRefresh, googleFixtureWrite, googleWriteAccess, googleReadAccess, "fixture-action-secret", "fixture <thread>"} {
				if bytes.Contains(journal, []byte(secret)) || strings.Contains(sink.body.String(), secret) || strings.Contains(logged.String(), secret) {
					t.Fatal("log, journal or Signal record contained credential or thread context")
				}
			}
			if bytes.Contains(sink.body.Bytes(), []byte(f.marker)) || strings.Contains(sink.body.String(), `"history_id"`) {
				t.Fatal("Signal record contained local dispatch markers")
			}
		})
	}
}

func TestGmailHourlySettings(t *testing.T) {
	for _, tc := range []struct {
		json string
		want int
	}{
		{`{}`, 10}, {`{"gmail_sends_per_hour":1}`, 1}, {`{"gmail_sends_per_hour":30}`, 30},
		{`{"gmail_sends_per_hour":0}`, 0}, {`{"gmail_sends_per_hour":31}`, 0}, {`{"gmail_sends_per_hour":null}`, 0}, {`{"gmail_sends_per_hour":1.5}`, 0},
	} {
		dir := t.TempDir()
		noGoogleError(t, os.WriteFile(filepath.Join(dir, settingsName), []byte(tc.json), 0o600))
		s, err := LoadSettings(dir)
		if (err == nil) != (tc.want != 0) || err == nil && s.GmailHourlyLimit() != tc.want {
			t.Errorf("unexpected settings result for %s", tc.json)
		}
	}
}

func TestGmailNewDraftPrivateList(t *testing.T) {
	f := &gmailFake{t: t, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	h := f.handler(t)
	for _, tc := range []struct {
		list  *seal.OwnerList
		owner bool
	}{
		{nil, true},
		{&seal.OwnerList{Words: []seal.Word{{Text: "private word"}}}, true},
		{&seal.OwnerList{Senders: []string{"outside.test"}}, true},
		{&seal.OwnerList{Senders: []string{"different.test"}}, false},
	} {
		h.private = func() (*seal.OwnerList, bool) { return tc.list, tc.list != nil }
		r := approval.Request{Type: approval.GmailSend, Params: approval.Object{
			"to": []any{"a@example.test"}, "bcc": []any{"hidden@outside.test"},
			"subject": "Unicode ✓", "body": "Contains a private word.",
		}}
		p, err := h.place(t.Context(), r)
		noGoogleError(t, err)
		if p.Owner != tc.owner || p.Latest != "" || p.Parent != "" {
			t.Fatal("new draft placed at wrong level")
		}
	}
}

func TestGmailIntakeAndStaleThreadRefusals(t *testing.T) {
	f := &gmailFake{t: t, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	h := f.handler(t)
	check := func(err error, want string) {
		t.Helper()
		if err == nil || err.Error() != want {
			t.Fatalf("got %v; want %s", err, want)
		}
	}
	r := gmailRequest()
	f.wrongSender = true
	_, err := h.place(context.Background(), r)
	check(err, "sender_not_enrolled")
	f.wrongSender, f.missingThread = false, true
	_, err = h.place(context.Background(), r)
	check(err, "thread_not_found")
	f.missingThread = false
	r.Params["in_reply_to"] = "ff"
	_, err = h.place(context.Background(), r)
	check(err, "thread_not_found")
	r.Params["in_reply_to"] = "a1"
	p, err := h.place(context.Background(), r)
	noGoogleError(t, err)
	f.changed = true
	_, err = h.Resolve(context.Background(), approval.Proposal{Request: r, Gmail: &p})
	check(err, "thread_changed")
	if f.unseals != 0 || f.writeRefreshes != 0 || f.sends != 0 {
		t.Fatal("a read used the write grant")
	}
}
