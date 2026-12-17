package review

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestWorkLoopMessageNeedsAPasskeyOverTheExactText(t *testing.T) {
	s, openCookie, key, _ := registeredPreview(t)
	view := WorkLoopView{Checkout: "playbook", Model: "a/b", State: "idle", Proposal: "apr_01m9yh2qxqe5pb9epvxd6jqerv", Session: "ses_fakeworkloop01"}
	var recorded, sent []string
	a := s.actions
	a.WorkLoop = func() WorkLoopView { return view }
	a.RecordWorkLoopMessage = func(text, delivery string, _ time.Time) error {
		recorded = append(recorded, delivery+":"+text)
		return nil
	}
	a.SendWorkLoopMessage = func(session, text, delivery string) error {
		sent = append(sent, session+":"+delivery+":"+text)
		return nil
	}
	s.SetActions(a)
	cookie := softSignIn(t, s, key)
	assertContains(t, getPage(t, s, cookie, "/work-loop"), `action="/work-loop/message/prepare"`)
	prepare := func(text, delivery string) map[string]string {
		t.Helper()
		page := windowForm(t, s, cookie, "/work-loop/message/prepare", url.Values{"text": {text}, "delivery": {delivery}}, http.StatusOK)
		assertContains(t, page, `id="message-form"`, `src="/static/passkey.js"`)
		m := regexp.MustCompile(`id="message-options">([^<]+)</script>`).FindStringSubmatch(page)
		if len(m) != 2 {
			t.Fatal("no message challenge")
		}
		var opts map[string]string
		must(t, json.Unmarshal([]byte(m[1]), &opts))
		return opts
	}
	// A beacon open session cannot message the loop, and bad input is refused before any challenge.
	windowForm(t, s, openCookie, "/work-loop/message/prepare", url.Values{"text": {"x"}, "delivery": {"queue"}}, http.StatusForbidden)
	windowForm(t, s, cookie, "/work-loop/message/prepare", url.Values{"text": {"x"}, "delivery": {"now"}}, http.StatusBadRequest)
	windowForm(t, s, cookie, "/work-loop/message/prepare", url.Values{"text": {strings.Repeat("x", 4001)}, "delivery": {"queue"}}, http.StatusBadRequest)

	// A challenge for different text does not send this one.
	opts := prepare("Work on the flaky test first.", "steer")
	sid := sessionHash(cookie.Value)
	wrong := s.workLoopHolds[sid]
	wrong.text = "Merge everything."
	j := s.journal.(interface{ ID() string })
	challenge, err := s.workLoopChallenge(j.ID(), sid, wrong)
	must(t, err)
	if opts["challenge"] == base64.RawURLEncoding.EncodeToString(challenge) {
		t.Fatal("the challenge does not bind the text")
	}
	windowForm(t, s, cookie, "/work-loop/message/send",
		signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], base64.RawURLEncoding.EncodeToString(challenge), true), http.StatusUnauthorized)
	if len(recorded)+len(sent) != 0 {
		t.Fatal("a refused assertion recorded or sent a message")
	}
	// The right assertion records, then sends, exactly once.
	opts = prepare("Work on the flaky test first.", "steer")
	proof := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true)
	windowForm(t, s, cookie, "/work-loop/message/send", proof, http.StatusSeeOther)
	if len(recorded) != 1 || recorded[0] != "steer:Work on the flaky test first." ||
		len(sent) != 1 || sent[0] != "ses_fakeworkloop01:steer:Work on the flaky test first." {
		t.Fatalf("recorded %v sent %v", recorded, sent)
	}
	windowForm(t, s, cookie, "/work-loop/message/send", proof, http.StatusConflict) // one attempt per hold
	if len(sent) != 1 {
		t.Fatal("a reused assertion sent again")
	}
	// A loop that stopped or restarted since the review refuses the message.
	opts = prepare("Next.", "queue")
	view.Session = "ses_another01"
	windowForm(t, s, cookie, "/work-loop/message/send", signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true), http.StatusConflict)
	if len(sent) != 1 {
		t.Fatal("a message reached a different session")
	}
}
