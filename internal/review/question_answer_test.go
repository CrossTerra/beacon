package review

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

func TestHostileSignalQuestionInWindow(t *testing.T) {
	at := start
	s, _, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	const person = "act_01m6a6ft00e40r2081040g2081"
	const id = "evt_01m0000000e008000000000001"
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/api/questions" {
			t.Error("unexpected Signal endpoint")
		}
		io.WriteString(w, `{"questions":[{"id":"`+id+`","type":"question.asked","to":["`+person+`"],"created_at":"2026-12-02T11:00:00Z","metadata":{"questions":[{"header":"Format","question":"Which format?","options":[]}]}}]}`)
	}))
	defer fake.Close()
	list, err := approval.ReadOpenQuestions(t.Context(), fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	if len(list) != 1 {
		t.Fatal("missing question fixture")
	}
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) { return list, true })
	s.SetQuestionAnswers(func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult {
		t.Fatal("refused assertion reached the sender")
		return approval.QuestionRefused
	}, nil)
	prepare := func() map[string]string {
		t.Helper()
		page := windowForm(t, s, cookie, "/questions/prepare", url.Values{"question": {id}, "custom-0": {"Fixture"}}, http.StatusOK)
		assertContains(t, page, `id="answer-form"`, `src="/static/sign-in.js"`)
		assertOutputOmits(t, page, refreshScript, `http-equiv="refresh"`)
		m := regexp.MustCompile(`id="answer-options">([^<]+)</script>`).FindStringSubmatch(page)
		if len(m) != 2 {
			t.Fatal("no answer challenge")
		}
		var opts map[string]string
		must(t, json.Unmarshal([]byte(m[1]), &opts))
		return opts
	}
	all := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, http.StatusOK)
	window, err := j.Window(at)
	must(t, err)
	if window == nil {
		t.Fatal("approve-all window did not open")
	}
	noHostileAuthority(t, s)
	opts := prepare()
	windowForm(t, s, cookie, "/questions/answer", url.Values{"nonce": {opts["nonce"]}}, http.StatusBadRequest)
	windowProof := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], all.Challenge, true)
	windowForm(t, s, cookie, "/questions/answer", windowProof, http.StatusUnauthorized)

	opts = prepare()
	sid := sessionHash(cookie.Value)
	wrong := s.questionHolds[sid] // same nonce, session, origin and journal; only the answer changes
	wrong.answer, _, err = approval.FreezeQuestionAnswer(list[0], []approval.QuestionSelection{{Custom: "Different fixture"}})
	must(t, err)
	challenge, err := s.answerChallenge(j.ID(), sid, wrong)
	must(t, err)
	if opts["challenge"] == base64.RawURLEncoding.EncodeToString(challenge) {
		t.Fatal("challenge does not bind the answer hash")
	}
	wrongProof := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], base64.RawURLEncoding.EncodeToString(challenge), true)
	windowForm(t, s, cookie, "/questions/answer", wrongProof, http.StatusUnauthorized)

	opts = prepare()
	proof := signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true)
	at = at.Add(answerLife)
	windowForm(t, s, cookie, "/questions/answer", proof, http.StatusConflict)
	opts = prepare()
	proof = signInValues(t, key, opts["rpId"], s.origin.URL(), opts["nonce"], opts["challenge"], true)
	must(t, s.SignOutAll())
	if len(s.questionHolds) != 0 {
		t.Fatal("sign-out retained frozen answers")
	}
	windowForm(t, s, cookie, "/questions/answer", proof, http.StatusForbidden)
}
