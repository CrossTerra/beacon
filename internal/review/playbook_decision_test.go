package review

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestDecisionsNeverCoveredByApproveAll(t *testing.T) {
	at := start
	s, open, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	windowMerge(t, j)
	const id = "evt_01m0000000e008000000000001"
	const author = "act_01m0000000e008000000000001"
	d := approval.PlaybookDraft{ID: id, Scope: approval.PlaybookOrg, Hash: "sha256:" + strings.Repeat("1", 64), Proposer: author}
	inbox := approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: d.ID, Scope: d.Scope, Proposer: d.Proposer}}, OwnDrafts: []approval.PlaybookOwnDraft{
		{ID: d.ID, Scope: d.Scope, Author: d.Proposer, Title: "<img src=x>\u202e", Hash: d.Hash},
	}}
	sends := 0
	missing := ""
	read := func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
		return []approval.PlaybookDraft{d}, nil
	}
	s.SetPlaybook(Playbook{
		Inbox:      func() (approval.PlaybookInbox, bool) { return inbox, true },
		Capability: func(string) string { return missing },
		Preview:    read, Drafts: read,
		Decide: func(approval.FrozenPlaybookDecision, string, []byte, time.Time) approval.PlaybookDecisionResult {
			sends++
			return approval.PlaybookDecisionResult{Result: approval.PlaybookDecided}
		},
	})
	all := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, 200))
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 200)
	w, err := j.Window(at)
	must(t, err)
	if w == nil {
		t.Fatal("expected an open window")
	}
	home := getPage(t, s, cookie, "/")
	_, menu, found := strings.Cut(home, `<details class="home-menu">`)
	if !found {
		t.Fatal("home has no bar menu")
	}
	menu, afterMenu, _ := strings.Cut(menu, "</details>")
	assertContains(t, menu, `href="/playbook/mine">Your drafts</a>`)
	assertContains(t, afterMenu, "Publish or decline")
	assertOutputOmits(t, afterMenu, `href="/playbook/mine"`, playbookDeclinePath, playbookWithdrawPath)
	assertContains(t, getPage(t, s, cookie, "/playbook/org"), "Review decline", playbookDeclinePath)
	r := s.request(http.MethodGet, "/playbook/org?draft="+id, nil)
	r.Header.Set("Beacon-Preview", "draft")
	r.AddCookie(cookie)
	fragment := request(s, r)
	expectStatus(t, fragment, http.StatusOK)
	assertContains(t, fragment.Body.String(), "data-draft-fragment", d.Hash)
	assertOutputOmits(t, fragment.Body.String(), "<form", playbookDeclinePath, playbookWithdrawPath)
	mine := getPage(t, s, cookie, "/playbook/mine")
	assertContains(t, mine, "&lt;img src=x&gt;", "Review withdraw")
	assertOutputOmits(t, mine, "<img src=x>", "\u202e")
	assertOutputOmits(t, getPage(t, s, open, "/playbook/mine"), "Review withdraw")
	form := url.Values{"scope": {d.Scope}, "selected": {d.ID + "/" + d.Hash}}
	for _, tc := range []struct{ path, kind, button string }{
		{playbookDeclinePath, approval.PlaybookDecline, "Decline with passkey"},
		{playbookWithdrawPath, approval.PlaybookWithdraw, "Withdraw with passkey"},
	} {
		windowForm(t, s, open, tc.path, form, 403)
		prepare := func() playbookOptions {
			page := windowForm(t, s, cookie, tc.path, form, 200)
			assertContains(t, page, tc.button, d.ID, d.Hash, "No approval window can cover it.")
			return playbookPageOptions(t, page)
		}
		opts := prepare()
		frozen, err := approval.FreezePlaybookDecision(tc.kind, d.Scope, []approval.PlaybookDraft{d}, "")
		must(t, err)
		canonical, err := approval.Canonical(approval.Object{
			"v": int64(1), "kind": tc.kind, "origin": s.origin.URL(), "instance": j.ID(),
			"session": sessionHash(cookie.Value), "nonce": opts.Nonce, "decision_sha256": frozen.Hash(),
		})
		must(t, err)
		hash := sha256.Sum256(canonical)
		if opts.Challenge != base64.RawURLEncoding.EncodeToString(hash[:]) || opts.Timeout != 120_000 {
			t.Fatal("challenge did not bind the exact decision and session")
		}
		post := func(o playbookOptions, challenge string, status int) {
			proof := signInValues(t, key, o.RPID, s.origin.URL(), o.Nonce, challenge, true)
			windowForm(t, s, cookie, "/playbook/confirm", proof, status)
		}
		windowForm(t, s, cookie, "/playbook/confirm", url.Values{"nonce": {opts.Nonce}}, 400)
		post(opts, all.Challenge, 401)
		post(opts, opts.Challenge, 409) // failed verification consumed the hold
		opts = prepare()
		at = at.Add(2 * time.Minute)
		post(opts, opts.Challenge, 409)
		opts = prepare()
		s.confirming.Lock()
		post(opts, opts.Challenge, 503)
		s.confirming.Unlock()
		before := sends
		post(opts, opts.Challenge, 200)
		post(opts, opts.Challenge, 409)
		if sends != before+1 {
			t.Fatal("expected only the fresh assertion to send")
		}
		opts = prepare()
		missing = "playbook.dispositions"
		assertOutputOmits(t, getPage(t, s, cookie, "/"), "Your drafts", "Publish or decline")
		assertOutputOmits(t, getPage(t, s, cookie, "/playbook/org"), "Review decline")
		post(opts, opts.Challenge, http.StatusServiceUnavailable)
		missing = ""
		post(opts, opts.Challenge, 409)
	}
	if sends != 2 {
		t.Fatalf("got %d sends, want 2", sends)
	}
	form.Set("reason", strings.Repeat("🧭", 501))
	windowForm(t, s, cookie, playbookDeclinePath, form, 400)
	form.Del("reason")
	form.Set("read", d.ID)
	windowForm(t, s, cookie, playbookDeclinePath, form, 400)
	form.Del("read")
	d.Proposer = "act_01m0000000e008000000000002"
	assertContains(t, windowForm(t, s, cookie, playbookWithdrawPath, form, 409), "No decision sent")
}
