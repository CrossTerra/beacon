package review

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
)

func addPermit(t *testing.T, s *Site, written string, params approval.Object) approval.Proposal {
	t.Helper()
	j := s.journal.(*approval.Journal)
	base := approval.Object{"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"12"},
		"options":    []any{approval.Object{"name": "--repo", "value": "o/r"}, approval.Object{"name": "--squash", "value": nil}},
		"as_written": written, "cwd": "/work/repo"}
	for k, v := range params {
		base[k] = v
	}
	p, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "The OpenCode gate is holding this command until you answer.",
		Params: base}, approval.PeerLabel{}, start)
	must(t, err)
	return p
}

func permitActions(s *Site, keys *[][]byte) {
	s.SetActions(Actions{
		Supports: func(approval.Action) bool { return true },
		Resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
			if p.Type != approval.CommandPermit {
				return approval.Resolved{Binding: approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1", Destination: approval.Object{
					"workspace": p.Params["workspace"], "channel": p.Params["channel"], "thread_ts": p.Params["thread_ts"]}}}, nil
			}
			return approval.Resolved{Binding: approval.Binding{Account: "darwin:user:fixture", Destination: approval.Object{"program": p.Params["program"]}},
				AccountLabel: "fixture", DestinationLabel: "Runs gh in /work/repo"}, nil
		},
		Approve: func(items []approval.Frozen, credentialID, batch, key []byte, _ []io.Closer) error {
			*keys = append(*keys, key)
			return s.journal.(*approval.Journal).ApproveAll(items, credentialID, batch, start)
		},
	})
}

func freezePage(t *testing.T, s *Site, cookie *http.Cookie, status int, ids ...string) string {
	t.Helper()
	form := url.Values{"csrf": {csrfToken(cookie.Value)}, "id": ids}
	r := s.request("POST", "/freeze", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
	return w.Body.String()
}

func TestCommandPermitShowsTheParsedCommand(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	var keys [][]byte
	permitActions(s, &keys)
	p := addPermit(t, s, "sh -c 'gh pr merge 12 --repo o/r --squash'", nil)
	home := s.request("GET", "/", nil)
	home.AddCookie(cookie)
	landing := request(s, home)
	expectStatus(t, landing, http.StatusOK)
	if body := landing.Body.String(); !strings.Contains(body, "Allow a command · gh pr merge") ||
		!strings.Contains(body, "12 · --repo o/r · --squash · in /work/repo") {
		t.Fatal("Needs you does not summarise the command")
	}
	page := freezePage(t, s, cookie, http.StatusOK, p.ID)
	for _, want := range []string{"Allow this command once", "Allow with passkey", "<code><bdi>gh pr merge</bdi></code>",
		"<dt><code><bdi>--repo</bdi></code></dt><dd><pre><bdi>o/r</bdi></pre></dd>", "<dd><pre><bdi>(on)</bdi></pre></dd>",
		"sh -c &#39;gh pr merge 12 --repo o/r --squash&#39;", "/work/repo"} {
		if !strings.Contains(page, want) {
			t.Fatalf("freeze page lacks %q", want)
		}
	}
	opts := ceremonyOptions(t, page)
	if opts.Kind != "presence" || opts.Salt != "" {
		t.Fatalf("a permit asks for PRF: kind %q", opts.Kind)
	}
	detail := s.request("GET", "/p/"+p.ID, nil)
	detail.AddCookie(cookie)
	w := request(s, detail)
	expectStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), "<code><bdi>gh pr merge</bdi></code>") {
		t.Fatal("detail page does not show the parsed command")
	}
}

func TestCommandPermitIsApprovedWithoutTheVault(t *testing.T) {
	s, cookie, key, _ := registeredPreview(t)
	var keys [][]byte
	permitActions(s, &keys)
	first := addPermit(t, s, "gh pr merge 12 --repo o/r --squash", nil)
	second := addPermit(t, s, "gh pr close 3", approval.Object{"subcommand": []any{"pr", "close"}, "arguments": []any{"3"}, "options": []any{}})
	opts := ceremonyOptions(t, freezePage(t, s, cookie, http.StatusOK, first.ID, second.ID))
	if opts.Kind != "presence" {
		t.Fatalf("kind %q", opts.Kind)
	}
	// No PRF output: a presence assertion approves the batch and passes no vault key.
	postAssertion(t, s, cookie, key, nil, "/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	if len(keys) != 1 || len(keys[0]) != 0 {
		t.Fatalf("Approve got keys %v", keys)
	}
	j := s.journal.(*approval.Journal)
	for _, id := range []string{first.ID, second.ID} {
		v, _, err := j.Get(id, start)
		must(t, err)
		if v.Status != "approved" {
			t.Fatalf("%s is %s", id, v.Status)
		}
	}
	// Answered permits leave Needs you; Incoming names each command, without the gate's "holding" text.
	home := s.request("GET", "/", nil)
	home.AddCookie(cookie)
	w := request(s, home)
	expectStatus(t, w, http.StatusOK)
	body := w.Body.String()
	for _, want := range []string{"Allow a command · gh pr merge", "12 · --repo o/r · --squash · in /work/repo", "Allow a command · gh pr close", "3 · in /work/repo"} {
		if !strings.Contains(body, want) {
			t.Fatalf("Incoming lacks %q", want)
		}
	}
	if strings.Contains(body, "is holding this command") {
		t.Fatal("Incoming still says the gate is holding an answered command")
	}
}

func TestCommandPermitsBatchOnlyWithEachOther(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	var keys [][]byte
	permitActions(s, &keys)
	permit := addPermit(t, s, "gh pr merge 12", nil)
	post := addPost(t, s)
	page := freezePage(t, s, cookie, http.StatusBadRequest, permit.ID, post.ID)
	if !strings.Contains(page, "Allow commands separately from other requests") {
		t.Fatal(page)
	}
	// A provider action's hold still asks for PRF.
	if opts := ceremonyOptions(t, freezePage(t, s, cookie, http.StatusOK, post.ID)); opts.Kind != "assert" || opts.Salt == "" {
		t.Fatalf("a Slack post's ceremony is %q", opts.Kind)
	}
}

func TestEmbeddedCommandIsShownAsCode(t *testing.T) {
	v := commandDisplay(approval.Object{"program": "python3", "subcommand": []any{}, "options": []any{},
		"arguments": []any{"-c", "import os; os.system('gh pr merge 1')"}, "embedded": true,
		"as_written": "python3 -c \"import os; os.system('gh pr merge 1')\"", "cwd": "/w"})
	if v == nil || !v.Embedded || v.Code != "-c import os; os.system('gh pr merge 1')" || len(v.Lines) != 0 {
		t.Fatalf("%+v", v)
	}
	if title, meta := commandSummary(approval.Object{"program": "gh"}); title != "Allow a command" || meta != "" {
		t.Fatalf("invalid params summarised as %q %q", title, meta)
	}
}

func likeActions(s *Site, keys *[][]byte, saved *[]commandgate.Rule, removed *[]string) {
	permitActions(s, keys)
	a := s.actions
	a.SaveCommandRule = func(r commandgate.Rule) error { *saved = append(*saved, r); return nil }
	a.RemoveCommandRule = func(id string) error { *removed = append(*removed, id); return nil }
	a.CommandRules = func() ([]commandgate.Rule, map[string]int, error) {
		return append([]commandgate.Rule{}, *saved...), map[string]int{}, nil
	}
	s.SetActions(a)
}

func postForm(t *testing.T, s *Site, cookie *http.Cookie, path string, form url.Values, status int) string {
	t.Helper()
	form.Set("csrf", csrfToken(cookie.Value))
	r := s.request("POST", path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := request(s, r)
	expectStatus(t, w, status)
	return w.Body.String()
}

func TestAllowCommandsLikeThisSavesTheReviewedRule(t *testing.T) {
	s, cookie, key, _ := registeredPreview(t)
	var keys [][]byte
	var saved []commandgate.Rule
	var removed []string
	likeActions(s, &keys, &saved, &removed)
	p := addPermit(t, s, "gh pr merge 12 --repo o/r --squash", nil)
	plain := freezePage(t, s, cookie, http.StatusOK, p.ID)
	if !strings.Contains(plain, "Allow commands like this…") {
		t.Fatal("a single permit's review does not offer a rule")
	}
	// The default rule pins the scope option and frees the rest.
	page := postForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}, "like": {"1"}}, http.StatusOK)
	if !strings.Contains(page, "Allow commands like this") || !strings.Contains(page, "This approval also saves a rule") ||
		!strings.Contains(page, "gh pr merge · --repo = o/r · --squash any value · options in any order, any arguments") ||
		!strings.Contains(page, `name="pin" value="--repo" checked`) {
		t.Fatal("the like review does not show the default rule")
	}
	defaults := ceremonyOptions(t, page)
	// Freeing --repo changes the rule, and so the challenge the passkey signs.
	freed := postForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}, "like": {"1"}, "like_form": {"1"}}, http.StatusOK)
	if !strings.Contains(freed, "gh pr merge · --repo any value · --squash any value") {
		t.Fatal("the updated rule is not shown")
	}
	opts := ceremonyOptions(t, freed)
	if opts.Challenge == defaults.Challenge || opts.Kind != "presence" {
		t.Fatal("the challenge does not bind the rule")
	}
	postAssertion(t, s, cookie, key, nil, "/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	if len(saved) != 1 || saved[0].From != p.ID || saved[0].Options["--repo"] != nil || len(saved[0].Options) != 2 || len(keys) != 1 || len(keys[0]) != 0 {
		t.Fatalf("saved %+v keys %v", saved, keys)
	}
	v, _, err := s.journal.(*approval.Journal).Get(p.ID, start)
	must(t, err)
	if v.Status != "approved" {
		t.Fatalf("permit is %s", v.Status)
	}
	// Settings lists the rule and removes it with a session.
	settings := s.request("GET", "/settings", nil)
	settings.AddCookie(cookie)
	w := request(s, settings)
	expectStatus(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), "Command rules") || !strings.Contains(w.Body.String(), "gh pr merge · --repo any value") {
		t.Fatal("Settings does not list the rule")
	}
	postForm(t, s, cookie, "/settings/command-rules/remove", url.Values{"id": {saved[0].ID}}, http.StatusSeeOther)
	if len(removed) != 1 || removed[0] != saved[0].ID {
		t.Fatalf("removed %v", removed)
	}
}

func TestAllowCommandsLikeThisRefusals(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	var keys [][]byte
	var saved []commandgate.Rule
	var removed []string
	likeActions(s, &keys, &saved, &removed)
	embedded := addPermit(t, s, "python3 -c 'gh'", approval.Object{"program": "python3", "subcommand": []any{}, "options": []any{},
		"arguments": []any{"-c", "gh"}, "embedded": true})
	if page := freezePage(t, s, cookie, http.StatusOK, embedded.ID); strings.Contains(page, "Allow commands like this…") {
		t.Fatal("embedded code was offered a rule")
	}
	postForm(t, s, cookie, "/freeze", url.Values{"id": {embedded.ID}, "like": {"1"}}, http.StatusBadRequest)
	a, b := addPermit(t, s, "gh pr merge 1", nil), addPermit(t, s, "gh pr merge 2", nil)
	postForm(t, s, cookie, "/freeze", url.Values{"id": {a.ID, b.ID}, "like": {"1"}}, http.StatusBadRequest)
	post := addPost(t, s)
	postForm(t, s, cookie, "/freeze", url.Values{"id": {post.ID}, "like": {"1"}}, http.StatusBadRequest)
}

func TestCommandPermitClickUnderAnOpenWindow(t *testing.T) {
	at := start
	s, openCookie, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	j := windowPreview(t, s)
	resolve := s.actions.Resolve
	s.actions.Resolve = func(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
		if p.Type == approval.CommandPermit {
			return approval.Resolved{Binding: approval.Binding{Account: "darwin:user:fixture", Destination: approval.Object{"program": p.Params["program"]}}}, nil
		}
		return resolve(ctx, p)
	}
	var clicks []int64
	s.actions.AllowPermit = func(f approval.Frozen, credential []byte, window int64) error {
		clicks = append(clicks, window)
		return j.ApprovePermitByClick(f, credential, window, at)
	}
	stale := softSignIn(t, s, key)
	opener := softSignIn(t, s, key)
	p := addPermit(t, s, "gh pr merge 12 --repo o/r --squash", nil)
	if strings.Contains(getPage(t, s, opener, "/p/"+p.ID), `action="/permit/allow"`) {
		t.Fatal("a click was offered with no window open")
	}
	at = at.Add(time.Minute)
	opts := ceremonyOptions(t, windowForm(t, s, opener, "/window/prepare", nil, http.StatusOK))
	postAssertion(t, s, opener, key, prf, "/window/approve", opts.Nonce, opts.Challenge, http.StatusOK)
	w, err := j.Window(at)
	must(t, err)
	if w == nil {
		t.Fatal("no open window")
	}
	// Only a passkey session asserted in this window may click; a beacon open session never can.
	for _, cookie := range []*http.Cookie{stale, openCookie} {
		if strings.Contains(getPage(t, s, cookie, "/p/"+p.ID), `action="/permit/allow"`) {
			t.Fatal("an ineligible browser was offered a click")
		}
		assertContains(t, windowForm(t, s, cookie, "/permit/allow", url.Values{"id": {p.ID}}, http.StatusConflict), "passkey_needed")
	}
	if len(clicks) != 0 {
		t.Fatal("an ineligible click reached the dispatcher")
	}
	page := getPage(t, s, opener, "/p/"+p.ID)
	assertContains(t, page, `action="/permit/allow"`)
	assertContains(t, page, "Approve-all is open, so a click allows this command once.")
	windowForm(t, s, opener, "/permit/allow", url.Values{"id": {p.ID}, "version": {"1"}}, http.StatusSeeOther)
	v, _, err := j.Get(p.ID, at)
	must(t, err)
	if len(clicks) != 1 || clicks[0] != w.Sequence || v.Status != "approved" {
		t.Fatalf("clicks %v, status %s", clicks, v.Status)
	}
	assertContains(t, getPage(t, s, opener, "/p/"+p.ID), "Allowed once by a click while approve-all was open.")
	// A Slack post can never be allowed by this route.
	post := addPost(t, s)
	windowForm(t, s, opener, "/permit/allow", url.Values{"id": {post.ID}}, http.StatusConflict)
	// A permit proposed after the window opened can be allowed by approve-all itself (DEC-124).
	auto, err := j.Add(approval.Request{Type: approval.CommandPermit, Agent: "opencode-build", Reason: "held", Params: approval.Object{
		"program": "gh", "subcommand": []any{"pr", "close"}, "arguments": []any{"3"}, "options": []any{}, "as_written": "gh pr close 3", "cwd": "/work/repo",
	}}, approval.PeerLabel{RunID: "run_01m6a6ft00e81840g2081040g3"}, at)
	must(t, err)
	resolved, err := s.actions.Resolve(t.Context(), auto)
	must(t, err)
	f, err := resolved.Freeze(auto, "")
	must(t, err)
	must(t, j.ApprovePermitUnderWindow(f, w.Sequence, at))
	page = getPage(t, s, opener, "/p/"+auto.ID)
	assertContains(t, page, "Allowed once by approve-all, with no click.")
	if strings.Contains(page, "by a click while approve-all") {
		t.Fatal("an approve-all permit is described as clicked")
	}
	assertContains(t, getPage(t, s, opener, fmt.Sprintf("/?window=%d", w.Sequence)), "Allow a command · gh pr close")
}
