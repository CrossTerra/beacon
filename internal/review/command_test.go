package review

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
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
