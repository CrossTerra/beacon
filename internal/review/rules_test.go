package review

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestRulesReviewShowsDiffAndKeepsExactParametersOffFeed(t *testing.T) {
	s, cookie, _, _ := registeredPreview(t)
	j := windowPreview(t, s)
	merge := windowMerge(t, j)
	const exact = "# SYNTHETIC-EXACT-YAML\nrules: []\n"
	const private = `{"labels":["SYNTHETIC-PRIVATE-LABEL"],"senders":["synthetic-sender-1.test","synthetic-sender-2.test"]}`
	p, err := j.Add(approval.Request{Type: approval.Rules, Reason: "SYNTHETIC-PRIVATE-CLAIM", Agent: "fixture", Params: approval.Object{
		"base": strings.Repeat("b", 64), "rules": exact, "private": private,
	}}, approval.PeerLabel{}, start)
	must(t, err)
	var rulesResolves int
	s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		if p.Type != approval.Rules {
			b, err := windowBinding(p)
			return approval.Resolved{Binding: b}, err
		}
		rulesResolves++
		return approval.Resolved{Binding: approval.Binding{Account: "local:fixture", Destination: approval.Object{"collector": "signal-collector", "base": p.Params["base"]}},
			RulesReview: &approval.RulesReview{Changes: []string{"Changed a rule."}, Widens: []string{"May send <text>."}, Application: "Applies at next start."}}, nil
	}
	get := func(path string) string {
		r := s.request(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusOK)
		return w.Body.String()
	}
	home := get("/")
	for _, want := range []string{"Change what Beacon sends", "0 rules · Private list (words: 0, senders: 2, labels: 1)"} {
		if !strings.Contains(home, want) {
			t.Fatalf("feed missing %q", want)
		}
	}
	if strings.Contains(home, "SYNTHETIC-") || strings.Contains(home, "synthetic-sender-") || strings.Contains(home, `type="checkbox" name="id" value="`+p.ID) {
		t.Fatal("feed exposed policy contents or allowed batch selection")
	}
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID, merge.ID}}, http.StatusBadRequest)
	opening := windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK)
	if rulesResolves != 0 || !strings.Contains(opening, "Needs its own passkey approval") || strings.Contains(opening, "SYNTHETIC-") {
		t.Fatal("opening sheet did not exclude the rules proposal")
	}
	for i, page := range []string{get("/p/" + p.ID), windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}}, http.StatusOK)} {
		before, after, found := strings.Cut(page, "Show exact parameters")
		if !found || !strings.Contains(before, "Change what Beacon sends") || strings.Contains(before, "SYNTHETIC-EXACT-YAML") ||
			strings.Contains(before, "SYNTHETIC-PRIVATE-LABEL") || !strings.Contains(after, "SYNTHETIC-EXACT-YAML") || !strings.Contains(after, "SYNTHETIC-PRIVATE-LABEL") {
			t.Fatal("exact parameters are not contained in their disclosure")
		}
		if i == 1 && (!strings.Contains(before, `class="rules-widens"`) || !strings.Contains(before, "Changed a rule.") ||
			!strings.Contains(before, "May send &lt;text&gt;.") || !strings.Contains(before, "Applies at next start.")) {
			t.Fatal("resolved review did not show escaped diff and warning")
		}
	}
	if rulesResolves != 1 {
		t.Fatalf("expected one resolve, got %d", rulesResolves)
	}
}
