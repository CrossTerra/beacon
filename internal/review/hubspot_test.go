package review

import (
	"context"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestHubSpotReviewIsEscapedAndIndividual(t *testing.T) {
	s, cookie, key, _ := registeredPreview(t)
	j := windowPreview(t, s)
	params := approval.Object{"template_id": int64(42), "name": "Week <img>", "subject": "Subject <svg>",
		"replacements": []any{approval.Object{"find": "[<hook>]", "text": "<b>first</b>\nlast & full"}}}
	p, err := j.AddHubSpotDraft(approval.Request{Type: approval.HubSpotDraft, Agent: "fixture", Reason: "fixture", Params: params}, approval.PeerLabel{}, start,
		approval.HubSpotPlacement{Account: "owner@example.test", Portal: 123, UIDomain: "app.hubspot.com", UpdatedAt: start.UTC().Format(time.RFC3339Nano)})
	must(t, err)
	resolved := 0
	s.actions.Resolve = func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
		resolved++
		d, err := approval.DecodeHubSpotDraft(p.Params)
		must(t, err)
		return approval.Resolved{Binding: approval.Binding{Origin: approval.HubSpotOrigin, Account: p.HubSpot.Account, Destination: p.HubSpot.Destination(p.Params)},
			HubSpotReview: &approval.HubSpotReview{TemplateName: "Template <iframe>", CloneName: d.CloneName(p.ID), Subject: d.Subject,
				Replacements: d.Replacements, Leftover: []string{"[REWRITE <object>]"}}}, nil
	}
	s.actions.BeforeUnseal = func(f approval.Frozen) error { return j.ReserveHubSpotDraft(f, s.now(), 1) }
	s.actions.Approve = func([]approval.Frozen, []byte, []byte, []byte, []io.Closer) error {
		t.Fatal("over cap reached dispatch")
		return nil
	}
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	opts := ceremonyOptions(t, page)
	if len(s.held[opts.Nonce].items) != 0 || resolved != 0 {
		t.Fatal("the opening sheet included the draft")
	}
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID, windowMerge(t, j).ID}}, 400)
	if resolved != 0 {
		t.Fatal("the batch reached provider resolution")
	}
	page = windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}}, 200)
	for _, want := range []string{"Template &lt;iframe&gt;", "Week &lt;img&gt; · " + p.ID[len(p.ID)-12:], "Subject &lt;svg&gt;", "[&lt;hook&gt;]",
		"&lt;b&gt;first&lt;/b&gt;\nlast &amp; full", "Warning: placeholders", "[REWRITE &lt;object&gt;]", "This creates a draft. It does not send"} {
		if !strings.Contains(page, want) {
			t.Errorf("review omitted %q", want)
		}
	}
	assertOutputOmits(t, page, "<iframe>", "<img>", "<svg>", "<b>first</b>", "<object>")
	opts = ceremonyOptions(t, page)
	must(t, j.ReserveHubSpotDraft(s.held[opts.Nonce].items[0], start, 1))
	// A missing PRF would be refused differently if the vault were opened before checking the cap.
	postApproval(t, s, cookie, key, nil, opts.Nonce, opts.Challenge, 409)
}
