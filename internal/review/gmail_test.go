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

func TestGmailReviewEscapesAndCapsBeforeVault(t *testing.T) {
	s, cookie, key, _ := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	const account = "me@example.test"
	req := approval.Request{Type: approval.GmailSend, Agent: "fixture", Reason: "Review this draft", Params: approval.Object{
		"to": []any{"to@example.test"}, "cc": []any{"cc@example.test"}, "bcc": []any{"hidden@outside.test"},
		"thread_id": "ab", "body": "<script>alert(1)</script>\nEnd of body"}}
	p, err := j.AddGmail(req, approval.PeerLabel{}, start, approval.GmailPlacement{Account: account, Latest: "a1", Parent: "a1"})
	must(t, err)
	s.mac = true
	s.SetActions(Actions{
		Supports: func(approval.Action) bool { return true },
		Resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
			if p.Type != approval.GmailSend {
				t.Fatal("batch reached provider resolution")
			}
			return approval.Resolved{Binding: approval.Binding{Origin: approval.GmailOrigin, Account: account, Destination: p.Gmail.Destination(p.Params)},
				GmailReview: &approval.GmailReview{Recipients: []approval.GmailRecipient{{Kind: "To", Address: "to@example.test"},
					{Kind: "Cc", Address: "cc@example.test"}, {Kind: "Bcc", Address: "hidden@outside.test", Outside: true, New: true, ReplyToDiffers: true}},
					Subject: "Re: <img>", Body: p.Params["body"].(string), ThreadSubject: "<img>", LastSender: "<iframe>", LastAt: start,
					ParentReplyTo: "<svg> <hidden@outside.test>", ParentSender: "<object>"}}, nil
		},
		Approve: func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, io.Closer) error {
			t.Fatal("over-limit approval reached dispatch")
			return nil
		},
		ApproveWindow: func(DispatchTurn, []approval.Frozen, []byte, []byte, []byte, []io.Closer, approval.WindowGrant) error {
			t.Fatal("Gmail reached window approval")
			return nil
		},
		BeforeUnseal: func(f approval.Frozen) error { return j.ReserveGmailSend(f, s.now(), 1) },
	})
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID, windowMerge(t, j).ID}}, 400)
	page := windowForm(t, s, cookie, "/freeze", url.Values{"id": {p.ID}}, 200)
	for _, want := range []string{"Gmail draft (untrusted text)", "to@example.test", "cc@example.test", "hidden@outside.test", "<strong>Bcc</strong>",
		"Outside your domain", "New to this thread", "Re: &lt;img&gt;", "&lt;script&gt;alert(1)&lt;/script&gt;\nEnd of body",
		"Thread context (untrusted, display only)", "&lt;iframe&gt;", "Last message time (UTC)", start.UTC().Format(time.RFC3339),
		"Reply-To differs from the sender", "&lt;svg&gt; &lt;hidden@outside.test&gt;", "&lt;object&gt;"} {
		if !strings.Contains(page, want) {
			t.Errorf("review omitted %q", want)
		}
	}
	assertOutputOmits(t, page, "<img>", "<iframe>", "<script>alert(1)</script>", "<svg>", "<object>")
	opts := ceremonyOptions(t, page)
	item := s.held[opts.Nonce]
	must(t, j.ReserveGmailSend(item.items[0], start, 1))
	// A deliberately unusable PRF would get 401 if Beacon opened the vault before the cap.
	postApproval(t, s, cookie, key, nil, opts.Nonce, opts.Challenge, 409)
	v, _, err := j.Get(p.ID, start)
	must(t, err)
	if v.Status != "pending" {
		t.Fatal("cap changed proposal status")
	}
}
