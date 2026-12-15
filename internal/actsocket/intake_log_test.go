package actsocket

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func intakeProposal(action approval.Action) object {
	params := map[approval.Action]object{
		approval.PRCreate: {"repo": "acme/project", "head": "topic/fixture", "head_sha": strings.Repeat("a", 40), "base": "main",
			"title": "private fixture title", "body": "private fixture body", "draft": false},
		approval.Post:         {"workspace": "T0123456789", "channel": "C0123456789", "thread_ts": nil, "text": "private fixture text"},
		approval.GmailSend:    {"to": []any{"a@example.test"}, "subject": "private fixture subject", "body": "draft"},
		approval.HubSpotDraft: {"template_id": int64(42), "name": "Weekly", "subject": "Fresh subject", "replacements": []any{object{"find": "[HOOK]", "text": "next"}}},
	}[action]
	return object{"op": "propose", "type": string(action), "reason": "fixture", "agent": object{"name": "fixture"}, "params": params}
}

// Each provider intake refusal answers with its code and writes one review_preflight line that carries a
// fixed code, never the request or provider detail. A saturated read slot answers busy on every intake.
func TestIntakeRefusalsAnswerAndLogACode(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	var refuse error
	intake := func() error {
		mu.Lock()
		defer mu.Unlock()
		return refuse
	}
	opts := Options{Enabled: []approval.Action{approval.PRCreate, approval.Post, approval.GmailSend, approval.HubSpotDraft},
		CheckPRCreate: func(context.Context, approval.Request) error { return intake() },
		PlaceSlack: func(context.Context, approval.Request, string) (approval.SlackPlacement, error) {
			return approval.SlackPlacement{Account: "U0123456789", Visibility: approval.SlackPrivate}, intake()
		},
		PlaceGmail: func(context.Context, approval.Request) (approval.GmailPlacement, error) {
			return approval.GmailPlacement{Account: "owner@example.test", Owner: true}, intake()
		},
		PlaceHubSpot: func(context.Context, approval.Request) (approval.HubSpotPlacement, error) {
			return approval.HubSpotPlacement{}, intake()
		},
		LogPreflight: func(timing *approval.ReviewTiming, ready bool) {
			mu.Lock()
			defer mu.Unlock()
			lines = append(lines, timing.Line(ready))
		},
	}
	dir, s := fixture(t, opts, socketLimits, false)
	for _, tc := range []struct {
		action      approval.Action
		err         error
		reply, code string
	}{
		{approval.PRCreate, approval.ErrReadSlotBusy, "busy", "busy"},
		{approval.PRCreate, approval.Refusal{Code: "unavailable", Detail: "GitHub head branch: HTTP 403"}, "unavailable", "unavailable"},
		{approval.PRCreate, approval.Refusal{Code: "credential_unavailable", Detail: "The vault did not open in time. This Mac may be busy."}, "credential_unavailable", "credential_unavailable"},
		{approval.PRCreate, errors.New("private fixture error"), "unavailable", "unavailable"},
		{approval.PRCreate, approval.Refusal{Code: "fixture_unlisted"}, "fixture_unlisted", "other"},
		{approval.Post, approval.ErrReadSlotBusy, "busy", "busy"},
		{approval.Post, approval.Refusal{Code: "visibility_unknown"}, "unavailable", "visibility_unknown"},
		{approval.GmailSend, approval.ErrReadSlotBusy, "busy", "busy"},
		{approval.HubSpotDraft, approval.ErrReadSlotBusy, "busy", "busy"},
	} {
		mu.Lock()
		refuse, lines = tc.err, nil
		mu.Unlock()
		want(t, connect(t, dir).call(intakeProposal(tc.action)), failure(tc.reply))
		mu.Lock()
		got := lines
		mu.Unlock()
		shape := regexp.MustCompile(`\Areview_preflight actions=1 vault_reads=0 vault_ms=0 vault_ms_max=0 vault=ok reads=0 read_ms=0 read_ms_max=0 step_max= batch_ms=[0-9]+ outcome=refused code=` +
			tc.code + ` intake=` + regexp.QuoteMeta(string(tc.action)) + `\z`)
		if len(got) != 1 || !shape.MatchString(got[0]) || strings.Contains(got[0], "fixture") || strings.Contains(got[0], "403") {
			t.Fatalf("%s refused with %v logged %q", tc.action, tc.err, got)
		}
	}
	mu.Lock()
	refuse, lines = nil, nil
	mu.Unlock()
	proposalID(t, connect(t, dir).call(intakeProposal(approval.PRCreate)))
	mu.Lock()
	got := lines
	mu.Unlock()
	if pending, err := s.journal.Pending(s.opts.Now()); err != nil || len(pending) != 1 || len(got) != 0 {
		t.Fatalf("an accepted intake logged %q or was not recorded once", got)
	}
}

// A cancelled request keeps its reply but is logged with the fixed cancellation code, not as a refusal.
func TestIntakeCancellationLogsAFixedCode(t *testing.T) {
	var lines []string
	opts := Options{Enabled: []approval.Action{approval.PRCreate},
		CheckPRCreate: func(context.Context, approval.Request) error { return approval.Refusal{Code: "unavailable"} },
		LogPreflight:  func(timing *approval.ReviewTiming, ready bool) { lines = append(lines, timing.Line(ready)) },
	}
	_, s := fixture(t, opts, socketLimits, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	want(t, s.handle(ctx, approval.PeerLabel{}, intakeProposal(approval.PRCreate)), failure("unavailable"))
	if len(lines) != 1 || !strings.HasSuffix(lines[0], " outcome=cancelled code=cancelled intake=github.pr.create") {
		t.Fatalf("cancellation logged %q", lines)
	}
}
