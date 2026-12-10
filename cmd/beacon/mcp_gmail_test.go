package main

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
)

func TestMCPGmailProposeAndStatusAreLocal(t *testing.T) {
	dir := previewTemp(t)
	origin := mcpReviewSettings(t, dir)
	now := func() time.Time { return signalSetupTime }
	j, err := approval.OpenJournal(dir, now(), "")
	must(t, err)
	defer j.Close()
	sock, err := actsocket.Listen(dir, j, actsocket.Options{Origin: origin, Now: now, Enabled: []approval.Action{approval.GmailSend},
		PlaceGmail: func(_ context.Context, _ approval.Request) (approval.GmailPlacement, error) {
			return approval.GmailPlacement{Account: "owner@example.test", Owner: true}, nil
		}})
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- sock.Serve(ctx) }()
	defer func() { cancel(); must(t, <-done) }()
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		t.Error("Gmail unexpectedly configured a Signal transport")
		return nil
	})
	args := approval.Object{"reason": "test", "params": approval.Object{"to": []any{"someone@example.test"}, "subject": "private subject", "body": "private draft"}}
	single := mcpRulesRequest(t, mcpGmailPropose, args)
	c.send(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"},`+single+`]`)
	if reply := c.receive(t); !strings.Contains(reply, "Gmail tools require a single MCP request") {
		t.Fatal(reply)
	}
	answer := readMCPRules(t, c, mcpGmailPropose, args)
	id, _ := answer["proposal_id"].(string)
	if !validRulesLink(origin, id, answer["review_url"]) || answer["summary"] == nil || len(answer) != 3 {
		t.Fatalf("invalid receipt: %v", answer)
	}
	status := readMCPRules(t, c, mcpActionStatus, approval.Object{"proposal_id": id})
	window, _ := status["approval_window"].(approval.Object)
	if status["status"] != "pending" || status["version"] != int64(1) || status["waiting_on"] != "passkey" || status["review_url"] != answer["review_url"] || window["open"] != false || len(status) != 6 {
		t.Fatalf("invalid status: %v", status)
	}
	c.finish(t)
	if c.err.Len() != 0 {
		t.Fatal("local calls produced Signal diagnostics")
	}
}

func TestMCPGmailSubmissionUnconfirmed(t *testing.T) {
	dir := previewTemp(t)
	_ = mcpReviewSettings(t, dir)
	args := approval.Object{"reason": "fixture", "params": approval.Object{"to": []any{"a@example.test"}, "subject": "", "body": ""}}
	if out := callGmailTool(t.Context(), dir, mcpDefaultAgent, args); out["error"] != "submission_unconfirmed" {
		t.Fatal(out)
	}
}
