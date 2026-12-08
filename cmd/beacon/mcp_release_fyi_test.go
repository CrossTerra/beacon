package main

import (
	"fmt"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func TestMCPPlaybookListsOnlyAndRefusesWrites(t *testing.T) {
	const draft = "evt_01m0000000e008000000000001"
	const fyi = "evt_01m0000000e008000000000002"
	const person = "act_01m6a6ft00e40r2081040g2081"
	rows := []approval.ReleaseFYI{{ID: fyi, Scope: "org", Release: 5, ReleasedAt: signalSetupTime}}
	inbox := approval.PlaybookInbox{FYIs: rows, MoreFYIs: 2, MoreAsks: map[string]int{"org": 0},
		Asks: []approval.PlaybookAsk{{ID: draft, Scope: "role:engineering", Title: "Untrusted title", Status: "proposed, not a rule", Proposer: person}}}
	dir, j, origin := mcpActFixture(t, actsocket.Options{PlaybookInbox: func() (approval.PlaybookInbox, bool) { return inbox, true }})
	c := startMCPTestWithTransport(t, t.Context(), dir, func([]string) http.RoundTripper {
		t.Error("local playbook tools attempted to use a Signal transport")
		return nil
	})
	tool := func(name, args string) string {
		t.Helper()
		c.send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, args))
		return c.receive(t)
	}
	for _, test := range []struct {
		name string
		want []string
	}{
		{mcpPlaybookAsks, []string{`"count":1`, "Untrusted title", "role:engineering", origin.URL() + "/playbook/role:engineering#" + draft, "proposed, not a rule"}},
		{mcpReleaseFYIs, []string{`"count":3`, "org release 5", origin.URL() + approval.ReleaseFYIPath + "/detail?id=" + fyi, `"items_truncated":true`}},
	} {
		out := tool(test.name, `{}`)
		for _, want := range test.want {
			if !strings.Contains(out, want) {
				t.Fatalf("%s missing %q: %s", test.name, want, out)
			}
		}
		if strings.Contains(out, person) || strings.Contains(out, "read_at") {
			t.Fatalf("assistant saw owner or detail: %s", out)
		}
	}
	if out := tool(mcpReleaseFYIs, `{"mark_read":true}`); !strings.Contains(out, `"isError":true`) {
		t.Fatal(out)
	}
	for _, operation := range []string{"prepare", "confirm", "decline", "withdraw", "restore", "add_owner", "remove_owner", "mark_read"} {
		if out := tool("beacon_playbook_"+operation, `{}`); !strings.Contains(out, `"isError":true`) {
			t.Fatal(out)
		}
		wire, err := actsocket.Call(t.Context(), dir, approval.Object{"op": "playbook-" + strings.ReplaceAll(operation, "_", "-")}, 0)
		must(t, err)
		if !strings.Contains(string(wire), `"error":`) {
			t.Fatalf("socket accepted playbook %s: %s", operation, wire)
		}
	}
	for _, kind := range []string{"instruction.set", "instruction.declined", "instruction.withdrawn", "playbook.restored", "org.owners.set", "role.owners.set", "playbook.fyi.read"} {
		out := tool(mcpActPropose, fmt.Sprintf(`{"type":%q,"params":{},"reason":"fixture"}`, kind))
		if !strings.Contains(out, `"isError":true`) {
			t.Fatal(out)
		}
		if kind != "playbook.fyi.read" {
			out = tool("record_event", fmt.Sprintf(`{"subject":"signal:organization","type":%q}`, kind))
			if !strings.Contains(out, "require Beacon browser review") {
				t.Fatal(out)
			}
		}
	}
	if pending, err := j.Pending(signalSetupTime); err != nil || len(pending) != 0 {
		t.Fatalf("unauthorized proposals made it to the journal: %v; %v", pending, err)
	}
}

func TestMCPPlaybookRefusesRunScope(t *testing.T) {
	dir, _, _ := mcpActFixture(t, actsocket.Options{Attribute: func(int) (string, error) { return mcpTestRun, nil },
		PlaybookInbox: func() (approval.PlaybookInbox, bool) {
			t.Error("run read the owner inbox")
			return approval.PlaybookInbox{}, true
		}})
	for _, name := range []string{mcpPlaybookAsks, mcpReleaseFYIs} {
		if got := callMCPPlaybook(t.Context(), dir, name, approval.Object{}); got["status"] != "unavailable" {
			t.Fatal(got)
		}
	}
}

func TestSessionReleaseFYIReasons(t *testing.T) {
	match := func(string, string) bool { return true }
	for _, tc := range []struct {
		name, reason string
		options      *actsocket.Options
	}{
		{"missing binding", "not_paired", nil},
		{"missing review state", "state_error", nil},
		{"socket not running", "socket_error", nil},
		{"no startup pairing", "not_paired", &actsocket.Options{}},
		{"no poll yet", "inbox_not_ready", &actsocket.Options{PlaybookSessionMatches: match,
			PlaybookInbox: func() (approval.PlaybookInbox, bool) { return approval.PlaybookInbox{}, false }}},
		{"supervised", "refused", &actsocket.Options{PlaybookSessionMatches: match,
			Attribute: func(int) (string, error) { return mcpTestRun, nil }}},
		{"invalid inbox", "invalid_reply", &actsocket.Options{PlaybookSessionMatches: match,
			PlaybookInbox: func() (approval.PlaybookInbox, bool) {
				return approval.PlaybookInbox{FYIs: []approval.ReleaseFYI{{ID: "do not expose this"}}}, true
			}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := previewTemp(t)
			origin, err := approval.ParseOrigin(approval.LocalOrigin, "")
			must(t, err)
			must(t, localstate.Save(dir, origin))
			reader := playbookReader{dir: dir, binding: playbookBinding{checkOrigin, checkPerson, pairingActor}}
			switch tc.name {
			case "missing binding":
				reader.binding = playbookBinding{}
			case "missing review state":
				reader.dir = filepath.Join(dir, "missing")
			}
			if tc.options != nil {
				sessionTestSocket(t, dir, *tc.options)
			}
			if got := sessionReleaseFYIs(t.Context(), reader); !reflect.DeepEqual(got, nowUnavailable(tc.reason)) {
				t.Fatalf("got %v, want only status and %s", got, tc.reason)
			}
		})
	}
}
