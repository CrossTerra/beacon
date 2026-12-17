package actsocket

import (
	"errors"
	"reflect"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestCommandCheck(t *testing.T) {
	const run = "run_01m6a6ft00e81840g2081040g3"
	view := object{"program": "gh", "subcommand": []any{"pr", "view"}, "options": []any{object{"name": "--json", "value": "title"}}, "arguments": []any{"7"}}
	merge := object{"program": "gh", "subcommand": []any{"pr", "merge"}, "options": []any{}, "arguments": []any{"7"}}
	for _, attribute := range []string{"", run} {
		var seen []approval.Command
		dir, _ := fixture(t, Options{
			Attribute: func(int) (string, error) { return attribute, nil },
			CheckCommand: func(c approval.Command) (string, error) {
				seen = append(seen, c)
				if c.Subcommand[1] == "view" {
					return "seed-gh-pr-view", nil
				}
				return "", nil
			},
		}, socketLimits, false)
		call := func(request object) object {
			t.Helper()
			b, err := Call(t.Context(), dir, request, 0)
			check(t, err)
			out, err := approval.ParseObject(b)
			check(t, err)
			return out
		}
		// A supervised run's peer gets the same answer as an unattributed one.
		if out := call(object{"op": "command-check", "command": view}); !reflect.DeepEqual(out, object{"rule": "seed-gh-pr-view"}) {
			t.Fatalf("view (run %q): %v", attribute, out)
		}
		if out := call(object{"op": "command-check", "command": merge}); !reflect.DeepEqual(out, object{"rule": nil}) {
			t.Fatalf("merge (run %q): %v", attribute, out)
		}
		bad := object{"program": "/bin/gh", "subcommand": []any{}, "options": []any{}, "arguments": []any{}}
		if out := call(object{"op": "command-check", "command": bad}); out["error"] != "invalid" || out["field"] != "/command/program" {
			t.Fatalf("bad program: %v", out)
		}
		if out := call(object{"op": "command-check", "command": view, "extra": true}); out["error"] != "invalid" {
			t.Fatalf("extra key: %v", out)
		}
		if len(seen) != 2 {
			t.Fatalf("CheckCommand saw %d commands, want 2", len(seen))
		}
	}

	dir, _ := fixture(t, Options{CheckCommand: func(approval.Command) (string, error) {
		return "", errors.New("rules file is not valid")
	}}, socketLimits, false)
	b, err := Call(t.Context(), dir, object{"op": "command-check", "command": view}, 0)
	check(t, err)
	if out, _ := approval.ParseObject(b); !reflect.DeepEqual(out, object{"error": "unavailable"}) {
		t.Fatalf("unusable rules: %s", b)
	}
	dir, _ = fixture(t, Options{}, socketLimits, false)
	b, err = Call(t.Context(), dir, object{"op": "command-check", "command": view}, 0)
	check(t, err)
	if out, _ := approval.ParseObject(b); !reflect.DeepEqual(out, object{"error": "unavailable"}) {
		t.Fatalf("no store: %s", b)
	}
}

func TestCommandPermitSocket(t *testing.T) {
	const run = "run_01m6a6ft00e81840g2081040g3"
	dir, s := fixture(t, Options{
		Enabled:   []approval.Action{approval.CommandPermit, approval.Post},
		Attribute: func(int) (string, error) { return run, nil },
	}, socketLimits, false)
	call := func(request object) object {
		t.Helper()
		b, err := Call(t.Context(), dir, request, 0)
		check(t, err)
		out, err := approval.ParseObject(b)
		check(t, err)
		return out
	}
	// The gate in a run Beacon started can ask for a permit.
	params := object{"program": "gh", "subcommand": []any{"pr", "merge"}, "arguments": []any{"12"}, "options": []any{},
		"as_written": "gh pr merge 12", "cwd": "/work/repo"}
	proposed := call(object{"op": "propose", "type": "command.permit", "params": params, "reason": "held",
		"agent": object{"name": "opencode-build", "session": "ses_abc"}})
	id, _ := proposed["id"].(string)
	if id == "" || proposed["status"] != "pending" {
		t.Fatalf("propose: %v", proposed)
	}
	// Assistants are not offered the type.
	for _, op := range []string{"types", "action-types"} {
		types, _ := call(object{"op": op})["types"].([]any)
		if len(types) != 1 || types[0].(object)["type"] != "slack.post" {
			t.Fatalf("%s lists %v", op, types)
		}
	}
	// The decline note reaches the gate through the status it waits on.
	check(t, s.journal.Decline(id, "Merges go through Beacon.", s.opts.Now()))
	status := call(object{"op": "action-status", "id": id})
	if status["status"] != "declined" || status["note"] != "Merges go through Beacon." {
		t.Fatalf("status: %v", status)
	}
}
