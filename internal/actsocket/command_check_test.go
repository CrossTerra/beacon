package actsocket

import (
	"errors"
	"reflect"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/commandgate"
)

func TestCommandCheck(t *testing.T) {
	const run = "run_01m6a6ft00e81840g2081040g3"
	view := object{"program": "gh", "subcommand": []any{"pr", "view"}, "options": []any{object{"name": "--json", "value": "title"}}, "arguments": []any{"7"}}
	merge := object{"program": "gh", "subcommand": []any{"pr", "merge"}, "options": []any{}, "arguments": []any{"7"}}
	for _, attribute := range []string{"", run} {
		var seen []commandgate.Command
		dir, _ := fixture(t, Options{
			Attribute: func(int) (string, error) { return attribute, nil },
			CheckCommand: func(c commandgate.Command) (string, error) {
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

	dir, _ := fixture(t, Options{CheckCommand: func(commandgate.Command) (string, error) {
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
