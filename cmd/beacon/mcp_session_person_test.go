package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

// sessionManyInstructions has more instructions than fit, with runner and
// machine entries late in Signal's order, one of them past the 40-row cap.
func sessionManyInstructions() map[string]any {
	var rows []any
	add := func(category, text string) {
		rows = append(rows, map[string]any{"id": fmt.Sprintf("evt_fixture_%02d", len(rows)), "category": category, "text": text})
	}
	for i := range 20 {
		add("voice", fmt.Sprintf("Voice %02d: keep replies short and plain, and say what was checked before answering. ", i)+strings.Repeat("Detail. ", 10))
		add("workflow", fmt.Sprintf("Workflow %02d: load the queue before prioritizing and cite each thread. ", i)+strings.Repeat("Step. ", 10))
	}
	add("runner", "Use fixture/model#high for builds.")
	add("machine", "Run suites with GOMAXPROCS=2.")
	add("voice", "Late voice entry.")
	add("runner", "Review with fixture/reviewer.")
	add("machine", "Use nice -n 19 for builds.")
	return map[string]any{"person": map[string]any{"id": "act_fixture", "handle": "fixture", "name": "Fixture Person"}, "instructions": rows}
}

func sessionItemCategories(person approval.Object) []string {
	var out []string
	for _, item := range person["instructions"].([]approval.Object) {
		category, _ := item["category"].(string)
		out = append(out, category)
	}
	return out
}

func TestSessionPersonFillsRunnerAndMachineFirst(t *testing.T) {
	reply := sessionManyInstructions()
	narrow := sessionPerson(reply, sessionPersonBudget)
	if size := sessionSize(narrow); size > sessionPersonBudget {
		t.Fatalf("person section was %d bytes", size)
	}
	categories := sessionItemCategories(narrow)
	if len(categories) < 5 || !slices.Equal(categories[:4], []string{"runner", "runner", "machine", "machine"}) {
		t.Fatalf("runner and machine instructions did not come first: %v", categories)
	}
	for _, category := range categories[4:] {
		if category == "runner" || category == "machine" {
			t.Fatalf("a runner or machine instruction followed another category: %v", categories)
		}
	}
	items := narrow["instructions"].([]approval.Object)
	for i, want := range []string{"Use fixture/model#high for builds.", "Review with fixture/reviewer.", "Run suites with GOMAXPROCS=2.", "Use nice -n 19 for builds."} {
		if items[i]["text"] != want {
			t.Fatalf("lost or reordered a runner or machine instruction: %v", items[i])
		}
	}
	if narrow["instructions_truncated"] != true || narrow["read"] != "get_instructions" ||
		!slices.Equal(sessionStrings(narrow["instructions_clipped"]), []string{"voice", "workflow"}) {
		t.Fatalf("clipped categories were not named: %v", narrow)
	}

	wide := sessionPerson(reply, sessionPersonWideBudget)
	if size := sessionSize(wide); size > sessionPersonWideBudget || len(wide["instructions"].([]approval.Object)) <= len(items) {
		t.Fatalf("a wider budget did not keep more instructions within %d bytes: %d bytes", sessionPersonWideBudget, size)
	}

	// Everything fits: no clipping metadata.
	short := sessionPerson(map[string]any{"person": map[string]any{"handle": "fixture"}, "instructions": []any{
		map[string]any{"category": "voice", "text": "Be concise"}, map[string]any{"category": "runner", "text": "Use fixture/model"},
	}}, sessionPersonBudget)
	if short["instructions_truncated"] != nil || short["instructions_clipped"] != nil || short["read"] != nil ||
		!slices.Equal(sessionItemCategories(short), []string{"runner", "voice"}) {
		t.Fatalf("unclipped section: %v", short)
	}
}

func TestSessionPersonClippedMetadataCountsInsideBudget(t *testing.T) {
	// Many long category names compete with the instructions for the same bytes.
	var rows []any
	for i := range 60 {
		rows = append(rows, map[string]any{"category": fmt.Sprintf("category-%02d-%s", i, strings.Repeat("c", 40)), "text": strings.Repeat("<instruction> ", 20)})
	}
	for _, budget := range []int{sessionPersonBudget, 1500, sessionPersonWideBudget} {
		out := sessionPerson(map[string]any{"person": map[string]any{"handle": "fixture"}, "instructions": rows}, budget)
		if size := sessionSize(out); size > budget || out["read"] != "get_instructions" || len(sessionStrings(out["instructions_clipped"])) == 0 {
			t.Fatalf("budget %d: %d bytes, %v", budget, size, out)
		}
		if out["instructions_clipped_truncated"] != true {
			t.Fatalf("budget %d: not every clipped category fits, but the list was not marked", budget)
		}
	}
}

func sessionStrings(v any) []string {
	var out []string
	switch list := v.(type) {
	case []string:
		out = list
	case []any:
		for _, item := range list {
			s, _ := item.(string)
			out = append(out, s)
		}
	}
	return out
}

func TestStartSessionWidensPersonOnlyIntoRoom(t *testing.T) {
	reply := sessionManyInstructions()
	reader := func(instructions map[string]any) sessionSignal {
		return func(_ context.Context, name string, _ map[string]any) (map[string]any, mcpFailure) {
			if name == "get_instructions" {
				return instructions, mcpFailure{}
			}
			return map[string]any{"data": []any{}}, mcpFailure{}
		}
	}
	playbook := fixturePlaybookReader("# Released core\n", nil, "")
	assemble := func(instructions map[string]any, padding int) approval.Object {
		health := approval.Object{"padding": strings.Repeat("x", padding)}
		return assembleSession(t.Context(), sessionRequest{signal: reader(instructions), playbook: playbook,
			health: func(context.Context) approval.Object { return health }}, approval.Object{}, nil, nil, func() bool { return false })
	}
	narrow := sessionPerson(reply, sessionPersonBudget)
	base := assemble(reply, 0)
	fixed := sessionSize(base) - sessionSize(base["person"])
	if size := sessionSize(base["person"]); size <= sessionPersonBudget || size > sessionPersonWideBudget {
		t.Fatalf("a session with room did not widen the person section: %d bytes", size)
	}
	// Other sections are the same as when the person section needs no room.
	short := assemble(map[string]any{"person": map[string]any{"handle": "fixture"}, "instructions": []any{}}, 0)
	for _, key := range []string{"playbook", "machine", "now"} {
		if sessionJSON(base[key]) != sessionJSON(short[key]) {
			t.Fatalf("%s changed to make room for the person section", key)
		}
	}
	for _, room := range []int{1500, sessionPersonBudget + 1, sessionSize(narrow)} {
		out := assemble(reply, sessionLimit-room-fixed)
		person := out["person"].(approval.Object)
		if size := sessionSize(out); size > sessionLimit {
			t.Fatalf("room %d: session was %d bytes", room, size)
		}
		size := sessionSize(person)
		switch {
		case room <= sessionPersonBudget && sessionJSON(person) != sessionJSON(narrow):
			t.Fatalf("room %d: the person section changed without room: %d bytes", room, size)
		case room > sessionPersonBudget && (size > room || size < sessionSize(narrow)):
			t.Fatalf("room %d: person section was %d bytes", room, size)
		}
	}
}

func TestSessionPersonKeepsPriorityPreviewsBeforeCategoryNames(t *testing.T) {
	// Many long, distinct categories would need more bytes than the section has.
	var rows []any
	for i := range 60 {
		rows = append(rows, map[string]any{"category": fmt.Sprintf("category-%02d-%s", i, strings.Repeat("c", 80)), "text": strings.Repeat("<instruction> ", 20)})
	}
	rows = append(rows, map[string]any{"category": "runner", "text": "Use fixture/model#high for builds."},
		map[string]any{"category": "machine", "text": "Run suites with GOMAXPROCS=2."})
	for _, budget := range []int{sessionPersonBudget, 1500, sessionPersonWideBudget} {
		out := sessionPerson(map[string]any{"person": map[string]any{"handle": "fixture"}, "instructions": rows}, budget)
		if size := sessionSize(out); size > budget {
			t.Fatalf("budget %d: %d bytes", budget, size)
		}
		categories := sessionItemCategories(out)
		if len(categories) < 2 || categories[0] != "runner" || categories[1] != "machine" {
			t.Fatalf("budget %d: clipping metadata evicted runner or machine instructions: %v", budget, out)
		}
		if out["read"] != "get_instructions" || out["instructions_clipped_truncated"] != true || len(sessionStrings(out["instructions_clipped"])) == 0 {
			t.Fatalf("budget %d: the category list was not truncated and marked: %v", budget, out)
		}
	}
}
