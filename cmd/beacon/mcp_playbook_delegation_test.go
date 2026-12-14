package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func delegationPlaybook(role bool, docs []playbookDocument, core string) playbookSnapshot {
	wire := sessionFixturePlaybook(core, docs)
	if role {
		wire["role"] = map[string]any{"release": 2, "manifest_sha256": fixtureRoleManifest}
	}
	b := sessionJSON(wire)
	v, _ := mcpDecode([]byte(b))
	p, ok := projectPlaybook(v.(map[string]any))
	if !ok {
		panic("invalid fixture playbook")
	}
	return p
}

func TestSessionPlaybookListsDelegationRoutinesForEngineering(t *testing.T) {
	scope := func(role bool) string {
		if role {
			return engineeringScope
		}
		return "org"
	}
	for _, role := range []bool{true, false} {
		t.Run(fmt.Sprint(role), func(t *testing.T) {
			// builder-limits is not in this release. Long filler rows push the
			// delegation routines out of the clipped index.
			var docs []playbookDocument
			for i := range 40 {
				docs = append(docs, playbookDocument{fmt.Sprintf("a-filler-%02d", i), "Filler", strings.Repeat("Filler summary. ", 6), "org"})
			}
			docs = append(docs, playbookDocument{"review", "Review", "SECRET-REVIEW-SUMMARY", scope(role)},
				playbookDocument{"merge", "Merge", "SECRET-MERGE-SUMMARY", "org"},
				playbookDocument{"delegate", "Delegate", "SECRET-DELEGATE-SUMMARY", scope(role)})
			out := delegationPlaybook(role, docs, "# Released core\n").result(false)
			if size := sessionSize(out); size > sessionPlaybookBudget || out["routines_truncated"] != true {
				t.Fatalf("fixture index was not clipped within budget: %d bytes", size)
			}
			index := sessionJSON(out["routines"])
			if strings.Contains(index, `"delegate"`) || strings.Contains(index, `"review"`) {
				t.Fatal("fixture index still lists the delegation routines")
			}
			got, present := out["read_before_delegating"]
			if !role {
				if present || out[delegationMarker] != nil {
					t.Fatalf("a release without the engineering role listed delegation routines: %v", got)
				}
				return
			}
			if !slices.Equal(got.([]string), []string{"delegate", "review", "merge"}) || out[delegationMarker] != nil {
				t.Fatalf("wrong delegation routines: %v", got)
			}
			if text := sessionJSON(got); strings.Contains(text, "SECRET") || strings.Contains(text, "Delegate") {
				t.Fatalf("delegation routines carried routine text: %s", text)
			}
			// The served hash still covers only the core and index.
			assertSessionProvenance(t, out, "signal", fixtureOrgManifest)
			if cached := delegationPlaybook(role, docs, "# Released core\n").result(true); sessionJSON(cached["read_before_delegating"]) != sessionJSON(got) {
				t.Fatal("cached release lists different delegation routines")
			}
		})
	}
}

func TestSessionPlaybookDelegationRoutinesStayInBudget(t *testing.T) {
	core := strings.Repeat("Follow the released review steps.\n", 200)
	omitted := false
	for n := range 200 {
		docs := []playbookDocument{{"delegate", "Delegate", "Hand off a change.", engineeringScope},
			{"review", "Review", "Review a change.", engineeringScope}, {"a-filler", "Filler", strings.Repeat("s", n), "org"}}
		for i := range 40 {
			docs = append(docs, playbookDocument{fmt.Sprintf("b-%02d", i), "Short", "A short routine.", "org"})
		}
		out := delegationPlaybook(true, docs, core).result(false)
		if size := sessionSize(out); size > sessionPlaybookBudget {
			t.Fatalf("filler %d: playbook was %d bytes", n, size)
		}
		list, listed := out["read_before_delegating"]
		switch {
		case listed && (out[delegationMarker] != nil || !slices.Equal(list.([]string), []string{"delegate", "review"})):
			t.Fatalf("filler %d: %v", n, out)
		case !listed && out[delegationMarker] != true:
			t.Fatalf("filler %d: the list was left out without saying so", n)
		case !listed:
			omitted = true
		}
	}
	if !omitted {
		t.Fatal("no fixture left the list out")
	}
}

func TestInitializeTextNamesDelegation(t *testing.T) {
	want := "To delegate code changes, use agent.run; a client's own subagent or task tool is not delegation."
	for name, text := range map[string]string{
		"local instructions": mcpLocalInstructions,
		"composed":           mcpInstructions("Signal instructions.", true),
		"local-only":         mcpInstructions("", false),
	} {
		if strings.Count(text, want) != 1 {
			t.Errorf("%s does not carry the delegation sentence once", name)
		}
	}
}

func TestSessionPlaybookEmptyDelegationListForEngineering(t *testing.T) {
	docs := []playbookDocument{{"find-work", "Find work", "Read the queue", engineeringScope}}
	out := delegationPlaybook(true, docs, "# Released core\n").result(false)
	if got, present := out["read_before_delegating"]; !present || !slices.Equal(got.([]string), []string{}) || got.([]string) == nil || out[delegationMarker] != nil {
		t.Fatalf("an engineering release without delegation routines should list none: %v", out)
	}
	if text := sessionJSON(out); !strings.Contains(text, `"read_before_delegating":[]`) {
		t.Fatalf("empty list was not served as []: %s", text)
	}
	if _, present := delegationPlaybook(false, []playbookDocument{{"find-work", "Find work", "Read the queue", "org"}}, "# Released core\n").result(false)["read_before_delegating"]; present {
		t.Fatal("a release without the engineering role listed delegation routines")
	}
}

func TestActionStatusSchemaSaysFormsAreExclusive(t *testing.T) {
	for _, raw := range mcpLocalTools {
		tool := raw.(approval.Object)
		if tool["name"] != mcpActionStatus {
			continue
		}
		props := tool["inputSchema"].(approval.Object)["properties"].(approval.Object)
		for _, key := range []string{"proposal_id", "proposals"} {
			description, _ := props[key].(approval.Object)["description"].(string)
			if !strings.Contains(description, "Do not combine") {
				t.Errorf("%s does not say the forms are exclusive: %q", key, description)
			}
		}
		return
	}
	t.Fatal("status tool not found")
}
