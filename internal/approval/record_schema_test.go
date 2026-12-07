package approval

import (
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"testing"
)

// These are the structural clauses used by the record schema. The existing
// approval parsers check domain syntax and bounds; this check is not a general
// JSON Schema validator (notably, schema patterns use a different regex dialect).
type recordShape struct {
	Type                 string                  `json:"type"`
	Pattern              string                  `json:"pattern"`
	Const                json.RawMessage         `json:"const"`
	Enum                 []any                   `json:"enum"`
	Required             []string                `json:"required"`
	Properties           map[string]*recordShape `json:"properties"`
	AdditionalProperties *bool                   `json:"additionalProperties"`
	Items                *recordShape            `json:"items"`
	OneOf                []*recordShape          `json:"oneOf"`
	AnyOf                []*recordShape          `json:"anyOf"`
	Not                  *recordShape            `json:"not"`
}

func (s *recordShape) accepts(v any) bool {
	o, object := v.(Object)
	a, array := v.([]any)
	_, number := v.(int64)
	_, boolean := v.(bool)
	_, text := v.(string)
	if !(s.Type == "" || s.Type == "object" && object || s.Type == "array" && array ||
		(s.Type == "number" || s.Type == "integer") && number || s.Type == "boolean" && boolean ||
		s.Type == "string" && text || s.Type == "null" && v == nil) {
		return false
	}
	if s.Const != nil {
		constant, err := parseJSON(s.Const)
		if err != nil || !reflect.DeepEqual(constant, v) {
			return false
		}
	}
	if s.Enum != nil && !slices.ContainsFunc(s.Enum, func(x any) bool { return reflect.DeepEqual(x, v) }) {
		return false
	}
	for _, key := range s.Required {
		if _, ok := o[key]; !ok {
			return false
		}
	}
	for key, val := range o {
		if rule, ok := s.Properties[key]; ok {
			if !rule.accepts(val) {
				return false
			}
		} else if s.AdditionalProperties != nil && !*s.AdditionalProperties {
			return false
		}
	}
	if s.Items != nil && slices.ContainsFunc(a, func(x any) bool { return !s.Items.accepts(x) }) {
		return false
	}
	if s.OneOf != nil {
		matches := 0
		for _, choice := range s.OneOf {
			if choice.accepts(v) {
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	return (s.AnyOf == nil || slices.ContainsFunc(s.AnyOf, func(choice *recordShape) bool { return choice.accepts(v) })) &&
		(s.Not == nil || !s.Not.accepts(v))
}

func TestProtocolMergeApprovalDeadlineSchema(t *testing.T) {
	b, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	var shape recordShape
	must(t, json.Unmarshal(b, &shape))
	var windowPattern string
	var mergeApprovals []*recordShape
	for _, variant := range shape.OneOf {
		if kind := variant.Properties["type"]; kind != nil && string(kind.Const) == `"app.window.opened"` {
			windowPattern = variant.Properties["occurred_at"].Pattern
		}
		for _, choice := range variant.AnyOf {
			kind, metadata := choice.Properties["type"], choice.Properties["metadata"]
			if kind != nil && string(kind.Const) == `"app.action.approved"` && metadata != nil {
				if action := metadata.Properties["action"]; action != nil && string(action.Const) == `"github.merge"` {
					mergeApprovals = append(mergeApprovals, choice)
				}
			}
		}
	}
	if windowPattern == "" || len(mergeApprovals) != 2 {
		t.Fatal("missing window timestamp pattern or merge approval variants")
	}
	for _, variant := range mergeApprovals {
		plain := variant.Properties["metadata"].Properties["deadline"]
		sealed := variant.Properties["sealed"].Properties["metadata"].Properties["params"].Properties["deadline"]
		for _, deadline := range []*recordShape{plain, sealed} {
			if deadline == nil || deadline.Pattern != windowPattern {
				t.Fatal("merge approval deadline must use the window UTC-millisecond pattern")
			}
		}
	}
	re := regexp.MustCompile(windowPattern)
	if !re.MatchString("2026-12-06T18:00:00.000Z") || re.MatchString("2026-12-06T18:00:00Z") || re.MatchString("2026-12-06T19:00:00.000+01:00") {
		t.Fatal("pattern did not enforce UTC with exactly three millisecond digits")
	}
}

func TestProtocolRecordSchema(t *testing.T) {
	b, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	var shape recordShape
	must(t, json.Unmarshal(b, &shape))
	if len(shape.OneOf) == 0 {
		t.Fatal("record schema has no variants")
	}
	j, rows := fixtureJournal(t, false)
	fake := signalFake(t)
	drain(t, j, fake, who, DrainResult{Sent: len(rows)})
	for _, wire := range fake.stored {
		record, err := ParseObject(wire)
		must(t, err)
		if !shape.accepts(record) {
			t.Fatalf("%s does not match exactly one published record shape", record["type"])
		}
		record["version"] = int64(2)
		if shape.accepts(record) {
			t.Fatalf("schema accepted a changed record version for %s", record["type"])
		}
	}
}
