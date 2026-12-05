package approval

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const playbookFirst = "evt_01m0000000e008000000000001"
const playbookSecond = "evt_01m0000000e008000000000002"
const playbookPerson = "act_01m0000000e008000000000003"

func TestPlaybookBatchHashAndSelection(t *testing.T) {
	a := PlaybookDraft{ID: playbookFirst, Hash: "sha256:" + strings.Repeat("a", 64), Scope: PlaybookOrg}
	b := PlaybookDraft{ID: playbookSecond, Hash: "sha256:" + strings.Repeat("b", 64), Scope: PlaybookOrg}
	outside, inside := true, false
	a.Change.OutsideDerived, b.Change.OutsideDerived = &outside, &inside
	batch, err := FreezePlaybookBatch(PlaybookOrg, []PlaybookDraft{b, a}, map[string]bool{a.ID: true})
	if err != nil || batch.Hash() != "sha256:f3326178e0bbd2417da9e157c1001f422a6e0baf399951b1f88b714e5e90dc57" || !batch.SourcesRead() {
		t.Fatal("batch did not bind the sorted Signal canonical vector and acknowledgement")
	}
	batch.Refs()[0].Hash = "changed"
	if batch.Refs()[0] != a.Ref() || batch.Refs()[1] != b.Ref() {
		t.Fatal("frozen refs were not sorted and immutable")
	}
	if _, err := FreezePlaybookBatch(PlaybookOrg, []PlaybookDraft{a, b}, nil); err == nil {
		t.Fatal("outside draft without acknowledgement accepted")
	}
	if _, err := FreezePlaybookBatch(PlaybookOrg, []PlaybookDraft{b, b}, nil); err == nil {
		t.Fatal("duplicate proposal accepted")
	}
	a.Change.ID, b.Change.ID = playbookFirst, playbookFirst
	if _, err := FreezePlaybookBatch(PlaybookOrg, []PlaybookDraft{a, b}, map[string]bool{a.ID: true}); err == nil {
		t.Fatal("two drafts against the same existing item accepted")
	}
	a.Change.ID, b.Change.ID = "", ""
	b.Scope = PlaybookEngineering
	if _, err := FreezePlaybookBatch(PlaybookOrg, []PlaybookDraft{a, b}, map[string]bool{a.ID: true}); err == nil {
		t.Fatal("cross-scope selection accepted")
	}
	var many []PlaybookDraft
	for range PlaybookBatchMax + 1 {
		id, err := newID("evt", time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		copy := b
		copy.ID = id
		many = append(many, copy)
	}
	if _, err := FreezePlaybookBatch(PlaybookEngineering, many[:50], nil); err != nil {
		t.Fatal("50 distinct drafts should fit")
	}
	if _, err := FreezePlaybookBatch(PlaybookEngineering, many, nil); err == nil {
		t.Fatal("more than 50 drafts accepted")
	}
}

func TestPlaybookInboxRejectsWrongPersonAndMissingArrays(t *testing.T) {
	for _, tc := range []struct {
		name, person, arrays string
		ok                   bool
	}{
		{"empty", playbookPerson, `,"playbook_asks":[],"playbook_fyis":[]`, true},
		{"different-person", "act_01m0000000e008000000000004", `,"playbook_asks":[],"playbook_fyis":[]`, false},
		{"legacy", playbookPerson, `,"pending":[],"data":[]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != playbookQueuePath+playbookPerson {
					t.Error("unexpected inbox endpoint")
				}
				fmt.Fprintf(w, `{"person":{"id":%q}%s}`, tc.person, tc.arrays)
			}))
			defer server.Close()
			c, err := NewSignalPlaybook(server.URL, playbookPerson, func(http.Header) {})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err := c.Inbox(t.Context()); (err == nil) != tc.ok {
				t.Fatal("incorrect inbox authorization or rollout result")
			}
		})
	}
}

func TestPlaybookDraftHashBindsDiffAndRedirectsAreNotFollowed(t *testing.T) {
	// Canonical Signal JSON fixture; in particular <, > and & aren't Go JSON escapes in the digest.
	const after = `{"name":"example","summary":"Résumé","text":"<sample> & text\r\n","title":"Example","where":null}`
	const change = `{"base_version":null,"evidence":[{"object":"fixture"}],"id":null,"item":` + after + `,"op":"set","outside_derived":false,"session":null,"sources":[],"why":"fixture"}`
	const diff = `{"after":` + after + `,"before":null}`
	const digest = "sha256:b1eafe5c633d90a52f23bc1e6a8bdf55894de0025108dede9b340c30c0014df8"
	const fixture = `{"id":"` + playbookFirst + `","scope":"org","proposer":"` + playbookPerson + `","proposal_sha256":"` + digest + `","change":` + change + `,"diff":` + diff + `,"disposition":null}`
	d, err := parsePlaybookDraft([]byte(fixture), PlaybookOrg, playbookFirst)
	if err != nil || d.Diff.After == nil || d.Diff.After.Text != "<sample> & text\r\n" || !strings.Contains(d.RawDiff, `\r\n`) {
		t.Fatal("valid Signal diff failed exact hash or display parsing")
	}
	for _, altered := range []string{
		strings.Replace(fixture, `"before":null`, `"before":{}`, 1),
		strings.Replace(fixture, `"outside_derived":false`, `"outside_derived":true`, 1),
		strings.Replace(fixture, `"disposition":null`, `"disposition":{"outcome":"confirmed"}`, 1),
	} {
		if _, err := parsePlaybookDraft([]byte(altered), PlaybookOrg, playbookFirst); err == nil {
			t.Fatal("altered or closed draft accepted")
		}
	}
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		switch r.URL.Path {
		case playbookPath:
			http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
		case "/redirected":
			t.Error("followed redirect")
			io.WriteString(w, fixture)
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer server.Close()
	c, err := NewSignalPlaybook(server.URL, playbookPerson, func(http.Header) {})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Drafts(t.Context(), PlaybookOrg, []string{playbookFirst}); err == nil || reads.Load() != 1 {
		t.Fatal("redirected draft read did not fail closed")
	}
}
