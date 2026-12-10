package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

type inboxTransport func(*http.Request) (*http.Response, error)

func (f inboxTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPlaybookInboxFailureStages(t *testing.T) {
	const person = `{"person":{"id":"` + playbookPerson + `"}`
	for _, tc := range []struct {
		stage, field, body string
		status             int
		cause              error
	}{
		{"transport", "-", "", 0, errors.New("fixture-sensitive transport")},
		{"deadline", "-", "", 0, context.DeadlineExceeded},
		{"http", "-", "fixture-sensitive body", 503, nil},
		{"size", "-", strings.Repeat("x", (16<<20)+1), 200, nil},
		{"json", "-", `{"fixture-sensitive`, 200, nil},
		{"person", "person", `{"person":{"id":"fixture-sensitive"}}`, 200, nil},
		{"arrays", "playbook_asks", person + `,"playbook_fyis":[]}`, 200, nil},
		{"arrays", "playbook_fyis", person + `,"playbook_asks":[]}`, 200, nil},
		{"arrays", "playbook_fyis", person + `,"playbook_asks":[],"playbook_fyis":{}}`, 200, nil},
		{"own_drafts", "playbook_drafts", person + `,"playbook_asks":[],"playbook_fyis":[]}`, 200, nil},
		{"ask", "playbook_asks", person + `,"playbook_asks":[{"Title":"fixture-sensitive"}],"playbook_fyis":[],"playbook_drafts":[]}`, 200, nil},
		{"fyi", "playbook_fyis", person + `,"playbook_asks":[],"playbook_fyis":[{}],"playbook_drafts":[]}`, 200, nil},
	} {
		t.Run(tc.stage+"/"+tc.field, func(t *testing.T) {
			c, err := NewSignalPlaybook("https://fixture.example.test", playbookPerson, egresstest.ApprovalApp)
			must(t, err)
			c.client.Transport = inboxTransport(func(*http.Request) (*http.Response, error) {
				if tc.cause != nil {
					return nil, tc.cause
				}
				return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			ctx := (CapabilityPolicy{Gate: func() SignalCapabilities {
				return SignalCapabilities{Status: SignalCapabilitiesKnown, Contracts: &PeerContracts{Formats: []int{2}},
					Names: []string{"playbook.dispositions", "playbook.owner_queue"}}
			}}).Context(t.Context())
			_, err = c.Inbox(ctx)
			stage, status, field := PlaybookInboxDiagnostic(err)
			if !errors.Is(err, errPlaybook) || stage != tc.stage || status != tc.status || field != tc.field || strings.Contains(err.Error(), "fixture-sensitive") {
				t.Fatalf("wrong diagnostic: %s %d %s, error %v", stage, status, field, err)
			}
		})
	}
	for stage, err := range map[string]error{"key": ErrPlaybookInboxKey, "client": ErrPlaybookInboxClient} {
		got, _, _ := PlaybookInboxDiagnostic(err)
		if got != stage || !errors.Is(err, errPlaybook) {
			t.Fatalf("wrong %s diagnostic: %v", stage, err)
		}
	}
}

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
		status               int
		ok                   bool
	}{
		{"empty", playbookPerson, `,"playbook_asks":[],"playbook_fyis":[]`, http.StatusOK, true},
		{"different-person", "act_01m0000000e008000000000004", `,"playbook_asks":[],"playbook_fyis":[]`, http.StatusOK, false},
		{"legacy", playbookPerson, `,"pending":[],"data":[]`, http.StatusOK, false},
		{"missing-route", playbookPerson, "", http.StatusNotFound, false},
		{"server-error", playbookPerson, "", http.StatusServiceUnavailable, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != playbookQueuePath+playbookPerson {
					t.Error("unexpected inbox endpoint")
				}
				w.WriteHeader(tc.status)
				fmt.Fprintf(w, `{"person":{"id":%q}%s}`, tc.person, tc.arrays)
			}), "playbook_inbox")
			defer server.Close()
			c, err := NewSignalPlaybook(server.URL, playbookPerson, egresstest.ApprovalApp)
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

func TestPlaybookInboxClipsListsIndependently(t *testing.T) {
	ask := func(scope string, at int) PlaybookAsk {
		id, err := newID("evt", time.Unix(int64(at), 0))
		must(t, err)
		return PlaybookAsk{ID: id, Scope: scope, Proposer: playbookPerson, Status: "proposed, not a rule"}
	}
	var org []PlaybookAsk
	for i := range 101 {
		org = append(org, ask(PlaybookOrg, i))
	}
	eng := ask(PlaybookEngineering, 50)
	// Signal sends asks newest first, with scopes interleaved.
	asks := slices.Insert(slices.Clone(org), 50, eng)
	slices.Reverse(asks)
	var fyis []PlaybookFYI
	for i := range 53 {
		at := time.Unix(int64(i+200), 0).UTC()
		id, err := newID("evt", at)
		must(t, err)
		fyis = append(fyis, PlaybookFYI{ID: id, Scope: PlaybookEngineering, Release: int64(i + 1), ReleasedAt: at})
	}
	for _, tc := range []struct {
		name string
		asks []PlaybookAsk
		fyis []PlaybookFYI
		ok   bool
	}{
		{"valid", asks, fyis, true},
		{"invalid clipped ask", append([]PlaybookAsk{{ID: "invalid", Scope: PlaybookOrg}}, asks...), fyis, false},
		{"duplicate in clipped FYIs", asks, append(slices.Clone(fyis), PlaybookFYI{
			ID: org[100].ID, Scope: PlaybookOrg, Release: 54, ReleasedAt: fyis[52].ReleasedAt,
		}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := json.NewEncoder(w).Encode(Object{"person": Object{"id": playbookPerson}, "playbook_asks": tc.asks, "playbook_fyis": tc.fyis}); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			c, err := NewSignalPlaybook(server.URL, playbookPerson, egresstest.ApprovalApp)
			must(t, err)
			defer c.Close()
			inbox, err := c.Inbox(t.Context())
			if !tc.ok {
				if err == nil {
					t.Fatal("invalid inbox accepted after clipping")
				}
				return
			}
			must(t, err)
			if want := append(slices.Clone(org[:50]), eng); !slices.Equal(inbox.Asks, want) || inbox.MoreAsks[PlaybookOrg] != 51 || len(inbox.MoreAsks) != 1 {
				t.Fatalf("got %d asks, overflow %v; want oldest 50 org asks and the engineering ask, with 51 more org asks", len(inbox.Asks), inbox.MoreAsks)
			}
			if !slices.Equal(inbox.FYIs, fyis[:50]) || inbox.MoreFYIs != 3 || inbox.SignalURL != server.URL {
				t.Fatalf("got %d FYIs, %d more, URL %q", len(inbox.FYIs), inbox.MoreFYIs, inbox.SignalURL)
			}
		})
	}
}

func TestPlaybookDraftHashBindsDiffAndRedirectsAreNotFollowed(t *testing.T) {
	// Canonical Signal JSON fixture; in particular <, > and & aren't Go JSON escapes in the digest.
	const after = `{"name":"example","summary":"Résumé","text":"<sample> & text\r\n","title":"Example","where":null}`
	const change = `{"base_version":null,"evidence":[{"object":"fixture"}],"id":null,"item":` + after + `,"op":"set","outside_derived":false,"session":null,"sources":[],"why":"fixture"}`
	const diff = `{"after":` + after + `,"before":null}`
	const hash = "sha256:b1eafe5c633d90a52f23bc1e6a8bdf55894de0025108dede9b340c30c0014df8"
	const fixture = `{"id":"` + playbookFirst + `","scope":"org","proposer":"` + playbookPerson + `","proposal_sha256":"` + hash + `","change":` + change + `,"diff":` + diff + `,"disposition":null}`
	d, err := parsePlaybookDraft([]byte(fixture), PlaybookOrg, playbookFirst)
	if err != nil || d.Diff.After == nil || d.Diff.After.Text != "<sample> & text\r\n" || d.RawDiff != diff {
		t.Fatal("valid Signal diff failed exact hash or display parsing")
	}
	// Both conflicting items are covered by a valid hash. That alone doesn't
	// establish that the change Signal will apply is the one we show.
	mismatch, err := ParseObject([]byte(fixture))
	must(t, err)
	mismatch["change"].(Object)["item"].(Object)["text"] = "different text"
	mismatch["proposal_sha256"], err = digest(Object{"subject": PlaybookSubject(PlaybookOrg), "proposal": playbookFirst, "change": mismatch["change"], "diff": mismatch["diff"]})
	must(t, err)
	raw, err := json.Marshal(mismatch)
	must(t, err)
	if _, err := parsePlaybookDraft(raw, PlaybookOrg, playbookFirst); !errors.Is(err, ErrPlaybookItemMismatch) {
		t.Fatalf("inconsistent change and diff: %v", err)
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
	server := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}), "playbook_drafts")
	defer server.Close()
	c, err := NewSignalPlaybook(server.URL, playbookPerson, egresstest.ApprovalApp)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Drafts(t.Context(), PlaybookOrg, []string{playbookFirst}, make(chan struct{}, 2)); err == nil || reads.Load() != 1 {
		t.Fatal("redirected draft read did not fail closed")
	}
}

// The declaration is also a fail-closed request gate, before the bearer is
// acquired from the client hook or sent to any endpoint.
func TestPlaybookRejectsUndeclaredRequestsBeforeAuthorization(t *testing.T) {
	c, err := NewSignalPlaybook("https://signal.fixture.invalid", playbookPerson, func(http.Header) {
		t.Fatal("undeclared request reached authorization")
	})
	must(t, err)
	defer c.Close()
	for _, r := range []struct{ method, path string }{
		{"GET", "/api/queue?limit=1&text=false"},
		{"GET", playbookQueuePath + "act_01m6a6ft00e40r2081040g2083"},
		{"POST", "/api/actors/" + playbookPerson},
		{"GET", "/api/actors/../log"},
		{"GET", "/api/playbook/fyi"},
		{"GET", "/api/instructions"},
		{"POST", "/api/app-records"},
	} {
		if response, err := c.request(t.Context(), r.method, r.path, nil); response != nil || err != errPlaybook {
			t.Fatalf("not refused: %s %s", r.method, r.path)
		}
	}
}
