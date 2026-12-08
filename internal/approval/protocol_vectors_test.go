package approval

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/contracttest"
)

const contractDir = "../../contracts/"

type protocolVector struct {
	Name     string `json:"name"`
	Input    any    `json:"input"`
	Expected Object `json:"expected"`
}

func hashOutput(t *testing.T, statement any) Object {
	t.Helper()
	b, err := Canonical(statement)
	must(t, err)
	return Object{"canonical": string(b), "hash": fmt.Sprintf("sha256:%x", sha256.Sum256(b))}
}

func checkVectors(t *testing.T, name string, rows ...protocolVector) {
	t.Helper()
	contracttest.Check(t, contractDir+name+".json", rows)
}

func TestProtocolCanonicalVectors(t *testing.T) {
	inputs := []struct {
		name, input string
		reject      bool
	}{
		{"UTF-16 order, nested objects, prefix order", `{"\ue000":0,"𐀀":{"aa":2,"a":1},"A":3}`, false},
		{"HTML and line separators are not escaped", `"<>&\u2028\u2029"`, false},
		{"bidi and zero-width text is preserved", `"x\u202ey\u200bz\u2069"`, false},
		{"controls, quotes, backslash and slash", `"\u0000\u001f\b\f\n\r\t\"\\\/"`, false},
		{"empty values, null, booleans and array order", ` [false,true,{},[],"",null] `, false},
		{"safe integers and normalized negative zero", `[9007199254740991,-9007199254740991,-0]`, false},
		{"surrogate pair and literal backslash", `"\ud83d\ude00\\ud800"`, false},
		{"lone high surrogate", `{"s":"\ud800"}`, true},
		{"lone low surrogate in key", `{"\udc00":null}`, true},
		{"duplicate keys after decoding", `{"a":0,"\u0061":1}`, true},
		{"unsafe positive integer", `9007199254740992`, true},
		{"unsafe negative integer", `-9007199254740992`, true},
		{"fractional spelling", `1.0`, true},
		{"exponential spelling", `1e0`, true},
		{"trailing value", `{} []`, true},
		{"unescaped control", "\"\x01\"", true},
		{"depth 63", strings.Repeat("[", 63) + "0" + strings.Repeat("]", 63), false},
		{"depth 64", strings.Repeat("[", 64) + "0" + strings.Repeat("]", 64), true},
	}
	var rows []protocolVector
	for _, in := range inputs {
		v, err := parseJSON([]byte(in.input))
		if (err != nil) != in.reject {
			t.Fatalf("%s: unexpected parse result: %v", in.name, err)
		}
		out := Object{"rejected": true}
		if err == nil {
			out = hashOutput(t, v)
		}
		rows = append(rows, protocolVector{in.name, in.input, out})
	}
	invalidUTF8 := []byte{'"', 0xff, '"'}
	if _, err := parseJSON(invalidUTF8); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
	rows = append(rows, protocolVector{"invalid UTF-8", Object{"raw_hex": fmt.Sprintf("%x", invalidUTF8)}, Object{"rejected": true}})
	checkVectors(t, "canonical", rows...)
}

// Independently authored literals; updating the generated files cannot change these.
func TestProtocolLiteralHashes(t *testing.T) {
	for _, tc := range []struct{ raw, canonical, hash string }{
		{` { } `, `{}`, "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"},
		{`{"\ue000":0,"\ud800\udc00":1}`, "{\"𐀀\":1,\"\ue000\":0}", ""},
	} {
		v, err := parseJSON([]byte(tc.raw))
		must(t, err)
		got := hashOutput(t, v)
		if got["canonical"] != tc.canonical || tc.hash != "" && got["hash"] != "sha256:"+tc.hash {
			t.Fatalf("literal %q: %v", tc.raw, got)
		}
	}
}

func TestProtocolVectorMutation(t *testing.T) {
	row := protocolVector{"empty", `{}`, hashOutput(t, Object{})}
	mutated := row
	mutated.Expected = Object{"hash": "sha256:" + strings.Repeat("0", 64), "canonical": "{}"}
	encoded, err := json.MarshalIndent([]protocolVector{mutated}, "", "  ")
	must(t, err)
	if err := contracttest.Compare(append(encoded, '\n'), []protocolVector{row}); err == nil {
		t.Fatal("accepted an altered expected hash")
	}
}

const protocolEdgeText = "<>&\u2028\u2029 x\u202e\u200b 😀\n\t\x01"

func TestProtocolPlaybookProposalVectors(t *testing.T) {
	const scope = PlaybookOrg
	id := playbookFirst
	item := Object{"id": playbookSecond, "category": "rule", "version": int64(maxSafeInteger), "text": protocolEdgeText, "where": ""}
	var rows []protocolVector
	for _, op := range []string{"set", "withdraw"} {
		change := Object{"op": op, "id": playbookSecond, "why": "Fixture", "outside_derived": false,
			"evidence": []any{Object{"event": playbookSecond}}, "sources": []any{}}
		diff := Object{"before": nil, "after": nil}
		in := Object{"id": id, "scope": scope, "proposer": playbookPerson, "disposition": nil, "change": change, "diff": diff}
		if op == "set" {
			change["item"], diff["after"] = item, item
			in["provenance"] = Object{"via": "cli:playbook-propose", "path": "example.md", "content_sha256": strings.Repeat("a", 64)}
		} else {
			diff["before"] = item
		}
		out := hashOutput(t, playbookProposalStatement(scope, id, change, diff))
		wire := func() []byte {
			in["proposal_sha256"] = out["hash"]
			b, err := json.Marshal(in)
			must(t, err)
			delete(in, "proposal_sha256")
			return b
		}
		b := wire()
		draft, err := parsePlaybookDraft(b, scope, id)
		must(t, err)
		if (draft.Provenance != nil) != (op == "set") {
			t.Fatal("unexpected draft provenance projection")
		}
		if op == "set" {
			p := in["provenance"]
			delete(in, "provenance")
			_, err := parsePlaybookDraft(wire(), scope, id)
			must(t, err)
			in["provenance"] = p
		}
		rows = append(rows, protocolVector{op, in, out})
		invalid := strings.Replace(string(b), `"Fixture"`, `"\ud800"`, 1)
		if _, err := parsePlaybookDraft([]byte(invalid), scope, id); err == nil {
			t.Fatal("accepted a surrogate in a draft")
		}
		rows = append(rows, protocolVector{op + " rejects lone surrogate", invalid, Object{"rejected": true}})
	}
	checkVectors(t, "playbook-proposal-hashes", rows...)
}

func TestProtocolPlaybookBatchVectors(t *testing.T) {
	var rows []protocolVector
	for _, n := range []int{1, PlaybookBatchMax} {
		var drafts []PlaybookDraft
		var refs []PlaybookRef
		inside := false
		for i := n; i > 0; i-- { // purposely not in ID order
			d := PlaybookDraft{ID: fmt.Sprintf("evt_01m0000000e0080000000000%02d", i), Scope: PlaybookEngineering, Hash: fmt.Sprintf("sha256:%064x", i)}
			d.Change.OutsideDerived = &inside
			drafts, refs = append(drafts, d), append(refs, d.Ref())
		}
		f, err := FreezePlaybookBatch(PlaybookEngineering, drafts, nil)
		must(t, err)
		out := hashOutput(t, playbookBatchStatement(f.Refs()))
		if f.Hash() != out["hash"] {
			t.Fatal("batch hash differs from its statement")
		}
		rows = append(rows, protocolVector{fmt.Sprint(n), Object{"scope": PlaybookEngineering, "proposals": refs}, out})
	}
	checkVectors(t, "playbook-batch-hashes", rows...)
}

func TestProtocolDecisionVectors(t *testing.T) {
	const author = "act_01m0000000e008000000000001"
	var rows []protocolVector
	for _, tc := range []struct {
		name, kind, reason string
		n                  int
	}{
		{"decline one without reason", PlaybookDecline, "", 1},
		{"decline one with reason", PlaybookDecline, "Superseded by a newer draft.", 1},
		{"decline fifty without reason", PlaybookDecline, "", 50},
		{"decline fifty with non-ASCII reason", PlaybookDecline, "Déjà remplacé — 修正済み 🧭 <>&", 50},
		{"withdraw one", PlaybookWithdraw, "", 1},
	} {
		scope := PlaybookOrg
		if tc.kind == PlaybookWithdraw || tc.n == 50 {
			scope = PlaybookEngineering
		}
		var drafts []PlaybookDraft
		for i := tc.n; i >= 1; i-- {
			drafts = append(drafts, PlaybookDraft{ID: fmt.Sprintf("evt_01m0000000e0080000000000%02d", i), Scope: scope, Proposer: author, Hash: fmt.Sprintf("sha256:%064x", i)})
		}
		f, err := FreezePlaybookDecision(tc.kind, scope, drafts, tc.reason)
		must(t, err)
		statement := Object{"v": int64(1), "subject": PlaybookSubject(scope), "kind": "playbook.decline"}
		if tc.kind == PlaybookWithdraw {
			statement["kind"] = "playbook.withdraw"
			statement["proposal"], statement["proposal_sha256"] = drafts[0].ID, drafts[0].Hash
		} else {
			refs := make([]any, 0, tc.n)
			for i := len(drafts) - 1; i >= 0; i-- { // ascending, unlike the input to Freeze
				refs = append(refs, Object{"proposal": drafts[i].ID, "proposal_sha256": drafts[i].Hash})
			}
			statement["proposals"], statement["reason"] = refs, nil
			if tc.reason != "" {
				statement["reason"] = tc.reason
			}
		}
		out := hashOutput(t, statement)
		if f.Hash() != out["hash"] {
			t.Fatal("frozen hash differs from its documented statement")
		}
		rows = append(rows, protocolVector{tc.name, statement, out})
	}
	checkVectors(t, "decision-hashes", rows...)
}

func TestProtocolPlaybookRestoreVectors(t *testing.T) {
	var restores, fyis []protocolVector
	for _, tc := range []struct {
		name    string
		target  any
		release int64
	}{{"restore an older release", playbookFirst, 3}, {"restore release zero", nil, 1}} {
		binding := restoreBinding(PlaybookOrg, tc.target, playbookSecond)
		out := hashOutput(t, binding)
		restores = append(restores, protocolVector{tc.name, Object{"scope": PlaybookOrg, "target": tc.target, "base": playbookSecond}, out})
		meta := Object{"op": "restore", "target": tc.target, "base": playbookSecond}
		fyi := Object{"id": playbookSecond, "release": tc.release, "scope": PlaybookOrg,
			"subject": PlaybookSubject(PlaybookOrg), "type": playbookRestoreType, "metadata": meta}
		fyis = append(fyis, protocolVector{tc.name, fyi, out})
	}
	checkVectors(t, "playbook-restore-hashes", restores...)
	checkVectors(t, "fyi-restore-binding", fyis...)
}

func TestProtocolPlaybookOwnerVectors(t *testing.T) {
	const other = "act_01m6a6ft00e40r2081040g2082"
	var rows []protocolVector
	for _, tc := range []struct {
		scope, op string
		owners    []string
	}{{PlaybookOrg, "add", []string{other}}, {PlaybookEngineering, "remove", []string{playbookPerson, other}}} {
		state := PlaybookOwnerList{Base: playbookFirst, Owners: tc.owners}
		review, err := state.Change(tc.scope, tc.op, playbookPerson)
		must(t, err)
		out := hashOutput(t, playbookOwnerStatement(tc.scope, playbookOwnerType(tc.scope), state.Base, review.After))
		if review.Hash != out["hash"] {
			t.Fatal("owner-list hash differs from its statement")
		}
		rows = append(rows, protocolVector{tc.op, Object{"scope": tc.scope, "operation": tc.op, "person": playbookPerson,
			"base": state.Base, "before": state.Owners}, out})
	}
	checkVectors(t, "playbook-owner-hashes", rows...)
}

func TestProtocolReleaseManifestVectors(t *testing.T) {
	var rows []protocolVector
	for _, items := range [][]playbookVersionRef{{}, {
		{playbookFirst, 1, "sha256:" + strings.Repeat("a", 64)},
		{playbookSecond, maxSafeInteger, "sha256:" + strings.Repeat("b", 64)},
	}} {
		v, err := releaseManifestStatement(items)
		must(t, err)
		rows = append(rows, protocolVector{fmt.Sprint(len(items)), v, hashOutput(t, v)})
	}
	checkVectors(t, "playbook-release-manifest-hashes", rows...)
}

func TestProtocolInstructionVersionVectors(t *testing.T) {
	var rows []protocolVector
	for _, key := range []string{"name", "category"} {
		item := Object{key: "rule", "where": "", "text": protocolEdgeText}
		statement, err := instructionVersionStatement(PlaybookOrg, playbookFirst, maxSafeInteger, item)
		must(t, err)
		rows = append(rows, protocolVector{key, Object{"scope": PlaybookOrg, "id": playbookFirst, "version": int64(maxSafeInteger), "item": item}, hashOutput(t, statement)})
	}
	checkVectors(t, "playbook-instruction-version-hashes", rows...)
}

func TestProtocolClaimEnvelopeVectors(t *testing.T) {
	var rows []protocolVector
	for _, stamp := range []string{"2026-01-02T01:02:03.987654321-08:00", "2026-01-02T01:02:03Z"} {
		at := iso(t, stamp)
		id := []byte{0, 1, 0xff}
		out := claimAssertion(id, at)
		out["challenge_lifetime_seconds"] = int64(ClaimReviewLifetime / time.Second)
		rows = append(rows, protocolVector{stamp, Object{"verified_at": stamp, "raw_credential_id_hex": fmt.Sprintf("%x", id)}, out})
	}
	checkVectors(t, "claim-envelope", rows...)
}

func updateJournalFixture(t *testing.T) bool {
	t.Helper()
	if !*contracttest.Update {
		return false
	}
	j, _ := fixtureJournal(t, false)
	rows := fixture(t, "journal")
	s := signalFake(t)
	drain(t, j, s, who, DrainResult{Sent: len(rows)})
	for i, b := range s.stored {
		o, err := ParseObject(b)
		must(t, err)
		obj(rows[i])["body"] = o
	}
	contracttest.Write(t, contractDir+"journal.json", rows)
	return true
}
