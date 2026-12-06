package approval

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/contracttest"
)

var who = SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "winton"}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func obj(v any) Object { o, _ := v.(Object); return o }

func fixture(t *testing.T, name string) []any {
	t.Helper()
	b, err := os.ReadFile("../../contracts/" + name + ".json")
	must(t, err)
	v, err := parseJSON(b)
	must(t, err)
	return v.([]any)
}

func TestCanonicalHashes(t *testing.T) {
	vectors := fixture(t, "hashes")
	for _, v := range vectors {
		c := obj(v)
		t.Run(text(c, "note"), func(t *testing.T) {
			if rejected, ok := c["reject"].(bool); ok && rejected {
				if _, err := ParseObject([]byte(text(c, "raw_json"))); err == nil {
					t.Fatal("accepted malformed claim input")
				}
				return
			}
			b, err := Canonical(c["value"])
			must(t, err)
			if *contracttest.Update {
				c["canonical"] = string(b)
			} else if string(b) != text(c, "canonical") {
				t.Fatalf("canonical JSON = %q, want %q", b, c["canonical"])
			}
			h, err := digest(obj(c["value"]))
			must(t, err)
			if *contracttest.Update {
				c["hash"] = h
			} else if h != c["hash"] {
				t.Fatalf("digest = %s, want %s", h, c["hash"])
			}
			roundTrip, err := parseJSON(b)
			must(t, err)
			again, err := Canonical(roundTrip)
			must(t, err)
			if !bytes.Equal(again, b) {
				t.Fatal("canonical value did not round trip")
			}
		})
	}
	if *contracttest.Update && !t.Failed() {
		contracttest.Write(t, "../../contracts/hashes.json", vectors)
	}
}

func TestRunWorktreeParamIsOptionalAndHashed(t *testing.T) {
	schema := Run.ParamsSchema()
	for _, field := range schema["required"].([]any) {
		if field == "worktree" || field == "continue" {
			t.Fatalf("%s is required by the advertised schema", field)
		}
	}
	if prop := obj(obj(schema["properties"])["continue"]); prop["type"] != "string" || prop["pattern"] != runnerIDPattern.String() {
		t.Fatalf("continue property = %v", prop)
	}
	if prop := obj(obj(schema["properties"])["worktree"]); prop["type"] != "string" || prop["pattern"] != `^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$` {
		t.Fatalf("worktree property = %v", prop)
	}
	for _, row := range fixture(t, "hashes") {
		vector := obj(row)
		value := obj(vector["value"])
		if value["type"] != string(Run) {
			continue
		}
		p := Proposal{Request: Request{Type: Run, Params: obj(value["params"])}, ID: text(value, "id"), Salt: text(value, "salt"), Status: "pending"}
		b := Binding{Account: text(value, "account"), Destination: obj(value["destination"])}
		old, err := Freeze(p, b, "")
		must(t, err)
		if old.Hash != text(vector, "hash") {
			t.Fatal("existing approval hash changed")
		}
		p.Params["worktree"] = "Feature-1.0_next"
		withTree, err := Freeze(p, b, "")
		must(t, err)
		if withTree.Hash == old.Hash || withTree.ParamsHash == old.ParamsHash || withTree.Params["worktree"] != p.Params["worktree"] {
			t.Fatal("worktree is not bound to the frozen parameters and hashes")
		}
		// The continuation vector already has a runner ID; change it rather
		// than assigning the same value and expecting the hash to move.
		p.Params["continue"] = "run_01m7x1v080ec1r60r30c1g60r4"
		withContinuation, err := Freeze(p, b, "")
		must(t, err)
		if withContinuation.Hash == withTree.Hash || withContinuation.ParamsHash == withTree.ParamsHash || withContinuation.Params["continue"] != p.Params["continue"] {
			t.Fatal("continue is not bound to the frozen parameters and hashes")
		}
		for _, invalid := range []any{nil, int64(1), "", "ses_dcb1a19a1ffeabcdefghijklmn", "run_81m7x1v080ec1r60r30c1g60r3", "run_01m7x1v0806c1r60r30c1g60r3", "run_01m7x1v080ec1060r30c1g60r3"} {
			p.Params["continue"] = invalid
			if err := Run.CheckParams(p.Params); err != Invalid("/params/continue") {
				t.Errorf("continue %#v: got %v, want invalid continue", invalid, err)
			}
		}
		delete(p.Params, "continue")
		for _, invalid := range []any{nil, int64(1), "", ".", "..", "-name", "sub/name", "/outside", "name\n", strings.Repeat("a", 101)} {
			p.Params["worktree"] = invalid
			if err := Run.CheckParams(p.Params); err != Invalid("/params/worktree") {
				t.Errorf("worktree %#v: got %v, want invalid worktree", invalid, err)
			}
		}
	}
}

func TestRunnerSubjectsAcceptSignalHandles(t *testing.T) {
	for _, handle := range []string{"0", "9.test_name-2", "a" + strings.Repeat("9", 63)} {
		who := SignalIdentity{Person: who.Person, Handle: handle}
		runner := "run_01m7x1v080ec1r60r30c1g60r3"
		s := &proposalState{View: View{Proposal: Proposal{RunnerID: runner, Request: Request{Type: Run}}}}
		b, err := record("jrn_01m6a6ft00e81840g2081040g2", &frame{Kind: "runner_closed", Runner: &RunnerEvent{Kind: RunnerClosed}}, s, who)
		must(t, err)
		o, err := ParseObject(b)
		must(t, err)
		if o["subject"] != "agent-run:"+handle+":"+strings.TrimPrefix(runner, "run_") {
			t.Fatal("runner subject does not carry the Signal handle")
		}
	}
	for _, handle := range []string{"_start", "Upper", "a" + strings.Repeat("x", 64)} {
		if (SignalIdentity{Person: who.Person, Handle: handle}).Valid() {
			t.Fatalf("accepted %q", handle)
		}
	}
}

func TestStrictJSON(t *testing.T) {
	for _, s := range []string{`1.0`, `1e0`, `-1E2`, `9007199254740992`, `-9007199254740992`, `01`, `{"a":1,"\u0061":2}`,
		`"\ud800"`, `"\udc00x"`, `"\ud800\ud800"`, "\"a\x01b\"", `[1,]`, `{}x`, ``, `nul`, `"\x41"`, "\"\xff\"",
		strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65)} {
		if _, err := parseJSON([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
	v, err := parseJSON([]byte(` [9007199254740991, -0, "\ud83d\udc4d", "\\ud800", {"b": null}] `))
	must(t, err)
	b, err := Canonical(v)
	must(t, err)
	if string(b) != `[9007199254740991,0,"👍","\\ud800",{"b":null}]` {
		t.Fatalf("decoded %q", b)
	}
}

func TestFallbackMergeSignalContract(t *testing.T) {
	const note = "Reviewed without check runs: GitHub merge state, Actions workflow runs and commit statuses."
	for _, tc := range []struct {
		kind         string
		result       Result
		wantEvidence string
	}{
		{"executed", Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("b", 40), Text: "Merged."}, note},
		{"executed", Result{ConfirmedBy: "read_back", Native: "github:merge:" + strings.Repeat("b", 40), Evidence: "Read back."}, "Read back. " + note},
		{"failed", Result{ConfirmedBy: "pre_dispatch", Error: "stopped"}, note},
		{"failed", Result{ConfirmedBy: "read_back", Error: "merged_otherwise", Evidence: strings.Repeat("👍", maxNote)},
			strings.Repeat("👍", maxNote-len(note)-2) + "… " + note},
	} {
		t.Run(tc.kind+"/"+tc.result.ConfirmedBy, func(t *testing.T) {
			j := open(t, scratch(t), t0)
			p := put(t, j, mergeRequest())
			normal := freeze(t, p, "")
			resolved := Resolved{Binding: normal.Binding, MergeEvidence: MergeEvidenceWorkflowRuns}
			f, err := resolved.Freeze(p, "")
			must(t, err)
			must(t, j.Approve(f, t0))
			_, err = j.Start(p.ID, t0)
			must(t, err)
			must(t, j.SetResult(p.ID, tc.result, t0))
			s := signalFake(t)
			drain(t, j, s, who, DrainResult{Sent: 4})
			parse := func(i int) Object {
				o, err := ParseObject(s.stored[i])
				must(t, err)
				return o
			}
			sealed := func(o Object) Object { return obj(obj(o["sealed"])["metadata"]) }
			approved, started, result := parse(1), parse(2), parse(3)
			if dest := obj(sealed(approved)["destination"]); len(dest) != 3 || !maps.Equal(dest, normal.Destination) {
				t.Fatalf("Signal destination differs from main: %v", dest)
			}
			if f.Hash != normal.Hash || f.ParamsHash != normal.ParamsHash || obj(approved["metadata"])["approved_hash"] != f.Hash ||
				obj(started["metadata"])["approved_hash"] != f.Hash ||
				status(t, j, p.ID, t0, tc.kind).Frozen.MergeEvidence != MergeEvidenceWorkflowRuns {
				t.Fatal("Signal hash changed or the journal lost the local evidence mode")
			}
			notes := sealed(result)
			if got := text(notes, "evidence"); got != tc.wantEvidence || utf8.RuneCountInString(got) > maxNote ||
				text(notes, "result") != tc.result.Text {
				t.Fatal("outcome did not preserve the result and carry bounded review evidence")
			}
		})
	}
}

func TestLegacyJobsEvidenceReplaysGoldenSignalResult(t *testing.T) {
	dir := scratch(t)
	log, err := os.ReadFile("testdata/legacy-jobs.journal")
	must(t, err)
	want, err := os.ReadFile("testdata/legacy-jobs-result.json")
	must(t, err)
	must(t, os.Mkdir(dir, 0700))
	must(t, os.WriteFile(filepath.Join(dir, "journal.log"), log, 0600))
	j := open(t, dir, t0)
	s := signalFake(t)
	drain(t, j, s, who, DrainResult{Sent: 4})
	if got := s.stored[3]; !bytes.Equal(got, want) {
		t.Fatalf("replayed legacy result = %s\nwant exactly %s", got, want)
	}
}

func TestPublicID(t *testing.T) {
	early, err := newID("apr", t0)
	must(t, err)
	late, err := newID("apr", t0.Add(time.Millisecond))
	must(t, err)
	if early >= late || !ValidID(early, "apr") || ValidID(early, "run") || !ValidID("apr_01m7wyd4m0f858m2ga1850m2ga", "apr") {
		t.Fatalf("invalid generated ids %q %q", early, late)
	}
	for _, s := range []string{"81m7wyd4m0f858m2ga1850m2ga", "01m7wyd4m0f858m2ga1850m2g", "01m7wyd4m0f858m2ga1850m2gu", "01m7wyd4m0a858m2ga1850m2ga"} {
		if ValidID("apr_"+s, "apr") {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestActionSchemas(t *testing.T) {
	for _, c := range []struct {
		a     Action
		p     Object
		field Invalid
	}{
		{Merge, mergeRequest().Params, ""},
		{Post, Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": "hi\n"}, ""},
		{Post, Object{"workspace": "T1", "channel": "C1", "text": "hi"}, "/params/thread_ts"},
		{Post, Object{"workspace": "T1", "channel": "C1", "thread_ts": "1.2", "text": "hi"}, "/params/thread_ts"},
		{Post, Object{"workspace": "T1", "channel": "C1", "thread_ts": nil, "text": ""}, "/params/text"},
		{Run, Object{"checkout": "beacon", "prompt": strings.Repeat("👍", 32_000), "model": "a/b"}, ""},
		{Run, Object{"checkout": "beacon", "prompt": strings.Repeat("👍", 32_001), "model": "a/b"}, "/params/prompt"},
		{Run, Object{"checkout": "Beacon", "prompt": "p", "model": "a/b"}, "/params/checkout"},
		{Run, Object{"checkout": "beacon", "prompt": "p", "model": "opus"}, "/params/model"},
	} {
		err := validate(c.p, "/params", paramsSchemas[c.a])
		if c.field == "" && err != nil || c.field != "" && err != c.field {
			t.Errorf("%s validate = %#v, want %q", c.a, err, c.field)
		}
	}
	for k, bad := range (Object{"head": "ab", "method": "fast-forward", "number": int64(0), "extra": true}) {
		p := mergeRequest().Params
		p[k] = bad
		if err := validate(p, "/params", paramsSchemas[Merge]); err != Invalid("/params/"+k) {
			t.Errorf("accepted invalid %s: %#v", k, err)
		}
	}
	for _, end := range []string{"\n", "\r", "\r\n", "\u2028", "\u0085"} {
		for _, k := range []string{"repo", "base", "head", "method"} {
			p := mergeRequest().Params
			p[k] = p[k].(string) + end
			if err := validate(p, "/params", paramsSchemas[Merge]); err != Invalid("/params/"+k) {
				t.Errorf("accepted trailing terminator in %s", k)
			}
		}
		r := Object{"op": "propose", "type": string(Merge), "params": mergeRequest().Params, "reason": "r", "agent": Object{"name": "bosun"}}
		for _, k := range []string{"name", "session"} {
			a := obj(r["agent"])
			a[k] = "bosun" + end
			if _, err := ParseRequest(r); err != Invalid("/agent/"+k) {
				t.Errorf("accepted trailing terminator in agent %s", k)
			}
			a[k] = "bosun"
		}
	}
}

// Play the fixture through production journal transitions, fixing ids, salts, times and replay nonces only.
// Slack without a trusted intake never goes on a shared subject.
func fixtureJournal(t *testing.T, omitDeclineNote bool) (*Journal, []Object) {
	t.Helper()
	dir := scratch(t)
	var replayNonce string
	hooks := journalHooks{func(prefix string, at time.Time) (string, error) {
		if prefix == "jrn" {
			return "jrn_01m6a6ft00e81840g2081040g2", nil
		}
		return newID(prefix, at)
	}, func() string { return replayNonce }, syncJournal}
	j, err := openJournal(dir, iso(t, "2026-11-20T16:59:00.000Z"), "", hooks)
	must(t, err)
	t.Cleanup(func() { j.Close() })
	var expected []Object
	for _, v := range fixture(t, "journal") {
		r := obj(obj(v)["body"])
		kind := text(r, "type")
		m, sealed := obj(r["metadata"]), obj(r["sealed"])
		s := obj(sealed["metadata"])
		id, a := text(m, "proposal"), Action(text(m, "action"))
		at := iso(t, text(r, "occurred_at"))
		replayNonce = text(sealed, "replay_nonce")
		if replayNonce == "" {
			replayNonce = strings.Repeat("0", 32)
		}
		switch kind {
		case "app.action.proposed":
			pr := obj(m["proposer"])
			request := Request{Type: a, Params: obj(s["params"]), Agent: text(pr, "agent"), Session: text(pr, "session"), Reason: text(s, "reason")}
			must(t, request.check())
			p := Proposal{Request: request, ID: id, Salt: text(s, "salt"), Status: "pending", Version: 1,
				RunnerID: text(m, "runner_id"), ProposedAt: at, ExpiresAt: at.Add(Lifetime)}
			p.ParamsHash, err = paramsDigest(a, p.Params, p.Salt)
			must(t, err)
			_, err = j.add(p)
			must(t, err)
		case "app.action.approved":
			p, _, err := j.Get(id, at)
			must(t, err)
			selected := ""
			if s["original_model"] != nil {
				selected = text(obj(s["params"]), "model")
			}
			f, err := Freeze(p.Proposal, Binding{text(s, "origin"), text(s, "account"), obj(s["destination"])}, selected)
			must(t, err)
			must(t, j.Approve(f, at))
		case "app.action.started":
			_, err := j.Start(id, at)
			must(t, err)
		case "app.action.executed", "app.action.failed":
			must(t, j.SetResult(id, Result{text(m, "confirmed_by"), text(m, "native"), text(m, "error"), text(s, "evidence"), text(s, "result")}, at))
		case "app.action.outcome_unknown":
			must(t, j.Unknown(id, text(m, "reason"), at))
		case "app.action.expired":
			must(t, j.Shutdown(at))
			must(t, j.Close())
			j, err = openJournal(dir, at, "", hooks)
			must(t, err)
		case "app.action.withdrawn":
			_, err := j.Withdraw(id, "", at)
			must(t, err)
		case "app.action.declined":
			if omitDeclineNote {
				delete(r, "sealed")
				delete(s, "note")
			}
			must(t, j.Decline(id, text(s, "note"), at))
		case "app.runner.working", "app.runner.waiting", "app.runner.finished", "app.runner.closed":
			event := RunnerEvent{Kind: RunnerKind("runner_" + strings.TrimPrefix(kind, "app.runner."))}
			switch event.Kind {
			case RunnerWaiting:
				event.Text = text(s, "question")
			case RunnerFinished:
				event.Text = text(s, "report")
				event.SpendUSD = 0.125 // local spend must not change the Signal contract fixture
			}
			must(t, j.RecordRunner(id, event, at))
		default:
			t.Fatalf("unhandled fixture %s", kind)
		}
		expected = append(expected, r)
	}
	return j, expected
}

func iso(t *testing.T, s string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339Nano, s)
	must(t, err)
	return at
}
