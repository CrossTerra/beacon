package approval

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

var (
	loopWho     = SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}
	loopCreate  = strings.Repeat("a", 40)
	loopHead    = strings.Repeat("b", 40)
	loopFixed   = strings.Repeat("c", 40)
	loopLimits  = ReviewLoopLimits{Builder: "Stay within the brief.\nDo not merge or deploy.", Review: "Review only the named head.\nDo not push."}
	loopJournal = "jrn_01m6a6ft00e81840g2081040g2"
)

func loopParams() Object {
	return Object{
		"repo": "example/beacon", "base": "main", "branch": "feature/loop", "pr": int64(42), "checkout": "beacon",
		"builder": Object{"worktree": "loop-builder", "create_at": loopCreate, "model": "anthropic/claude-sonnet#high",
			"prompt": "Build the brief on {{branch}} in {{repo}}, starting at {{head}}."},
		"reviewer": Object{"worktree": "loop-reviewer", "create_at": loopCreate, "model": "openai/gpt-5#high"},
		"templates": Object{"review": "Review {{head}} of {{repo}}#{{pr}}.\n{{findings}}\n{{threads}}",
			"fix": "Address these findings at {{head}}:\n{{findings}}", "gate_fix": "Fix these checks at {{head}}:\n{{checks}}\n{{threads}}",
			"update": "Bring {{branch}} up to date with {{base}} from {{head}}."},
		"caps":     Object{"review_rounds": int64(3), "gate_rounds": int64(3), "runs": int64(12)},
		"fix_nits": "first_round", "bugbot_wait_minutes": int64(15),
		"merge":    Object{"mode": "include", "method": "squash"},
		"deadline": "2026-12-14T00:00:00.000Z",
	}
}

func loopBinding(params Object) Binding {
	d := Object{"repository_node": "R_kgDOFixture01", "pr_node": "PR_kwDOFixture42", "base": params["base"],
		"branch": params["branch"], "checkout_id": "beacon", "read_account": int64(1001), "write_account": int64(1002)}
	if _, create := params["create"]; create {
		d["pr_node"] = nil
	}
	return Binding{Origin: "https://api.github.com", Account: "fixture-writer", Destination: d}
}

func loopProposal(id string, params Object) Proposal {
	return Proposal{Request: Request{Type: ReviewLoop, Params: params, Reason: "Ship the brief as one pull request.", Agent: "fixture-assistant"},
		ID: id, Salt: strings.Repeat("1", 32), Status: "pending", Version: 1}
}

func createParams() Object {
	p := loopParams()
	delete(p, "pr")
	p["create"] = Object{"title": "Add the fixture feature", "body": "Implements the brief.\n\nNo deploy."}
	p["reviewer"].(Object)["create_at"] = nil
	p["merge"] = Object{"mode": "off", "method": nil}
	return p
}

func setModels(builder, reviewer string) func(Object) {
	return func(p Object) {
		p["builder"].(Object)["model"] = builder
		p["reviewer"].(Object)["model"] = reviewer
	}
}

func TestReviewLoopHashVectors(t *testing.T) {
	const id = "apr_01m7wyd4m0f858m2ga1850m2ga"
	var rows []protocolVector
	for _, tc := range []struct {
		name              string
		params            Object
		builder, reviewer string
		refused           bool
	}{
		{"existing PR, include merge, no edits", loopParams(), "", "", false},
		{"created PR, merge off", createParams(), "", "", false},
		{"builder model edited", loopParams(), "google/gemini-2.5-pro", "", false},
		{"reviewer model edited", loopParams(), "", "google/gemini-2.5-pro", false},
		{"both models edited", loopParams(), "xai/grok-4", "google/gemini-2.5-pro#low", false},
		{"selected model equal to the proposal is not an edit", loopParams(), "anthropic/claude-sonnet#high", "", false},
		{"same final model name under different providers", withModels("anthropic/claude", "bedrock/claude"), "", "", false},
		{"final model name may equal the other provider", withModels("openrouter/vendor/anthropic", "anthropic/claude"), "", "", false},
		{"case-only provider difference is refused", withModels("Anthropic/claude", "anthropic/claude"), "", "", true},
		{"router path segment matching the other provider is refused", withModels("openrouter/anthropic/claude", "anthropic/claude-opus"), "", "", true},
		{"same provider with different models is refused", withModels("openai/gpt-5", "openai/o3"), "", "", true},
		{"reasoning-effort suffixes do not separate a provider", withModels("openai/gpt-5#high", "openai/gpt-5#low"), "", "", true},
		{"a model edit that shares the builder's provider is refused", loopParams(), "", "anthropic/claude-opus", true},
	} {
		p := loopProposal(id, tc.params)
		must(t, CheckReviewLoopParams(p.Params))
		b := loopBinding(tc.params)
		selected := Object{}
		setText(selected, "builder", tc.builder)
		setText(selected, "reviewer", tc.reviewer)
		input := Object{"id": p.ID, "salt": p.Salt, "params": cloneParams(p.Params),
			"binding": Object{"origin": b.Origin, "account": b.Account, "destination": b.Destination},
			"limits":  loopLimits.object(), "selected": selected}
		f, err := FreezeReviewLoop(p, b, loopLimits, tc.builder, tc.reviewer)
		if tc.refused {
			if !errors.Is(err, Refusal{Code: ReviewNotIndependent}) {
				t.Fatalf("%s: got %v, want %s", tc.name, err, ReviewNotIndependent)
			}
			rows = append(rows, protocolVector{Name: tc.name, Input: input, Expected: Object{"refused": ReviewNotIndependent}})
			continue
		}
		must(t, err)
		proposed := hashOutput(t, Object{"type": string(ReviewLoop), "params": p.Params, "salt": p.Salt})
		if want, err := paramsDigest(ReviewLoop, p.Params, p.Salt); err != nil || proposed["hash"] != want {
			t.Fatal("params_hash does not cover exactly the proposed parameters")
		}
		approvedParams := hashOutput(t, Object{"type": string(ReviewLoop), "params": f.Params, "salt": p.Salt})
		approved := hashOutput(t, reviewLoopApprovedStatement(p.ID, f.Params, loopLimits, b, p.Salt))
		if approvedParams["hash"] != f.ParamsHash || approved["hash"] != f.Hash {
			t.Fatalf("%s: frozen hashes do not match their statements", tc.name)
		}
		if (tc.builder == "" || tc.builder == text(tc.params["builder"].(Object), "model")) && tc.reviewer == "" && f.ParamsHash != proposed["hash"] {
			t.Fatalf("%s: an unedited statement changed its parameters hash", tc.name)
		}
		expected := Object{"params_hash": proposed, "approved_params_hash": approvedParams, "approved_hash": approved,
			"edited": f.reviewLoopEdited()}
		if f.OriginalModels != nil {
			expected["original_models"] = f.OriginalModels.object()
		}
		rows = append(rows, protocolVector{Name: tc.name, Input: input, Expected: expected})
	}
	checkVectors(t, "review-loop-hashes", rows...)
}

func withModels(builder, reviewer string) Object {
	p := loopParams()
	setModels(builder, reviewer)(p)
	return p
}

func TestReviewLoopStatementBindsLimitsAndIdentities(t *testing.T) {
	p := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	b := loopBinding(p.Params)
	f, err := FreezeReviewLoop(p, b, loopLimits, "", "google/gemini-2.5-pro")
	must(t, err)
	if text(p.Params["reviewer"].(Object), "model") != "openai/gpt-5#high" {
		t.Fatal("freeze edited the proposal's own parameters")
	}
	for name, change := range map[string]func(*Binding, *ReviewLoopLimits){
		"builder limits":   func(_ *Binding, l *ReviewLoopLimits) { l.Builder += " " },
		"review limits":    func(_ *Binding, l *ReviewLoopLimits) { l.Review += " " },
		"API origin":       func(b *Binding, _ *ReviewLoopLimits) { b.Origin = "https://github.example.test" },
		"write login":      func(b *Binding, _ *ReviewLoopLimits) { b.Account = "other-writer" },
		"repository node":  func(b *Binding, _ *ReviewLoopLimits) { b.Destination["repository_node"] = "R_kgDOOther" },
		"PR node":          func(b *Binding, _ *ReviewLoopLimits) { b.Destination["pr_node"] = "PR_kwDOOther" },
		"read account":     func(b *Binding, _ *ReviewLoopLimits) { b.Destination["read_account"] = int64(9) },
		"write account":    func(b *Binding, _ *ReviewLoopLimits) { b.Destination["write_account"] = int64(9) },
		"checkout binding": func(b *Binding, _ *ReviewLoopLimits) { b.Destination["checkout_id"] = "other" },
	} {
		nb, nl := loopBinding(p.Params), loopLimits
		change(&nb, &nl)
		g, err := FreezeReviewLoop(p, nb, nl, "", "google/gemini-2.5-pro")
		must(t, err)
		if g.Hash == f.Hash {
			t.Errorf("%s is not bound by approved_hash", name)
		}
		if g.ParamsHash != f.ParamsHash {
			t.Errorf("%s changed approved_params_hash", name)
		}
	}
	for name, change := range map[string]func(*Binding){
		"PR node with create": func(b *Binding) { b.Destination["pr_node"] = nil },
		"different base":      func(b *Binding) { b.Destination["base"] = "release" },
		"extra identity":      func(b *Binding) { b.Destination["checkout_inode"] = int64(7) },
		"missing account":     func(b *Binding) { delete(b.Destination, "read_account") },
		"plain HTTP origin":   func(b *Binding) { b.Origin = "http://api.github.com" },
	} {
		nb := loopBinding(p.Params)
		change(&nb)
		if _, err := FreezeReviewLoop(p, nb, loopLimits, "", ""); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := FreezeReviewLoop(p, b, ReviewLoopLimits{Builder: "x"}, "", ""); err != Invalid("/limits/review") {
		t.Fatalf("missing review limits: %v", err)
	}
	if _, err := FreezeReviewLoop(p, b, ReviewLoopLimits{Builder: strings.Repeat("x", ReviewLoopTemplateMax+1), Review: "x"}, "", ""); err != Invalid("/limits/builder") {
		t.Fatalf("oversized limits: %v", err)
	}
	approved := p
	approved.Status = "approved"
	if _, err := FreezeReviewLoop(approved, b, loopLimits, "", ""); err != ErrTransition {
		t.Fatal("an approved loop was frozen again")
	}
	approved.Status = "needs_reapproval"
	if _, err := FreezeReviewLoop(approved, b, loopLimits, "", ""); err != nil {
		t.Fatal("a loop needing reapproval cannot be frozen", err)
	}
}

func TestReviewLoopParamsShape(t *testing.T) {
	for name, change := range map[string]func(Object){
		"both pr and create":       func(p Object) { p["create"] = Object{"title": "t", "body": ""} },
		"neither pr nor create":    func(p Object) { delete(p, "pr") },
		"missing default":          func(p Object) { delete(p, "fix_nits") },
		"unknown field":            func(p Object) { p["session"] = "x" },
		"review rounds over cap":   func(p Object) { p["caps"].(Object)["review_rounds"] = int64(6) },
		"no review rounds":         func(p Object) { p["caps"].(Object)["review_rounds"] = int64(0) },
		"runs under bound":         func(p Object) { p["caps"].(Object)["runs"] = int64(1) },
		"Bugbot wait over bound":   func(p Object) { p["bugbot_wait_minutes"] = int64(61) },
		"method with merge off":    func(p Object) { p["merge"] = Object{"mode": "off", "method": "squash"} },
		"no method with include":   func(p Object) { p["merge"] = Object{"mode": "include", "method": nil} },
		"rebase method":            func(p Object) { p["merge"] = Object{"mode": "include", "method": "rebase"} },
		"whole-second deadline":    func(p Object) { p["deadline"] = "2026-12-14T00:00:00Z" },
		"short create_at":          func(p Object) { p["builder"].(Object)["create_at"] = "abc" },
		"oversized template":       func(p Object) { p["templates"].(Object)["fix"] = strings.Repeat("x", ReviewLoopTemplateMax+1) },
		"missing template":         func(p Object) { delete(p["templates"].(Object), "update") },
		"reviewer with a prompt":   func(p Object) { p["reviewer"].(Object)["prompt"] = "x" },
		"unknown nits mode":        func(p Object) { p["fix_nits"] = "sometimes" },
		"fractional or text round": func(p Object) { p["caps"].(Object)["gate_rounds"] = "3" },
	} {
		p := loopParams()
		change(p)
		if CheckReviewLoopParams(p) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	p := loopParams()
	p["caps"].(Object)["gate_rounds"] = int64(0)
	p["bugbot_wait_minutes"] = int64(0)
	must(t, CheckReviewLoopParams(p))
	must(t, CheckReviewLoopParams(createParams()))
}

func TestReviewModelsIndependent(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"anthropic/claude", "openai/gpt", true},
		{"anthropic/claude", "bedrock/claude", true},
		{"openrouter/vendor/anthropic", "anthropic/claude", true},
		{"Anthropic/x", "anthropic/x", false},
		{"openrouter/anthropic/x", "anthropic/y", false},
		{"anthropic/y", "openrouter/anthropic/x", false},
		{"openrouter/anthropic/x", "openrouter/openai/y", false},
		{"openai/gpt#high", "openai/gpt#low", false},
	} {
		if got := ReviewModelsIndependent(tc.a, tc.b); got != tc.want {
			t.Errorf("%s and %s: independent %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
}

type loopFixture struct {
	t      *testing.T
	schema recordShape
	seq    int64
	at     time.Time
	rows   []protocolVector
}

func (x *loopFixture) next() (int64, time.Time) {
	x.seq++
	x.at = x.at.Add(time.Second)
	return x.seq, x.at
}

func (x *loopFixture) add(name string, wire []byte, err error, features ...string) {
	x.t.Helper()
	must(x.t, err)
	o, err := ParseObject(wire)
	must(x.t, err)
	if !x.schema.accepts(o) {
		x.t.Fatalf("%s does not match exactly one record shape: %s", name, wire)
	}
	got := recordFeatures(wire)
	for _, f := range append([]string{"review_loop_records"}, features...) {
		if !slices.Contains(got, f) {
			x.t.Fatalf("%s omitted the %s capability check: %v", name, f, got)
		}
	}
	x.rows = append(x.rows, protocolVector{Name: name, Input: nil, Expected: o})
}

func (x *loopFixture) action(name string, s *proposalState, kind string, f *Frozen, result *Result, reason string, features ...string) {
	x.t.Helper()
	if !s.queuesSignalRecord(kind) {
		x.t.Fatalf("%s would not be queued", name)
	}
	seq, at := x.next()
	e := &frame{Kind: kind, ID: s.ID, Seq: seq, At: at.UnixMilli(), Nonce: strings.Repeat("0", 31) + string(rune('a'+seq%6)), Frozen: f, Result: result, Reason: reason}
	if f != nil {
		s.Frozen = f
	}
	wire, err := record(loopJournal, e, s, loopWho)
	x.add(name, wire, err, features...)
}

func (x *loopFixture) step(name string, loop Proposal, step LoopStep) {
	x.t.Helper()
	seq, at := x.next()
	wire, err := LoopStepRecord(loopJournal, seq, at, loop, loopWho, step)
	x.add(name, wire, err)
}

func (x *loopFixture) end(name string, loop Proposal, end LoopEnd) {
	x.t.Helper()
	seq, at := x.next()
	wire, err := LoopEndRecord(loopJournal, seq, at, loop, loopWho, end)
	x.add(name, wire, err)
}

func loadRecordSchema(t *testing.T) recordShape {
	var schema recordShape
	b, err := os.ReadFile(contractDir + "records.schema.json")
	must(t, err)
	must(t, json.Unmarshal(b, &schema))
	return schema
}

func TestProtocolReviewLoopRecords(t *testing.T) {
	x := &loopFixture{t: t, schema: loadRecordSchema(t), at: iso(t, "2026-12-13T12:00:00.000Z")}
	loop := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	loop.ParamsHash, _ = paramsDigest(ReviewLoop, loop.Params, loop.Salt)
	loop.ExpiresAt = iso(t, "2026-12-14T00:00:00.000Z")
	ls := &proposalState{View: View{Proposal: loop}}
	x.action("loop proposed", ls, "proposed", nil, nil, "")
	f, err := FreezeReviewLoop(loop, loopBinding(loop.Params), loopLimits, "", "google/gemini-2.5-pro")
	must(t, err)
	x.action("loop approved with an edited reviewer model", ls, "approved", &f, nil, "")
	x.step("step prepare", loop, LoopStep{Phase: "prepare", Children: []string{}})

	run := Proposal{Request: Request{Type: Run, Agent: "beacon", Reason: "Review loop build round.",
		Params: Object{"checkout": "beacon", "worktree": "loop-builder", "model": "anthropic/claude-sonnet#high",
			"prompt": "Build the brief on feature/loop in example/beacon, starting at " + loopCreate + "."}},
		ID: "apr_01m7wyd4m0f858m2ga1850m2gb", Salt: strings.Repeat("2", 32), RunnerID: "run_01m7x1v080ec1r60r30c1g60r4",
		Status: "pending", Version: 1, Loop: loop.ID, ExpiresAt: loop.ExpiresAt}
	run.ParamsHash, _ = paramsDigest(Run, run.Params, run.Salt)
	rs := &proposalState{View: View{Proposal: run}}
	x.action("build child proposed", rs, "proposed", nil, nil, "", "runner_worktree_records", "runner_variant_records")
	rf, err := Freeze(run, Binding{Account: "beacon", Destination: Object{"checkout_id": "beacon", "branch": "feature/loop"}}, "")
	must(t, err)
	x.action("build child approved through the loop", rs, "approved", &rf, nil, "", "runner_worktree_records", "runner_variant_records")
	x.step("step build", loop, LoopStep{Phase: "build", Head: loopCreate, Children: []string{run.ID}})
	x.step("step review", loop, LoopStep{Phase: "review", Round: 1, Head: loopHead, Children: []string{"apr_01m7wyd4m0f858m2ga1850m2gc"}})
	x.step("step fix after request changes", loop, LoopStep{Phase: "fix", Round: 1, Head: loopHead, Verdict: "request_changes",
		VerdictHead: loopHead, Children: []string{"apr_01m7wyd4m0f858m2ga1850m2gd"}})
	gates := MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", LoopGateDocsOnly, "no_unresolved_bugbot_threads", "clean"}
	x.step("step gates with the docs-only waiver", loop, LoopStep{Phase: "gates", Round: 1, Head: loopFixed, Verdict: "approve",
		VerdictHead: loopFixed, Gates: &gates, Children: []string{}})

	thread := func(id string) *proposalState {
		return &proposalState{View: View{Proposal: Proposal{Request: Request{Type: ReviewThreadResolve,
			Params: Object{"repo": "Example/Beacon", "number": int64(42), "thread": "PRRT_kwDOFixture01"}},
			ID: id, Status: "approved", Version: 1, Loop: loop.ID}}}
	}
	for _, kind := range []string{"proposed", "approved", "started"} {
		if thread("apr_01m7wyd4m0f858m2ga1850m2ge").queuesSignalRecord(kind) {
			t.Fatalf("thread resolution queued a %s record", kind)
		}
	}
	x.action("thread resolved", thread("apr_01m7wyd4m0f858m2ga1850m2ge"), "executed", nil,
		&Result{ConfirmedBy: "reply", Native: "github:review_thread:PRRT_kwDOFixture01"}, "")
	x.action("thread resolution refused before dispatch", thread("apr_01m7wyd4m0f858m2ga1850m2gf"), "failed", nil,
		&Result{ConfirmedBy: "pre_dispatch", Error: "head_moved"}, "")
	x.action("thread resolution unknown", thread("apr_01m7wyd4m0f858m2ga1850m2gg"), "outcome_unknown", nil, nil, "reply_lost")

	mr := mergeRequest()
	mr.Agent, mr.Reason = "beacon", "Review loop merge."
	mr.Params = Object{"repo": "example/beacon", "number": int64(42), "base": "main", "head": loopFixed, "method": "squash",
		"when_ready": true, "deadline": "2026-12-14T00:00:00.000Z"}
	merge := Proposal{Request: mr, ID: "apr_01m7wyd4m0f858m2ga1850m2gh", Salt: strings.Repeat("3", 32), Status: "pending",
		Version: 1, Loop: loop.ID, ExpiresAt: loop.ExpiresAt}
	merge.ParamsHash, _ = paramsDigest(Merge, merge.Params, merge.Salt)
	ms := &proposalState{View: View{Proposal: merge}}
	x.action("merge child proposed", ms, "proposed", nil, nil, "", "merge_when_ready_records")
	mf, err := Freeze(merge, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
		Destination: Object{"repository_id": int64(1001), "pr": int64(42), "base": "main"}}, "")
	must(t, err)
	x.action("merge child approved through the loop", ms, "approved", &mf, nil, "", "merge_when_ready_records")
	passed := MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}
	x.step("step merge wait", loop, LoopStep{Phase: "merge_wait", Round: 1, Head: loopFixed, Verdict: "approve", VerdictHead: loopFixed,
		Gates: &passed, Children: []string{merge.ID}, NeedsPerson: false})
	x.end("loop merged", loop, LoopEnd{Outcome: "merged", Head: loopFixed, Native: "github:merge:" + strings.Repeat("e", 40)})

	off := loopProposal("apr_01m7wyd4m0f858m2ga1850m2gj", createParams())
	off.ParamsHash, _ = paramsDigest(ReviewLoop, off.Params, off.Salt)
	off.ExpiresAt = loop.ExpiresAt
	offState := &proposalState{View: View{Proposal: off}}
	x.action("created-PR loop proposed", offState, "proposed", nil, nil, "")
	of, err := FreezeReviewLoop(off, loopBinding(off.Params), loopLimits, "", "")
	must(t, err)
	x.action("created-PR loop approved", offState, "approved", &of, nil, "")
	x.step("step needs the person", off, LoopStep{Phase: "gates", Round: 2, Head: loopFixed, Verdict: "approve_with_nits",
		VerdictHead: loopFixed, Children: []string{}, NeedsPerson: true})
	x.end("loop approved with merge off", off, LoopEnd{Outcome: "approved", Head: loopFixed})

	other := func(id string) (*proposalState, Proposal) {
		p := loopProposal(id, loopParams())
		p.ParamsHash, _ = paramsDigest(ReviewLoop, p.Params, p.Salt)
		p.ExpiresAt = loop.ExpiresAt
		return &proposalState{View: View{Proposal: p}}, p
	}
	s, p := other("apr_01m7wyd4m0f858m2ga1850m2gk")
	x.action("loop needs reapproval after a restart", s, "needs_reapproval", nil, nil, "restart")
	x.end("loop stopped on a failed run", p, LoopEnd{Outcome: "stopped", Reason: "run_failed", Error: "launch_failed", Head: loopHead})
	_, p = other("apr_01m7wyd4m0f858m2ga1850m2gm")
	x.end("loop stopped before thread resolution exists", p, LoopEnd{Outcome: "stopped", Reason: "bugbot_resolution_unavailable", Head: loopFixed})
	_, p = other("apr_01m7wyd4m0f858m2ga1850m2gn")
	x.end("loop stopped on a changed identity before a head", p, LoopEnd{Outcome: "stopped", Reason: "identity_changed"})
	_, p = other("apr_01m7wyd4m0f858m2ga1850m2gp")
	x.end("loop cancelled", p, LoopEnd{Outcome: "declined", Reason: "declined", Head: loopHead})
	_, p = other("apr_01m7wyd4m0f858m2ga1850m2gq")
	x.end("loop reached its deadline", p, LoopEnd{Outcome: "expired", Reason: "deadline", Head: loopHead})
	s, _ = other("apr_01m7wyd4m0f858m2ga1850m2gr")
	x.action("unapproved loop declined", s, "declined", nil, nil, "person_declined")
	s, _ = other("apr_01m7wyd4m0f858m2ga1850m2gs")
	x.action("unapproved loop withdrawn", s, "withdrawn", nil, nil, "proposer_withdrew")
	s, _ = other("apr_01m7wyd4m0f858m2ga1850m2gt")
	x.action("unapproved loop expired", s, "expired", nil, nil, "deadline_passed")
	checkVectors(t, "review-loop-records", x.rows...)
}

func TestReviewLoopRecordShapesAreStrict(t *testing.T) {
	loop := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	at := iso(t, "2026-12-13T12:00:00.000Z")
	for name, end := range map[string]LoopEnd{
		"merged without native":    {Outcome: "merged", Head: loopHead},
		"merged with a reason":     {Outcome: "merged", Reason: "checks_stalled", Head: loopHead, Native: "github:merge:" + loopHead},
		"approved without head":    {Outcome: "approved"},
		"stopped as declined":      {Outcome: "stopped", Reason: "declined"},
		"stopped at the deadline":  {Outcome: "stopped", Reason: "deadline"},
		"refusal code as a stop":   {Outcome: "stopped", Reason: "limits_unavailable"},
		"run failure without code": {Outcome: "stopped", Reason: "run_failed"},
		"error on another stop":    {Outcome: "stopped", Reason: "cap_runs", Error: "launch_failed"},
		"expired with other words": {Outcome: "expired", Reason: "expired"},
		"unknown outcome":          {Outcome: "finished"},
	} {
		if _, err := LoopEndRecord(loopJournal, 1, at, loop, loopWho, end); err == nil {
			t.Errorf("%s was projected", name)
		}
	}
	bad := MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", LoopGateDocsOnly, "clean"}
	for name, step := range map[string]LoopStep{
		"ended is not a step":        {Phase: "ended"},
		"verdict without head":       {Phase: "review", Verdict: "approve"},
		"verdict in the report word": {Phase: "review", Verdict: "APPROVE", VerdictHead: loopHead},
		"short head":                 {Phase: "review", Head: "abc"},
		"docs_only outside Bugbot":   {Phase: "gates", Gates: &bad},
		"duplicate child":            {Phase: "build", Children: []string{"apr_01m7wyd4m0f858m2ga1850m2gb", "apr_01m7wyd4m0f858m2ga1850m2gb"}},
	} {
		if _, err := LoopStepRecord(loopJournal, 1, at, loop, loopWho, step); err == nil {
			t.Errorf("%s was projected", name)
		}
	}
	if MergeGates([6]string{"head_verified", "checks_passed_or_skipped", "no_changes_requested", LoopGateDocsOnly, "no_unresolved_bugbot_threads", "clean"}).Valid() {
		t.Fatal("an ordinary merge accepted the docs-only gate code")
	}
	s := &proposalState{View: View{Proposal: loop}}
	for _, kind := range []string{"started", "executed", "failed", "waiting", "blocked"} {
		if s.queuesSignalRecord(kind) {
			t.Errorf("a loop queued a %s record", kind)
		}
		if _, err := record(loopJournal, &frame{Kind: kind, Seq: 1, At: at.UnixMilli()}, s, loopWho); err == nil {
			t.Errorf("a loop projected a %s record", kind)
		}
	}
}

// Without the opt-in, the loop and its children stay local; without the capability, a
// delivered record waits unsent.
func TestReviewLoopRecordsNeedOptInAndCapability(t *testing.T) {
	loop := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	loop.SignalLocalOnly = true
	child := Proposal{Request: Request{Type: Run}, Loop: loop.ID, SignalLocalOnly: loop.SignalLocalOnly}
	resolve := Proposal{Request: Request{Type: ReviewThreadResolve}, Loop: loop.ID, SignalLocalOnly: loop.SignalLocalOnly}
	for _, kind := range []string{"proposed", "approved", "needs_reapproval", "loop_step", "loop_ended"} {
		if loop.queuesSignalRecord(kind) {
			t.Errorf("a local-only loop queued %s", kind)
		}
	}
	for _, kind := range []string{"proposed", "approved", "executed"} {
		if child.queuesSignalRecord(kind) || resolve.queuesSignalRecord(kind) {
			t.Errorf("a child of a local-only loop queued %s", kind)
		}
	}
	loop.SignalLocalOnly = false
	if !loop.queuesSignalRecord("loop_step") || !loop.queuesSignalRecord("loop_ended") {
		t.Fatal("an opted-in loop does not queue its steps")
	}
	if (Proposal{Request: Request{Type: Run}}).queuesSignalRecord("loop_step") {
		t.Fatal("a run queued a loop step")
	}

	wire, err := LoopStepRecord(loopJournal, 1, iso(t, "2026-12-13T12:00:00.000Z"), loop, loopWho, LoopStep{Phase: "prepare", Children: []string{}})
	must(t, err)
	var posted atomic.Int32
	records := &SignalRecords{endpoint: "https://signal.fixture.test" + recordPath, authorize: egresstest.ApprovalApp,
		client: &http.Client{Transport: egresstest.SignalTransportFunc(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken),
			func(*http.Request) (*http.Response, error) {
				posted.Add(1)
				return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{},
					Body: io.NopCloser(strings.NewReader(`{"event_id":"evt_01m6a6ft00e81840g2081040g2","replayed":false}`))}, nil
			}, "review_loop_records")}}
	full := allCapabilities(t)
	for _, tc := range []struct {
		name    string
		names   []string
		formats []int
	}{
		{"capability withheld", slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "records.review_loop" }), []int{peerFormat}},
		{"format 2 server", full.Names, []int{2}},
	} {
		caps := SignalCapabilities{Status: SignalCapabilitiesKnown, Contracts: &PeerContracts{Formats: tc.formats}, Names: tc.names}
		ctx := (CapabilityPolicy{Gate: func() SignalCapabilities { return caps }}).Context(t.Context())
		if answer := records.PostRecord(ctx, wire); answer.Unavailable != MissingCapability("records.review_loop").Error() || posted.Load() != 0 {
			t.Fatalf("%s: record was not withheld: %+v", tc.name, answer)
		}
	}
	ctx := (CapabilityPolicy{Gate: func() SignalCapabilities { return full }}).Context(t.Context())
	if answer := records.PostRecord(ctx, wire); answer.EventID == "" || posted.Load() != 1 {
		t.Fatalf("an advertised capability did not deliver: %+v", answer)
	}
}
