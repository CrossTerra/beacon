package approval

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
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
	if _, err := FreezeReviewLoop(approved, b, loopLimits, "", ""); err != ErrTransition {
		t.Fatal("a loop needing reapproval was frozen with new inputs")
	}
}

func TestReviewLoopReapprovalReusesStatement(t *testing.T) {
	p := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	for _, edit := range [][2]string{{"", ""}, {"xai/grok-4", ""}, {"", "google/gemini-2.5-pro"}, {"xai/grok-4", "google/gemini-2.5-pro"}} {
		f, err := FreezeReviewLoop(p, loopBinding(p.Params), loopLimits, edit[0], edit[1])
		must(t, err)
		lapsed := p
		lapsed.Status, lapsed.Version = "needs_reapproval", 3
		again, err := ReapproveReviewLoop(lapsed, f)
		must(t, err)
		if again.Hash != f.Hash || again.ParamsHash != f.ParamsHash || again.Version != 3 || !sameModels(again.OriginalModels, f.OriginalModels) {
			t.Fatalf("%v: reapproval changed the statement", edit)
		}
		if _, err := ReapproveReviewLoop(p, f); err != ErrTransition {
			t.Fatal("a pending loop was reapproved")
		}
		for name, tamper := range map[string]func(*Frozen){
			"limits":     func(g *Frozen) { g.Limits = &ReviewLoopLimits{Builder: "other", Review: "other"} },
			"binding":    func(g *Frozen) { g.Account = "other-writer" },
			"identities": func(g *Frozen) { g.Destination = maps.Clone(g.Destination); g.Destination["write_account"] = int64(9) },
			"model": func(g *Frozen) {
				g.Params = cloneParams(g.Params)
				g.Params["reviewer"].(Object)["model"] = "google/other"
			},
			"edit record":  func(g *Frozen) { g.OriginalModels = &ReviewLoopModels{Builder: "x/y"} },
			"another loop": func(g *Frozen) { g.ID = "apr_01m7wyd4m0f858m2ga1850m2gb" },
			"no limits":    func(g *Frozen) { g.Limits = nil },
		} {
			g := f
			tamper(&g)
			if _, err := ReapproveReviewLoop(lapsed, g); err != ErrTransition {
				t.Errorf("%v: reapproval accepted a changed %s", edit, name)
			}
		}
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

func optedInLoop(id string, params Object) Proposal {
	p := loopProposal(id, params)
	p.ParamsHash, _ = paramsDigest(ReviewLoop, p.Params, p.Salt)
	p.ExpiresAt = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	p.LoopRecords = true
	return p
}

func loopRun(loop Proposal) Proposal {
	run := Proposal{Request: Request{Type: Run, Agent: "beacon", Reason: "Review loop build round.",
		Params: Object{"checkout": "beacon", "worktree": "loop-builder", "model": "anthropic/claude-sonnet#high",
			"prompt": "Build the brief on feature/loop in example/beacon, starting at " + loopCreate + "."}},
		ID: "apr_01m7wyd4m0f858m2ga1850m2gb", Salt: strings.Repeat("2", 32), RunnerID: "run_01m7x1v080ec1r60r30c1g60r4",
		Status: "pending", Version: 1, ExpiresAt: loop.ExpiresAt}
	run.ParamsHash, _ = paramsDigest(Run, run.Params, run.Salt)
	return loop.LoopChild(run)
}

func loopMerge(loop Proposal) Proposal {
	mr := mergeRequest()
	mr.Agent, mr.Reason, mr.Session = "beacon", "Review loop merge.", ""
	mr.Params = Object{"repo": "example/beacon", "number": int64(42), "base": "main", "head": loopFixed, "method": "squash",
		"when_ready": true, "deadline": "2026-12-14T00:00:00.000Z"}
	merge := Proposal{Request: mr, ID: "apr_01m7wyd4m0f858m2ga1850m2gh", Salt: strings.Repeat("3", 32), Status: "pending",
		Version: 1, ExpiresAt: loop.ExpiresAt}
	merge.ParamsHash, _ = paramsDigest(Merge, merge.Params, merge.Salt)
	return loop.LoopChild(merge)
}

func loopThread(loop Proposal, id string) *proposalState {
	return &proposalState{View: View{Proposal: loop.LoopChild(Proposal{Request: Request{Type: ReviewThreadResolve,
		Params: Object{"repo": "Example/Beacon", "number": int64(42), "thread": "PRRT_kwDOFixture01"}},
		ID: id, Status: "approved", Version: 1})}}
}

func loopPRCreate(loop Proposal) *proposalState {
	return &proposalState{View: View{Proposal: loop.LoopChild(Proposal{Request: Request{Type: PRCreate,
		Params: Object{"repo": "example/beacon", "head": "feature/loop", "head_sha": loopCreate, "base": "main",
			"title": "Add the fixture feature", "body": "", "draft": false}},
		ID: "apr_01m7wyd4m0f858m2ga1850m2gv", Status: "approved", Version: 1})}}
}

func TestProtocolReviewLoopRecords(t *testing.T) {
	x := &loopFixture{t: t, schema: loadRecordSchema(t), at: iso(t, "2026-12-13T12:00:00.000Z")}
	loop := optedInLoop("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	ls := &proposalState{View: View{Proposal: loop}}
	x.action("loop proposed", ls, "proposed", nil, nil, "")
	f, err := FreezeReviewLoop(loop, loopBinding(loop.Params), loopLimits, "", "google/gemini-2.5-pro")
	must(t, err)
	x.action("loop approved with an edited reviewer model", ls, "approved", &f, nil, "")
	x.step("step prepare", loop, LoopStep{Phase: "prepare", Children: []string{}})

	rs := &proposalState{View: View{Proposal: loopRun(loop)}}
	x.action("build child proposed", rs, "proposed", nil, nil, "", "runner_worktree_records", "runner_variant_records")
	rf, err := Freeze(rs.Proposal, Binding{Account: "beacon", Destination: Object{"checkout_id": "beacon", "branch": "feature/loop"}}, "")
	must(t, err)
	x.action("build child approved through the loop", rs, "approved", &rf, nil, "", "runner_worktree_records", "runner_variant_records")
	x.action("build child started", rs, "started", nil, nil, "")
	x.action("build child launched", rs, "executed", nil, &Result{ConfirmedBy: "reply"}, "")
	x.runner("build child working", rs, RunnerEvent{Kind: RunnerWorking})
	x.runner("build child failed", rs, RunnerEvent{Kind: RunnerFailed, Error: "exit_nonzero"})
	x.action("PR created for the loop", loopPRCreate(loop), "executed", nil,
		&Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated}, "", "pr_create_records")
	x.step("step build", loop, LoopStep{Phase: "build", Head: loopCreate, Children: []string{rs.ID}})
	x.step("step review", loop, LoopStep{Phase: "review", Round: 1, Head: loopHead, Children: []string{"apr_01m7wyd4m0f858m2ga1850m2gc"}})
	x.step("step fix after request changes", loop, LoopStep{Phase: "fix", Round: 1, Head: loopHead, Verdict: "request_changes",
		VerdictHead: loopHead, Children: []string{"apr_01m7wyd4m0f858m2ga1850m2gd"}})
	gates := MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", LoopGateDocsOnly, "no_unresolved_bugbot_threads", "clean"}
	x.step("step gates with the docs-only waiver", loop, LoopStep{Phase: "gates", Round: 1, Head: loopFixed, Verdict: "approve",
		VerdictHead: loopFixed, Gates: &gates, Children: []string{}})
	review := gates
	review[3] = BugbotCheckReview
	x.step("step gates with local Bugbot review evidence", loop, LoopStep{Phase: "gates", Round: 1, Head: loopFixed, Gates: &review, Children: []string{}})
	if got := x.rows[len(x.rows)-1].Expected["metadata"].(Object)["gate_reasons"].([]any)[3]; got != "not_evaluated" {
		t.Fatalf("a local Bugbot evidence code reached the wire: %v", got)
	}

	for _, kind := range []string{"proposed", "approved", "started"} {
		if loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2ge").queuesSignalRecord(kind) {
			t.Fatalf("thread resolution queued a %s record", kind)
		}
	}
	x.action("thread resolved", loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2ge"), "executed", nil,
		&Result{ConfirmedBy: "reply", Native: "github:review_thread:PRRT_kwDOFixture01"}, "")
	x.action("thread resolution refused before dispatch", loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2gf"), "failed", nil,
		&Result{ConfirmedBy: "pre_dispatch", Error: "head_moved"}, "")
	x.action("thread resolution unknown", loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2gg"), "outcome_unknown", nil, nil, "reply_lost")

	ms := &proposalState{View: View{Proposal: loopMerge(loop)}}
	x.action("merge child proposed", ms, "proposed", nil, nil, "", "merge_when_ready_records")
	mf, err := Freeze(ms.Proposal, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
		Destination: Object{"repository_id": int64(1001), "pr": int64(42), "base": "main"}}, "")
	must(t, err)
	x.action("merge child approved through the loop", ms, "approved", &mf, nil, "", "merge_when_ready_records")
	pending := MergeGates{"head_verified", "checks_pending", "no_changes_requested", LoopGateDocsOnly, "no_unresolved_bugbot_threads", "clean"}
	x.gated("merge child waiting", ms, "waiting", pending)
	passed := MergeGates{"head_verified", "checks_passed_or_skipped", "no_changes_requested", "bugbot_check_successful", "no_unresolved_bugbot_threads", "clean"}
	x.gated("merge child started", ms, "started", passed)
	x.step("step merge wait", loop, LoopStep{Phase: "merge_wait", Round: 1, Head: loopFixed, Verdict: "approve", VerdictHead: loopFixed,
		Gates: &passed, Children: []string{ms.ID}, NeedsPerson: false})
	x.action("merge child merged", ms, "executed", nil, &Result{ConfirmedBy: "reply", Native: "github:merge:" + strings.Repeat("e", 40)}, "")
	x.end("loop merged", loop, LoopEnd{Outcome: "merged", Head: loopFixed, Native: "github:merge:" + strings.Repeat("e", 40)})

	off := optedInLoop("apr_01m7wyd4m0f858m2ga1850m2gj", createParams())
	offState := &proposalState{View: View{Proposal: off}}
	x.action("created-PR loop proposed", offState, "proposed", nil, nil, "")
	of, err := FreezeReviewLoop(off, loopBinding(off.Params), loopLimits, "xai/grok-4", "")
	must(t, err)
	x.action("created-PR loop approved with an edited builder model", offState, "approved", &of, nil, "")
	x.step("step needs the person", off, LoopStep{Phase: "gates", Round: 2, Head: loopFixed, Verdict: "approve_with_nits",
		VerdictHead: loopFixed, Children: []string{}, NeedsPerson: true})
	x.end("loop approved with merge off", off, LoopEnd{Outcome: "approved", Head: loopFixed})

	other := func(id string) (*proposalState, Proposal) {
		p := optedInLoop(id, loopParams())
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

func (x *loopFixture) runner(name string, s *proposalState, event RunnerEvent) {
	x.t.Helper()
	kind := string(event.Kind)
	if !s.queuesSignalRecord(kind) {
		x.t.Fatalf("%s would not be queued", name)
	}
	seq, at := x.next()
	wire, err := record(loopJournal, &frame{Kind: kind, ID: s.ID, Seq: seq, At: at.UnixMilli(), Runner: &event}, s, loopWho)
	x.add(name, wire, err)
}

func (x *loopFixture) gated(name string, s *proposalState, kind string, gates MergeGates) {
	x.t.Helper()
	seq, at := x.next()
	wire, err := record(loopJournal, &frame{Kind: kind, ID: s.ID, Seq: seq, At: at.UnixMilli(), Gates: &gates}, s, loopWho)
	x.add(name, wire, err, "merge_when_ready_records")
}

// mutated reports whether the schema accepts a copy of a published row after change.
func mutated(t *testing.T, schema recordShape, row Object, change func(Object)) bool {
	b, err := Canonical(row)
	must(t, err)
	copy, err := ParseObject(b)
	must(t, err)
	change(copy)
	return schema.accepts(copy)
}

// Without its loop link a child record is an ordinary record of its type; Go always writes the
// link (TestProtocolReviewLoopRecords), so the schema checks only the loop variants' content.
func TestReviewLoopSchemaIsStrict(t *testing.T) {
	schema := loadRecordSchema(t)
	var rows []protocolVector
	b, err := os.ReadFile(contractDir + "review-loop-records.json")
	must(t, err)
	must(t, json.Unmarshal(b, &rows))
	byName := map[string]Object{}
	for _, row := range rows {
		o, err := Canonical(row.Expected)
		must(t, err)
		byName[row.Name], err = ParseObject(o)
		must(t, err)
	}
	sealed := func(o Object) Object { return obj(obj(o["sealed"])["metadata"]) }
	md := func(o Object) Object { return obj(o["metadata"]) }
	for _, tc := range []struct {
		row, name string
		change    func(Object)
	}{
		{"loop approved with an edited reviewer model", "null PR node with an existing PR", func(o Object) { obj(sealed(o)["destination"])["pr_node"] = nil }},
		{"created-PR loop approved with an edited builder model", "PR node with a created PR", func(o Object) { obj(sealed(o)["destination"])["pr_node"] = "PR_kwDOOther" }},
		{"loop approved with an edited reviewer model", "edit without originals", func(o Object) { delete(sealed(o), "original_models") }},
		{"loop approved with an edited reviewer model", "original of the wrong role", func(o Object) { sealed(o)["original_models"] = Object{"builder": "openai/gpt-5"} }},
		{"loop approved with an edited reviewer model", "extra original", func(o Object) { obj(sealed(o)["original_models"])["builder"] = "openai/gpt-5" }},
		{"loop approved with an edited reviewer model", "originals without an edit", func(o Object) { md(o)["edited"] = []any{} }},
		{"merge child approved through the loop", "loop merge without when_ready", func(o Object) { delete(obj(sealed(o)["params"]), "when_ready") }},
		{"merge child approved through the loop", "loop merge without a deadline", func(o Object) { delete(md(o), "deadline") }},
		{"merge child proposed", "loop merge proposal without when_ready", func(o Object) { p := obj(sealed(o)["params"]); delete(p, "when_ready"); delete(p, "deadline") }},
		{"build child approved through the loop", "loop run with a continuation", func(o Object) { obj(sealed(o)["params"])["continue"] = "run_01m7x1v080ec1r60r30c1g60r4" }},
		{"build child proposed", "loop run without a worktree", func(o Object) { delete(obj(sealed(o)["params"]), "worktree") }},
		{"build child approved through the loop", "loop child through a window", func(o Object) { md(o)["via"] = "window" }},
		{"merge child waiting", "ordinary merge with docs_only", func(o Object) { delete(md(o), "loop") }},
		{"merge child started", "unknown Bugbot code", func(o Object) { md(o)["gate_reasons"].([]any)[3] = BugbotCheckReview }},
		{"step gates with local Bugbot review evidence", "local Bugbot code in a step", func(o Object) { md(o)["gate_reasons"].([]any)[3] = BugbotCheckReview }},
	} {
		row, ok := byName[tc.row]
		if !ok {
			t.Fatalf("no published row %q", tc.row)
		}
		if !schema.accepts(row) {
			t.Fatalf("published row %q does not match", tc.row)
		}
		if mutated(t, schema, row, tc.change) {
			t.Errorf("schema accepted %s", tc.name)
		}
	}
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
	loop.LoopRecords = true
	s := &proposalState{View: View{Proposal: loop}}
	for _, kind := range []string{"started", "executed", "failed", "waiting", "blocked"} {
		if s.queuesSignalRecord(kind) {
			t.Errorf("a loop queued a %s record", kind)
		}
		if _, err := record(loopJournal, &frame{Kind: kind, Seq: 1, At: at.UnixMilli()}, s, loopWho); err == nil {
			t.Errorf("a loop projected a %s record", kind)
		}
	}
	// Children outside the published loop shapes are never projected.
	run := loopRun(optedInLoop(loop.ID, loopParams()))
	for name, child := range map[string]func(Proposal) Proposal{
		"run continuing a session": func(p Proposal) Proposal {
			p.Params = cloneParams(p.Params)
			p.Params["continue"] = "run_01m7x1v080ec1r60r30c1g60r5"
			return p
		},
		"run without a worktree": func(p Proposal) Proposal { p.Params = cloneParams(p.Params); delete(p.Params, "worktree"); return p },
		"child of itself":        func(p Proposal) Proposal { p.Loop = p.ID; return p },
		"malformed loop link":    func(p Proposal) Proposal { p.Loop = "loop"; return p },
		"immediate merge": func(Proposal) Proposal {
			m := loopMerge(loop)
			m.Params = Object{"repo": "example/beacon", "number": int64(42), "base": "main", "head": loopFixed, "method": "squash"}
			return m
		},
		"draft PR": func(Proposal) Proposal {
			p := loopPRCreate(loop).Proposal
			p.Params = cloneParams(p.Params)
			p.Params["draft"] = true
			return p
		},
		"Slack post":          func(p Proposal) Proposal { p.Type = Post; return p },
		"agent session":       func(p Proposal) Proposal { p.Session = "ses_1"; return p },
		"supervised proposer": func(p Proposal) Proposal { p.Peer.RunID = "run_01m7x1v080ec1r60r30c1g60r5"; return p },
	} {
		cs := &proposalState{View: View{Proposal: child(run)}}
		if _, err := record(loopJournal, &frame{Kind: "proposed", Seq: 1, At: at.UnixMilli()}, cs, loopWho); err == nil {
			t.Errorf("%s was projected", name)
		}
	}
	edited := loopRun(optedInLoop(loop.ID, loopParams()))
	rf, err := Freeze(edited, Binding{Account: "beacon", Destination: Object{"checkout_id": "beacon", "branch": "feature/loop"}}, "openai/gpt-5")
	must(t, err)
	if _, err := record(loopJournal, &frame{Kind: "approved", Seq: 1, At: at.UnixMilli(), Frozen: &rf}, &proposalState{View: View{Proposal: edited}}, loopWho); err == nil {
		t.Error("an edited loop child was projected")
	}
}

// Loop record consent is default-deny: only the loop's explicit opt-in delivers the loop and its
// children, whatever the children's own action types would choose.
func TestReviewLoopRecordConsentIsDefaultDeny(t *testing.T) {
	zero := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	opted := zero
	opted.LoopRecords = true
	pr := func(loop Proposal) Proposal { return loopPRCreate(loop).Proposal }
	thread := func(loop Proposal) Proposal { return loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2ge").Proposal }
	for _, tc := range []struct {
		name  string
		p     Proposal
		kinds []string
	}{
		{"loop", zero, []string{"proposed", "approved", "needs_reapproval", "loop_step", "loop_ended"}},
		{"run child", loopRun(zero), []string{"proposed", "approved", "started", "executed", string(RunnerWorking)}},
		{"merge child", loopMerge(zero), []string{"proposed", "approved", "waiting", "started", "executed"}},
		{"PR child", pr(zero), []string{"executed"}},
		{"thread child", thread(zero), []string{"executed", "failed"}},
	} {
		for _, kind := range tc.kinds {
			if tc.p.queuesSignalRecord(kind) {
				t.Errorf("%s without the loop opt-in queued %s", tc.name, kind)
			}
		}
	}
	// A hand-linked child never inherits consent from its own action type's settings.
	linked := Proposal{Request: Request{Type: PRCreate}, Loop: zero.ID}
	if linked.queuesSignalRecord("executed") {
		t.Error("a linked PR child queued without the loop opt-in")
	}
	for _, tc := range []struct {
		name string
		p    Proposal
		kind string
	}{
		{"loop", opted, "loop_step"}, {"run child", loopRun(opted), "started"}, {"merge child", loopMerge(opted), "waiting"},
		{"PR child, which is not opted in on its own", pr(opted), "executed"}, {"thread child", thread(opted), "executed"},
	} {
		if !tc.p.LoopRecords || tc.p.SignalLocalOnly != opted.SignalLocalOnly || !tc.p.queuesSignalRecord(tc.kind) {
			t.Errorf("%s did not inherit the loop's opt-in", tc.name)
		}
	}
	local := opted
	local.SignalLocalOnly = true
	if local.queuesSignalRecord("loop_step") {
		t.Error("a local-only loop queued a record")
	}
	if child := loopRun(zero); !child.SignalLocalOnly || child.LoopRecords {
		t.Error("a child of a loop without the opt-in was not local-only")
	}
	if (Proposal{Request: Request{Type: Run}}).queuesSignalRecord("loop_step") {
		t.Fatal("a run queued a loop step")
	}
}

// A loop record and every child record need a known list advertising format 3 and both
// capabilities. Existing records keep the unknown-list fallback.
func TestReviewLoopDeliveryNeedsConfirmedSupport(t *testing.T) {
	loop := optedInLoop("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	at := iso(t, "2026-12-13T12:00:00.000Z")
	step, err := LoopStepRecord(loopJournal, 1, at, loop, loopWho, LoopStep{Phase: "prepare", Children: []string{}})
	must(t, err)
	childWire := func(s *proposalState, kind string, result *Result) []byte {
		b, err := record(loopJournal, &frame{Kind: kind, ID: s.ID, Seq: 2, At: at.UnixMilli(), Result: result, Nonce: strings.Repeat("0", 32)}, s, loopWho)
		must(t, err)
		return b
	}
	granted := &Frozen{Hash: "sha256:" + strings.Repeat("0", 64)}
	run := &proposalState{View: View{Proposal: loopRun(loop), Frozen: granted}}
	pr := childWire(loopPRCreate(loop), "executed", &Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated})
	started := childWire(run, "started", nil)
	ordinary := &proposalState{View: View{Proposal: Proposal{Request: runRequest(), ID: "apr_01m7wyd4m0f858m2ga1850m2gw",
		RunnerID: "run_01m7x1v080ec1r60r30c1g60r6", Status: "approved", Version: 1}, Frozen: granted}}
	legacy := childWire(ordinary, "started", nil)
	var posted atomic.Int32
	records := &SignalRecords{endpoint: "https://signal.fixture.test" + recordPath, authorize: egresstest.ApprovalApp,
		client: &http.Client{Transport: egresstest.SignalTransportFunc(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken),
			func(*http.Request) (*http.Response, error) {
				posted.Add(1)
				return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{},
					Body: io.NopCloser(strings.NewReader(`{"event_id":"evt_01m6a6ft00e81840g2081040g2","replayed":false}`))}, nil
			}, "review_loop_records", "pr_create_records")}}
	full := allCapabilities(t)
	withdrawn := full
	withdrawn.Names = slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "records.review_loop" })
	if gaps := withdrawn.Missing(); len(gaps) != 0 {
		t.Fatalf("a server declining records.review_loop reported gaps: %+v", gaps)
	}
	noRecords := full
	noRecords.Names = slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "app_records" })
	format2 := full
	format2.Contracts = &PeerContracts{Formats: []int{2}}
	gate := func(c SignalCapabilities) context.Context {
		return (CapabilityPolicy{Gate: func() SignalCapabilities { return c }}).Context(t.Context())
	}
	for name, ctx := range map[string]context.Context{
		"no gate":                 t.Context(),
		"unknown list":            gate(SignalCapabilities{Status: "unavailable"}),
		"capability withdrawn":    gate(withdrawn),
		"records route withdrawn": gate(noRecords),
		"format 2 server":         gate(format2),
	} {
		for wireName, wire := range map[string][]byte{"step": step, "PR child": pr, "run child": started} {
			if answer := records.PostRecord(ctx, wire); answer.Unavailable == "" || posted.Load() != 0 {
				t.Fatalf("%s: %s was not withheld: %+v", name, wireName, answer)
			}
		}
	}
	if answer := records.PostRecord(t.Context(), legacy); answer.EventID == "" || posted.Load() != 1 {
		t.Fatalf("an existing record lost the unknown-list fallback: %+v", answer)
	}
	for _, wire := range [][]byte{step, pr, started} {
		if answer := records.PostRecord(gate(full), wire); answer.EventID == "" {
			t.Fatalf("an advertised capability did not deliver: %+v", answer)
		}
	}
	// Withdrawing the capability mid-loop withholds the next child record again.
	if answer := records.PostRecord(gate(withdrawn), started); answer.Unavailable != MissingCapability("records.review_loop").Error() || posted.Load() != 4 {
		t.Fatalf("a withdrawn capability did not withhold: %+v", answer)
	}
}

// A loop merge is always deferred: every loop-linked merge record, including one with no gate
// reasons, needs records.merge_when_ready. An ordinary immediate merge record does not.
func TestReviewLoopMergeRecordsNeedDeferredCapability(t *testing.T) {
	loop := optedInLoop("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	at := iso(t, "2026-12-13T12:00:00.000Z")
	child := &proposalState{View: View{Proposal: loopMerge(loop)}}
	unknown, err := record(loopJournal, &frame{Kind: "outcome_unknown", ID: child.ID, Seq: 1, At: at.UnixMilli(), Reason: "reply_lost"}, child, loopWho)
	must(t, err)
	o, err := ParseObject(unknown)
	must(t, err)
	schema := loadRecordSchema(t)
	if !schema.accepts(o) {
		t.Fatalf("loop merge outcome does not match the schema: %s", unknown)
	}
	if got := recordFeatures(unknown); !slices.Contains(got, "merge_when_ready_records") || !slices.Contains(got, reviewLoopRecordFeature) {
		t.Fatalf("loop merge outcome skipped a capability check: %v", got)
	}
	ordinary := &proposalState{View: View{Proposal: Proposal{Request: mergeRequest(), ID: "apr_01m7wyd4m0f858m2ga1850m2gw", Status: "approved", Version: 1}}}
	legacy, err := record(loopJournal, &frame{Kind: "outcome_unknown", ID: ordinary.ID, Seq: 2, At: at.UnixMilli(), Reason: "reply_lost"}, ordinary, loopWho)
	must(t, err)
	if slices.Contains(recordFeatures(legacy), "merge_when_ready_records") {
		t.Fatal("legacy merge detection changed")
	}
	var posted atomic.Int32
	records := &SignalRecords{endpoint: "https://signal.fixture.test" + recordPath, authorize: egresstest.ApprovalApp,
		client: &http.Client{Transport: egresstest.SignalTransportFunc(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken),
			func(*http.Request) (*http.Response, error) {
				posted.Add(1)
				return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{},
					Body: io.NopCloser(strings.NewReader(`{"event_id":"evt_01m6a6ft00e81840g2081040g2","replayed":false}`))}, nil
			}, "review_loop_records", "merge_when_ready_records")}}
	full := allCapabilities(t)
	withdrawn := full
	withdrawn.Names = slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "records.merge_when_ready" })
	gate := func(c SignalCapabilities) context.Context {
		return (CapabilityPolicy{Gate: func() SignalCapabilities { return c }}).Context(t.Context())
	}
	if answer := records.PostRecord(gate(withdrawn), unknown); answer.Unavailable != MissingCapability("records.merge_when_ready").Error() || posted.Load() != 0 {
		t.Fatalf("loop merge outcome was sent without the deferred merge capability: %+v", answer)
	}
	if answer := records.PostRecord(gate(full), unknown); answer.EventID == "" || posted.Load() != 1 {
		t.Fatalf("loop merge outcome was not delivered with full support: %+v", answer)
	}
}

// A loop binds its PR only from the reply to its own create (DEC-100): its PR result is never a
// read-back. A standalone PR creation keeps read-back.
func TestReviewLoopPRResultOnlyFromReply(t *testing.T) {
	loop := optedInLoop("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	at := iso(t, "2026-12-13T12:00:00.000Z")
	readBack := &Result{ConfirmedBy: "read_back", Native: "github:pr:example/beacon#42", Text: PRCreated}
	child := loopPRCreate(loop)
	if _, err := record(loopJournal, &frame{Kind: "executed", ID: child.ID, Seq: 1, At: at.UnixMilli(), Result: readBack}, child, loopWho); err != Invalid("/confirmed_by") {
		t.Fatalf("a loop PR result was projected from read-back: %v", err)
	}
	standalone := &proposalState{View: View{Proposal: Proposal{Request: child.Request, ID: "apr_01m7wyd4m0f858m2ga1850m2gw", Status: "approved", Version: 1}}}
	wire, err := record(loopJournal, &frame{Kind: "executed", ID: standalone.ID, Seq: 2, At: at.UnixMilli(), Result: readBack}, standalone, loopWho)
	must(t, err)
	o, err := ParseObject(wire)
	must(t, err)
	schema := loadRecordSchema(t)
	if !schema.accepts(o) {
		t.Fatalf("standalone PR read-back no longer matches: %s", wire)
	}
	obj(o["metadata"])["loop"] = loop.ID
	if schema.accepts(o) {
		t.Fatal("the schema accepted a loop PR result confirmed by read-back")
	}
}

// loopJournalProposals are a loop and its children as the engine will insert them, each child
// linked by LoopChild. The journal itself sets ProposedAt and the local-only flag.
func loopJournalProposals(t *testing.T, optedIn bool) []Proposal {
	loop := loopProposal("apr_01m7wyd4m0f858m2ga1850m2ga", loopParams())
	loop.ParamsHash, _ = paramsDigest(ReviewLoop, loop.Params, loop.Salt)
	loop.LoopRecords = optedIn
	loop.ProposedAt, loop.ExpiresAt = t0, t0.Add(12*time.Hour)
	at := func(p Proposal) Proposal {
		p.ProposedAt, p.ExpiresAt = t0, t0.Add(6*time.Hour)
		return p
	}
	merge := loopMerge(loop)
	merge.Params["deadline"] = timestamp(t0.Add(6 * time.Hour))
	merge.ParamsHash, _ = paramsDigest(Merge, merge.Params, merge.Salt)
	pr := loopPRCreate(loop).Proposal
	pr.Status, pr.Salt = "pending", strings.Repeat("4", 32)
	pr.ParamsHash, _ = paramsDigest(PRCreate, pr.Params, pr.Salt)
	thread := loopThread(loop, "apr_01m7wyd4m0f858m2ga1850m2ge").Proposal
	thread.Status, thread.Salt = "pending", strings.Repeat("5", 32)
	thread.ParamsHash, _ = paramsDigest(ReviewThreadResolve, thread.Params, thread.Salt)
	return []Proposal{loop, at(loopRun(loop)), at(merge), at(pr), at(thread)}
}

func TestReviewLoopLocalJournalReloads(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	// Every child type's own opt-in is on; the loop's choice still keeps them all local.
	j.SetSignalRecordActions([]Action{PRCreate, GmailSend, MergeWhenReadyRecords})
	loop, grant := runningLoop(t, j, nil)
	if !loop.SignalLocalOnly || loop.LoopRecords {
		t.Fatal("a loop without the opt-in is not local-only")
	}
	ids := []string{loop.ID}
	for _, r := range loopChildRequests() {
		got, err := j.AddLoopChild(loop.ID, grant, r, t0)
		must(t, err)
		if !got.SignalLocalOnly || got.LoopRecords || got.Loop != loop.ID {
			t.Fatalf("%s is not local-only without the loop opt-in", got.Type)
		}
		ids = append(ids, got.ID)
	}
	if n := j.DeliveryStatus().Waiting; n != 0 {
		t.Fatalf("a local-only loop queued %d records", n)
	}
	must(t, j.Close())
	reopened, err := OpenJournal(dir, t0, "")
	must(t, err)
	t.Cleanup(func() { reopened.Close() })
	for _, id := range ids {
		v, _, err := reopened.Get(id, t0)
		must(t, err)
		if !v.SignalLocalOnly || v.LoopRecords {
			t.Fatalf("replay changed the delivery choice of %s", v.Type)
		}
	}
}

func TestReviewLoopReplayRejectsMismatchedDelivery(t *testing.T) {
	for name, change := range map[string]func(*Proposal){
		"loop child marked opted in but local": func(p *Proposal) { p.LoopRecords, p.SignalLocalOnly = true, true },
		"loop child unmarked but delivered":    func(p *Proposal) { p.LoopRecords, p.SignalLocalOnly = false, false },
		"unlinked proposal claiming the loop opt-in": func(p *Proposal) {
			p.Loop, p.LoopRecords, p.SignalLocalOnly = "", true, false
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := scratch(t)
			j := open(t, dir, t0)
			p := loopJournalProposals(t, true)[1]
			change(&p)
			// Write the frame directly, as replay would read it, bypassing insertion's normalization.
			must(t, appendFrame(j.file, frame{Kind: "proposed", ID: p.ID, At: t0.UnixMilli(), Seq: 1, Nonce: nonce(), Proposal: &p}))
			must(t, j.Close())
			if reopened, err := OpenJournal(dir, t0, ""); err == nil {
				reopened.Close()
				t.Fatal("replay accepted a delivery choice that does not match the loop's")
			}
		})
	}
}

// An opted-in loop delivers its own and its children's records, including PR creation and merge
// records whose action types are not opted in on their own, subject to the capability gates.
func TestReviewLoopOptInDeliversChildRecords(t *testing.T) {
	j := open(t, scratch(t), t0)
	j.SetSignalRecordActions([]Action{ReviewLoop})
	loop, grant := runningLoop(t, j, func(r *Request) {
		delete(r.Params, "pr")
		r.Params["create"] = Object{"title": "Add the fixture feature", "body": ""}
	})
	if loop.SignalLocalOnly || !loop.LoopRecords {
		t.Fatal("the loop did not take the review loop opt-in")
	}
	requests := loopChildRequests()
	merge, err := j.AddLoopChild(loop.ID, grant, requests[1], t0)
	must(t, err)
	pr, err := j.AddLoopChild(loop.ID, grant, requests[2], t0)
	must(t, err)
	for _, p := range []Proposal{merge, pr} {
		if p.SignalLocalOnly || !p.LoopRecords {
			t.Fatalf("%s took its own type's opt-in instead of the loop's", p.Type)
		}
	}
	pf, err := Freeze(pr, Binding{Origin: "https://api.github.com", Account: "fixture-writer",
		Destination: Object{"head": "feature/loop", "base": "main", "repository_id": int64(1001)}}, "")
	must(t, err)
	must(t, j.ApproveLoopChild(pf, grant, t0))
	_, err = j.Start(pr.ID, t0)
	must(t, err)
	if j.ClaimDispatch(pr.ID) {
		t.Fatal("a loop PR creation claimed without its durable loop claim")
	}
	must(t, j.ClaimLoopPRCreate(pr.ID, t0))
	must(t, j.SetResult(pr.ID, Result{ConfirmedBy: "reply", Native: "github:pr:example/beacon#42", Text: PRCreated}, t0))
	must(t, j.RecordLoopStep(loop.ID, grant, LoopStep{Phase: "prepare"}, t0))
	// The loop's proposal, approval and step, the merge proposal and the PR creation result; the
	// PR's earlier records stay local by type.
	if n := j.DeliveryStatus().Waiting; n != 5 {
		t.Fatalf("queued %d records, want 5", n)
	}
	server := signalFake(t, "review_loop_records", "merge_when_ready_records", "pr_create_records")
	full := allCapabilities(t)
	withdrawn := full
	withdrawn.Names = slices.DeleteFunc(slices.Clone(full.Names), func(n string) bool { return n == "records.review_loop" })
	gate := func(c SignalCapabilities) context.Context {
		return (CapabilityPolicy{Gate: func() SignalCapabilities { return c }}).Context(t.Context())
	}
	result, err := j.Drain(gate(withdrawn), loopWho, server.transport)
	must(t, err)
	if result.Sent != 0 || result.Unavailable != MissingCapability("records.review_loop").Error() {
		t.Fatalf("loop records were sent without the capability: %+v", result)
	}
	result, err = j.Drain(gate(full), loopWho, server.transport)
	must(t, err)
	if result.Sent != 5 {
		t.Fatalf("an opted-in loop did not deliver its records: %+v", result)
	}
	schema := loadRecordSchema(t)
	server.mu.Lock()
	defer server.mu.Unlock()
	for _, wire := range server.stored {
		o, err := ParseObject(wire)
		must(t, err)
		if !schema.accepts(o) || !slices.Contains(recordFeatures(wire), reviewLoopRecordFeature) {
			t.Fatalf("delivered record is not a loop record: %s", wire)
		}
	}
}
