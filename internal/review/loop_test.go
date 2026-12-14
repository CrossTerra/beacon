package review

import (
	"context"
	"encoding/base64"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

const (
	loopBuilder  = "anthropic/claude-sonnet#high"
	loopReviewer = "openai/gpt-5#high"
	loopEdited   = "google/gemini-2.5-pro"
)

var fixtureLimits = approval.ReviewLoopLimits{Builder: "Stay within the brief.\nNo deploys.", Review: "Review only the named head.\nDo not push."}

func loopRequestFixture() approval.Request {
	return approval.Request{Type: approval.ReviewLoop, Reason: "Ship the brief as one pull request.", Agent: "fixture-assistant", Params: approval.Object{
		"repo": "example/website", "base": "main", "branch": "feature/loop", "pr": int64(42), "checkout": "website",
		"builder": approval.Object{"worktree": "loop-builder", "create_at": strings.Repeat("a", 40), "model": loopBuilder,
			"prompt": "Build the brief on {{branch}} in {{repo}}, starting at {{head}}."},
		"reviewer": approval.Object{"worktree": "loop-reviewer", "model": loopReviewer},
		"templates": approval.Object{"review": "Review {{head}} of {{repo}}#{{pr}}.\n{{findings}}\n{{threads}}",
			"fix": "Address these findings at {{head}}:\n{{findings}}", "gate_fix": "Fix these checks at {{head}}:\n{{checks}}\n{{threads}}",
			"update": "Bring {{branch}} up to date with {{base}} from {{head}}."},
		"merge": approval.Object{"mode": "include", "method": "squash"},
	}}
}

func loopResolved(p approval.Proposal) approval.Resolved {
	limits := fixtureLimits
	return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "fixture-writer", Destination: approval.Object{
		"repository_node": "R_kgDOFixture01", "pr_node": "PR_kwDOFixture42", "base": p.Params["base"], "branch": p.Params["branch"],
		"checkout_id": p.Params["checkout"], "read_account": int64(123), "write_account": int64(123)}},
		AccountLabel: "fixture-writer", DestinationLabel: approval.ReviewLoopTarget(p.Params), Limits: &limits,
		Directories: &approval.ReviewLoopDirectories{Checkout: "vol:1/inode:2", Reviewer: "vol:1/inode:3"},
		Facts:       approval.Object{"Checkout": "/fixture/website"}}
}

type loopActions struct {
	mu       sync.Mutex
	started  []string
	resolved []string // builder and reviewer models each resolve saw
}

func (a *loopActions) models(begin bool, models ...string) []ModelCheck {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []ModelCheck
	for _, m := range models {
		if begin {
			a.started = append(a.started, m)
		}
		state := "unchecked"
		if slices.Contains(a.started, m) {
			state = "passed"
		}
		out = append(out, ModelCheck{Model: m, State: state, At: start})
	}
	return out
}

func TestReviewLoopReviewPage(t *testing.T) {
	dir := filepath.Join(privateTempDir(t), "state")
	code, err := passkey.Issue(dir, start)
	must(t, err)
	rp := webauthn.RelyingParty{ID: "localhost", Origin: approval.LocalOrigin}
	createCh, assertCh, _, err := passkey.Begin(dir, rp, code, start)
	must(t, err)
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	created, err := key.Register("localhost", approval.LocalOrigin, createCh)
	must(t, err)
	wrapped, err := key.Assert("localhost", approval.LocalOrigin, assertCh, false)
	must(t, err)
	prf := bytes32()
	j, err := approval.OpenJournal(dir, start, "")
	must(t, err)
	t.Cleanup(func() { j.Close() })
	must(t, passkey.Finish(dir, rp, passkey.Ceremony{
		ClientDataJSON: created.ClientDataJSON, AttestationObject: created.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: wrapped.ClientDataJSON, AuthenticatorData: wrapped.AuthenticatorData,
		Signature: wrapped.Signature, CredentialID: wrapped.CredentialID, PRFOutput: append([]byte(nil), prf...),
	}, start))
	s := New(makeOrigin(t, approval.LocalOrigin, ""), j, func() time.Time { return start })
	s.SetState(dir)
	fake := &loopActions{}
	s.SetActions(Actions{RunModels: []string{loopBuilder, loopReviewer, loopEdited}, LoopModels: fake.models,
		Resolve: func(_ context.Context, p approval.Proposal) (approval.Resolved, error) {
			if p.Type != approval.ReviewLoop {
				return approval.Resolved{Binding: approval.Binding{Origin: "https://api.github.com", Account: "github:user:1",
					Destination: approval.Object{"repository_id": int64(1), "pr": int64(140), "base": "main"}}}, nil
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			builder, reviewer := approval.ReviewLoopModel(p.Params, "builder"), approval.ReviewLoopModel(p.Params, "reviewer")
			fake.resolved = append(fake.resolved, builder, reviewer)
			if !slices.Contains(fake.started, builder) || !slices.Contains(fake.started, reviewer) {
				return approval.Resolved{}, approval.Refusal{Code: "model_unavailable"} // as the handler reads the record
			}
			return loopResolved(p), nil
		}})
	loop, err := j.Add(loopRequestFixture(), approval.PeerLabel{}, start)
	must(t, err)
	merge, err := j.Add(approval.Request{Type: approval.Merge, Agent: "bosun", Reason: "Because.", Params: approval.Object{
		"repo": "example/website", "number": int64(140), "base": "main", "head": strings.Repeat("a", 40), "method": "squash"}}, approval.PeerLabel{}, start)
	must(t, err)
	cookie := signIn(t, s)
	get := func(path string) string {
		r := s.request("GET", path, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusOK)
		return w.Body.String()
	}
	send := func(path string, form url.Values, status int) *httptest.ResponseRecorder {
		t.Helper()
		form.Set("csrf", csrfToken(cookie.Value))
		r := s.request("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", s.origin.URL())
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, status)
		return w
	}
	post := func(path string, form url.Values, status int) string {
		t.Helper()
		return send(path, form, status).Body.String()
	}
	if home := html.UnescapeString(get("/")); !strings.Contains(home, "Run a review loop") {
		t.Error("Needs you does not list the pending loop")
	}
	page := get("/p/" + loop.ID)
	for _, want := range []string{`name="builder_model"`, `name="reviewer_model"`, "Model check", "Cancel loop",
		"Review {{head}} of {{repo}}#{{pr}}.", "Launches to reach both round caps", "Reviewing reads the released"} {
		if !strings.Contains(html.UnescapeString(page), want) {
			t.Errorf("proposal page lacks %q", want)
		}
	}
	if len(fake.started) != 0 {
		t.Fatal("viewing the page started a model check")
	}
	// Freeze never starts a check: an unchecked model is refused and stays unchecked.
	unchecked := html.UnescapeString(post("/freeze", url.Values{"id": {loop.ID}, "builder_model": {loopEdited}}, http.StatusConflict))
	if !strings.Contains(unchecked, "model_unavailable") || len(fake.started) != 0 {
		t.Fatalf("freeze with an unchecked model: %v %s", fake.started, unchecked)
	}
	// The separate check step starts the selected models' checks and keeps the selections.
	post("/loop/check-models", url.Values{"id": {loop.ID}, "builder_model": {"unlisted/model"}}, http.StatusBadRequest)
	post("/loop/check-models", url.Values{"id": {merge.ID}, "builder_model": {loopEdited}}, http.StatusNotFound)
	w := send("/loop/check-models", url.Values{"id": {loop.ID}, "builder_model": {loopEdited}}, http.StatusSeeOther)
	location := w.Header().Get("Location")
	if !slices.Equal(fake.started, []string{loopEdited, loopReviewer}) || !strings.HasPrefix(location, "/p/"+loop.ID+"?") {
		t.Fatalf("check step: %v, %s", fake.started, location)
	}
	page = html.UnescapeString(get(location))
	for _, want := range []string{`<option value="` + loopEdited + `" selected>`, `<input type="hidden" name="builder_model" value="` + loopEdited + `">`,
		`<input type="hidden" name="reviewer_model" value="` + loopReviewer + `">`, "Model check of <code><bdi>" + loopEdited + "</bdi></code> (builder): passed"} {
		if !strings.Contains(page, want) {
			t.Errorf("page after the check step lacks %q", want)
		}
	}
	fake.resolved = nil
	post("/freeze", url.Values{"id": {loop.ID, merge.ID}}, http.StatusBadRequest)
	post("/freeze", url.Values{"id": {loop.ID}, "model": {loopEdited}}, http.StatusBadRequest)
	post("/freeze", url.Values{"id": {loop.ID}, "builder_model": {"unlisted/model"}}, http.StatusBadRequest)
	post("/freeze", url.Values{"id": {merge.ID}, "builder_model": {loopEdited}}, http.StatusBadRequest)
	page = post("/freeze", url.Values{"id": {loop.ID}, "builder_model": {loopEdited}, "reviewer_model": {loopReviewer}}, http.StatusOK)
	if !slices.Equal(fake.started, []string{loopEdited, loopReviewer}) || !slices.Equal(fake.resolved, []string{loopEdited, loopReviewer}) {
		t.Fatalf("freeze started checks %v, resolved %v", fake.started, fake.resolved)
	}
	text := html.UnescapeString(page)
	for _, want := range []string{
		"This approval lets Beacon make up to 12 unsandboxed OpenCode launches in the website checkout",
		"Include mode:", "merges into", "covers nothing the loop's runs propose",
		fixtureLimits.Builder, fixtureLimits.Review, "Launches to reach both round caps", "<dd>14",
		"Fix these checks at {{head}}:", "Build the brief on {{branch}}", "(proposed", loopBuilder, "Cancel loop", "/fixture/website",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("review page lacks %q", want)
		}
	}
	opts := ceremonyOptions(t, page)
	held := s.held[opts.Nonce]
	if len(held.items) != 1 || held.items[0].ID != loop.ID || held.items[0].OriginalModels == nil ||
		held.items[0].OriginalModels.Builder != loopBuilder || held.items[0].Directories == nil {
		t.Fatalf("held %+v", held.items)
	}
	want, err := loopResolved(loop).FreezeLoop(loop, loopEdited, loopReviewer)
	must(t, err)
	if held.items[0].Hash != want.Hash {
		t.Fatal("the page holds a different statement than freeze computes")
	}
	challenge, err := base64.RawURLEncoding.DecodeString(opts.Challenge)
	must(t, err)
	asserted, err := key.Assert("localhost", approval.LocalOrigin, challenge, false)
	must(t, err)
	post("/approve", url.Values{
		"nonce":              {opts.Nonce},
		"credential_id":      {base64.RawURLEncoding.EncodeToString(asserted.CredentialID)},
		"client_data_json":   {base64.RawURLEncoding.EncodeToString(asserted.ClientDataJSON)},
		"authenticator_data": {base64.RawURLEncoding.EncodeToString(asserted.AuthenticatorData)},
		"signature":          {base64.RawURLEncoding.EncodeToString(asserted.Signature)},
		"prf_output":         {base64.RawURLEncoding.EncodeToString(prf)},
	}, http.StatusOK)
	v, _, err := j.Get(loop.ID, start)
	must(t, err)
	if v.Status != "approved" || v.Frozen.Hash != want.Hash {
		t.Fatalf("status %s", v.Status)
	}
	if _, err := j.StartAsserted(loop.ID, start); !errors.Is(err, approval.ErrTransition) {
		t.Fatal("an approved loop could start")
	}
	page = html.UnescapeString(get("/p/" + loop.ID))
	if !strings.Contains(page, "no review loop engine, so nothing starts") || strings.Contains(page, `name="builder_model"`) {
		t.Fatal("the approved loop's page does not say that nothing starts")
	}
}

// loopAppearance is the review loop's approval page, its pending page with both model selects,
// and its page once approved, for the light and dark browser fixture.
func loopAppearance() (ceremonyPage, detail, detail) {
	r := loopRequestFixture()
	r.Params["create"] = approval.Object{"title": "Add the export check", "body": "Implements the brief.\n\n- Adds the check\n- No deploy"}
	delete(r.Params, "pr")
	p := approval.Proposal{Request: r, ID: "apr_01m0000000e008000000000009", Salt: strings.Repeat("1", 32), Status: "pending", Version: 1,
		ProposedAt: start, ExpiresAt: start.Add(12 * time.Hour)}
	p.Params = approval.NormalizeReviewLoopParams(r.Params, start)
	resolved := loopResolved(p)
	resolved.Destination["pr_node"] = nil
	f, err := resolved.FreezeLoop(p, loopEdited, "")
	if err != nil {
		panic(err)
	}
	b, _ := approval.Canonical(f.Params)
	card := approvalCard{Type: approval.ReviewLoop, Frozen: f, AccountLabel: resolved.AccountLabel, DestinationLabel: resolved.DestinationLabel,
		Destination: fields(f.Destination), Facts: fields(resolved.Facts), Exact: string(b), Loop: loopView(nil, &f)}
	page := ceremonyPage{Title: "Approve these frozen actions", Action: "/approve", Button: "Approve with passkey", Cards: []approvalCard{card}}
	pending := detail{View: approval.View{Proposal: p}, Review: true, Loop: loopView(p.Params, nil), Exact: string(b)}
	for _, role := range []string{"builder", "reviewer"} {
		model := approval.ReviewLoopModel(p.Params, role)
		c := loopModelChoice{Role: role, Field: role + "_model", Selected: model, Check: ModelCheck{Model: model, State: "passed", At: start}}
		for _, name := range []string{loopBuilder, loopReviewer, loopEdited} {
			c.Options = append(c.Options, modelOption{name, name == model})
		}
		pending.LoopModels = append(pending.LoopModels, c)
	}
	pending.LoopModels[1].Check.State = "checking"
	approved := p
	approved.Status, approved.Version = "approved", 2
	return page, pending, detail{View: approval.View{Proposal: approved, Frozen: &f}, Loop: loopView(p.Params, nil), Exact: string(b)}
}
