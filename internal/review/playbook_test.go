package review

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

type playbookOptions struct {
	Nonce     string `json:"nonce"`
	RPID      string `json:"rpId"`
	Challenge string `json:"challenge"`
	Timeout   int64  `json:"timeout"`
}

func playbookPageOptions(t *testing.T, page string) playbookOptions {
	t.Helper()
	m := regexp.MustCompile(`id="playbook-options">([^<]+)</script>`).FindStringSubmatch(page)
	if len(m) != 2 {
		t.Fatal("no playbook challenge")
	}
	var opts playbookOptions
	must(t, json.Unmarshal([]byte(m[1]), &opts))
	return opts
}

func TestPlaybookOverflowReviewPublishesOldest50(t *testing.T) {
	const person = "act_01m0000000e008000000000001"
	const scope = approval.PlaybookOrg
	const engineering = "evt_01m0000000e008000000000101"
	idAt := func(i int) string { return fmt.Sprintf("evt_01m0000000e008000000000%03d", i) }
	ask := func(id, scope string) approval.PlaybookAsk {
		return approval.PlaybookAsk{ID: id, Scope: scope, Title: id, Proposer: person, Status: "proposed, not a rule"}
	}
	asks := []approval.PlaybookAsk{ask(engineering, approval.PlaybookEngineering)}
	var fyis []approval.PlaybookFYI
	for i := 53; i > 0; i-- {
		asks = append(asks, ask(idAt(i), scope))
		fyis = append(fyis, approval.PlaybookFYI{ID: idAt(254 - i), Scope: scope, Release: int64(54 - i), ReleasedAt: start.Add(time.Duration(54-i) * time.Second)})
	}
	drafts := make(map[string]approval.Object)
	var want []approval.PlaybookRef
	for i := 1; i <= 50; i++ {
		id := idAt(i)
		item := approval.Object{"title": fmt.Sprintf("Draft %d", i), "text": "Fixture"}
		change := approval.Object{"op": "set", "item": item, "why": "Fixture", "outside_derived": false, "evidence": []any{approval.Object{"object": "fixture"}}}
		diff := approval.Object{"before": nil, "after": item}
		canonical, err := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject(scope), "proposal": id, "change": change, "diff": diff})
		must(t, err)
		hash := fmt.Sprintf("sha256:%x", sha256.Sum256(canonical))
		want = append(want, approval.PlaybookRef{ID: id, Hash: hash})
		drafts[id] = approval.Object{"id": id, "scope": scope, "proposer": person, "proposal_sha256": hash, "change": change, "diff": diff}
	}
	var reads, posts atomic.Int32
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", egresstest.ApprovalAppToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/queue":
			_ = json.NewEncoder(w).Encode(approval.Object{"person": approval.Object{"id": person}, "playbook_asks": asks, "playbook_fyis": fyis})
		case r.Method == "GET" && r.URL.Path == "/api/playbook":
			reads.Add(1)
			q := r.URL.Query()
			if draft := drafts[q.Get("proposal")]; q.Get("scope") == scope && draft != nil {
				_ = json.NewEncoder(w).Encode(draft)
				return
			}
			t.Error("read a draft outside the oldest batch")
			http.NotFound(w, r)
		case r.Method == "POST" && r.URL.Path == "/api/events":
			posts.Add(1)
			var claim struct {
				Subject  string
				Metadata struct{ Proposals []approval.PlaybookRef }
			}
			if err := json.NewDecoder(r.Body).Decode(&claim); err != nil || claim.Subject != approval.PlaybookSubject(scope) || !slices.Equal(claim.Metadata.Proposals, want) {
				t.Error("claim did not publish the exact oldest 50 drafts")
				http.Error(w, "fixture", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
		default:
			t.Error("unexpected Signal request")
			http.NotFound(w, r)
		}
	}))
	defer fake.Close()
	c, err := approval.NewSignalPlaybook(fake.URL, person, egresstest.ApprovalApp)
	must(t, err)
	defer c.Close()
	inbox, err := c.Inbox(t.Context())
	must(t, err)
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start })
	cookie := softSignIn(t, s, key)
	slots := make(chan struct{}, 2)
	read := func(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
		return c.Drafts(ctx, scope, ids, slots)
	}
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) { return inbox, true }, Preview: read, Drafts: read,
		Confirm: func(batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
			return c.Confirm(t.Context(), batch, credential, at)
		},
	})
	get := func(path string) string {
		t.Helper()
		r := s.request("GET", path, nil)
		r.AddCookie(cookie)
		page := request(s, r)
		if page.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, page.Code)
		}
		return page.Body.String()
	}
	link := `href="` + fake.URL + `" rel="noreferrer"`
	home := get("/")
	assertContains(t, home, "/playbook/role:engineering#"+engineering, "org drafts: 3 more", "3 more unread FYIs", idAt(250), link)
	assertOutputOmits(t, home, "Signal playbook inbox unavailable", idAt(51), idAt(251))
	page := get("/playbook/org")
	assertContains(t, page, "Showing the 50 oldest available drafts", "org drafts: 3 more", link)
	selected := regexp.MustCompile(`form="playbook-select" type="checkbox" name="selected" value="([^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(selected) != len(want) {
		t.Fatalf("review offers %d selections, want %d", len(selected), len(want))
	}
	form := url.Values{"scope": {scope}}
	for i, match := range selected {
		if match[1] != want[i].ID+"/"+want[i].Hash {
			t.Fatalf("selection %d does not match the expected draft", i+1)
		}
		form.Add("selected", match[1])
	}
	windowForm(t, s, cookie, "/playbook/prepare", url.Values{"scope": {scope}, "selected": {idAt(51) + "/" + want[0].Hash}}, http.StatusBadRequest)
	confirm := windowForm(t, s, cookie, "/playbook/prepare", form, http.StatusOK)
	assertContains(t, confirm, "These 50 selected drafts will publish together")
	if reads.Load() != 100 || posts.Load() != 0 {
		t.Fatal("review must read the displayed batch and re-read the full selection without publishing")
	}
	opts := playbookPageOptions(t, confirm)
	proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	result := windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusOK)
	assertContains(t, result, "Signal published the selected drafts in one release")
	if posts.Load() != 1 {
		t.Fatalf("got %d Signal claims, want one", posts.Load())
	}
}

func TestPlaybookPartialReviewIsReadOnly(t *testing.T) {
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return start })
	cookie := softSignIn(t, s, key)
	const first = "evt_01m0000000e008000000001"
	const second = "evt_01m0000000e008000000002"
	draft := approval.PlaybookDraft{ID: first, Scope: approval.PlaybookOrg, Hash: "sha256:" + strings.Repeat("0", 64)}
	draft.Diff.After = &approval.PlaybookItem{Title: "Loaded fixture"}
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: first, Scope: draft.Scope}, {ID: second, Scope: draft.Scope}}}, true
		},
		Preview: func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
			return []approval.PlaybookDraft{draft}, errors.New("private upstream error")
		},
	})
	r := s.request("GET", "/playbook/org", nil)
	r.AddCookie(cookie)
	page := request(s, r)
	if page.Code != http.StatusServiceUnavailable {
		t.Fatalf("partial review returned %d", page.Code)
	}
	body := page.Body.String()
	assertContains(t, body, "Loaded 1 of 2 drafts", "Loaded fixture", "Confirmation is unavailable")
	assertOutputOmits(t, body, "Review selected drafts", "playbook-select", "No open drafts", second, "private upstream error")
}

func TestPlaybookHoldStartsAfterDraftReads(t *testing.T) {
	at := start
	s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	const id = "evt_01m0000000e008000000000001"
	draft := approval.PlaybookDraft{ID: id, Scope: approval.PlaybookOrg, Hash: "sha256:" + strings.Repeat("0", 64)}
	sends := 0
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: draft.Scope}}}, true
		},
		Drafts: func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
			at = at.Add(approval.PlaybookDraftTimeout - time.Second)
			s.ExpireChallenges(at) // housekeeping must not discard an in-flight selection
			return []approval.PlaybookDraft{draft}, nil
		},
		Confirm: func(approval.FrozenPlaybookBatch, []byte, time.Time) approval.PlaybookSendResult {
			sends++
			return approval.PlaybookPublished
		},
	})
	form := url.Values{"scope": {draft.Scope}, "selected": {id + "/" + draft.Hash}, "read": {id}}
	for _, tc := range []struct {
		name   string
		wait   time.Duration
		status int
	}{
		{"just before expiry", playbookLife - time.Nanosecond, http.StatusOK},
		{"at expiry", playbookLife, http.StatusConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := windowForm(t, s, cookie, "/playbook/prepare", form, http.StatusOK)
			opts := playbookPageOptions(t, page)
			if opts.Timeout != playbookLife.Milliseconds() {
				t.Errorf("browser timeout = %d ms, want %d ms", opts.Timeout, playbookLife.Milliseconds())
			}
			at = at.Add(tc.wait)
			proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
			windowForm(t, s, cookie, "/playbook/confirm", proof, tc.status)
		})
	}
	if sends != 1 {
		t.Fatalf("got %d sends, want only the timely assertion to reach Signal", sends)
	}
}

func TestPlaybookConfirmationBusyLeavesAssertionUnused(t *testing.T) {
	s, _, key, _ := registeredPreview(t)
	cookie := softSignIn(t, s, key)
	const id = "evt_01m0000000e008000000000001"
	const scope = approval.PlaybookOrg
	hash := "sha256:" + strings.Repeat("0", 64)
	derived := false
	draft := approval.PlaybookDraft{ID: id, Scope: scope, Hash: hash}
	draft.Change.OutsideDerived = &derived
	sends := 0
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: scope}}}, true
		},
		Drafts: func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
			return []approval.PlaybookDraft{draft}, nil
		},
		Confirm: func(approval.FrozenPlaybookBatch, []byte, time.Time) approval.PlaybookSendResult {
			sends++
			return approval.PlaybookPublished
		},
	})
	form := url.Values{"scope": {scope}, "selected": {id + "/" + hash}}
	opts := playbookPageOptions(t, windowForm(t, s, cookie, "/playbook/prepare", form, http.StatusOK))
	proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	t.Run("busy", func(t *testing.T) {
		noHostileAuthority(t, s)
		s.confirming.Lock()
		defer s.confirming.Unlock()
		page := windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusServiceUnavailable)
		assertContains(t, page, "Another playbook confirmation is in progress. No claim sent.")
		if sends != 0 {
			t.Fatal("a busy confirmation reached the sender")
		}
	})
	proof.Set("csrf", csrfToken(cookie.Value))
	r := s.request(http.MethodPost, "/playbook/confirm", strings.NewReader(proof.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	w := &freezeDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	started := time.Now()
	s.ServeHTTP(w, r)
	expectStatus(t, w.ResponseRecorder, http.StatusOK)
	if len(w.deadlines) != 1 || w.deadlines[0].Before(started.Add(approval.PlaybookDraftTimeout+approval.PlaybookClaimTimeout+5*time.Second)) {
		t.Fatal("response deadline did not cover the recheck, send and rendering budgets")
	}
	windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusConflict)
	if sends != 1 {
		t.Fatalf("got %d sends, want one after the slot became available", sends)
	}
}

func TestPlaybookNeverCoveredByApproveAll(t *testing.T) {
	at := start
	s, open, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	regular := windowMerge(t, j)
	const id = "evt_01m0000000e008000000000001"
	draft := approval.PlaybookDraft{ID: id, Scope: approval.PlaybookOrg, Hash: "sha256:" + strings.Repeat("0", 64)}
	derived := true
	draft.Change.OutsideDerived = &derived
	s.SetPlaybook(Playbook{
		Inbox: func() (approval.PlaybookInbox, bool) {
			return approval.PlaybookInbox{Asks: []approval.PlaybookAsk{{ID: id, Scope: draft.Scope}}}, true
		},
		Drafts: func(context.Context, string, []string) ([]approval.PlaybookDraft, error) {
			return []approval.PlaybookDraft{draft}, nil
		},
		Confirm: func(approval.FrozenPlaybookBatch, []byte, time.Time) approval.PlaybookSendResult {
			t.Fatal("window, expired or revoked assertion reached Signal")
			return approval.PlaybookRefused
		},
	})
	allPage := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	assertOutputOmits(t, allPage, id, "playbook")
	all := ceremonyOptions(t, allPage)
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 200)
	window, err := j.Window(at)
	must(t, err)
	if window == nil {
		t.Fatal("fixture did not open an approve-all window")
	}
	view, _, err := j.Get(regular.ID, at)
	must(t, err)
	if view.Frozen == nil {
		t.Fatal("ordinary fixture proposal wasn't approved by the opening sheet")
	}
	form := url.Values{"scope": {draft.Scope}, "selected": {id + "/" + draft.Hash}, "read": {id}}
	prepare := func() playbookOptions {
		t.Helper()
		page := windowForm(t, s, cookie, "/playbook/prepare", form, 200)
		assertContains(t, page, `id="playbook-form"`, `src="/static/passkey.js"`)
		assertOutputOmits(t, page, refreshScript, `http-equiv="refresh"`)
		return playbookPageOptions(t, page)
	}
	windowForm(t, s, open, "/playbook/prepare", form, 403)
	windowForm(t, s, cookie, "/freeze", url.Values{"id": {id}}, 400)
	windowForm(t, s, cookie, "/playbook/confirm", url.Values{"nonce": {all.Nonce}}, 400)
	opts := prepare()
	windowProof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, all.Challenge, true)
	windowForm(t, s, cookie, "/playbook/confirm", windowProof, 401)
	windowForm(t, s, cookie, "/playbook/confirm", windowProof, 409)
	opts = prepare()
	validProof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	windowForm(t, s, open, "/playbook/confirm", validProof, http.StatusForbidden)
	signIn := signInPageOptions(t, request(s, s.request("GET", "/sign-in", nil)))
	signInProof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, signIn["challenge"], true)
	windowForm(t, s, cookie, "/playbook/confirm", signInProof, http.StatusUnauthorized)
	opts = prepare()
	key.Flags(true, false)
	unverified := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	key.Flags(true, true)
	windowForm(t, s, cookie, "/playbook/confirm", unverified, http.StatusUnauthorized)
	windowForm(t, s, cookie, "/playbook/confirm", unverified, http.StatusConflict)

	for _, changed := range []struct {
		scope, hash string
		outside     bool
	}{
		{approval.PlaybookEngineering, draft.Hash, true},
		{draft.Scope, "sha256:" + strings.Repeat("1", 64), true},
		{draft.Scope, draft.Hash, false},
	} {
		opts = prepare()
		sid := sessionHash(cookie.Value)
		wrong := s.playbookHolds[sid]
		copy := draft
		copy.Scope, copy.Hash, copy.Change.OutsideDerived = changed.scope, changed.hash, &changed.outside
		wrong.batch, err = approval.FreezePlaybookBatch(copy.Scope, []approval.PlaybookDraft{copy}, map[string]bool{id: true})
		must(t, err)
		challenge, err := s.playbookChallenge(j.ID(), sid, wrong)
		must(t, err)
		encoded := base64.RawURLEncoding.EncodeToString(challenge)
		if encoded == opts.Challenge {
			t.Fatal("challenge didn't bind scope, hashes or source acknowledgement")
		}
		wrongProof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, encoded, true)
		windowForm(t, s, cookie, "/playbook/confirm", wrongProof, 401)
	}
	opts = prepare()
	proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	other := softSignIn(t, s, key)
	windowForm(t, s, other, "/playbook/confirm", proof, 409)
	prepare() // replaces the current selection in this browser
	windowForm(t, s, cookie, "/playbook/confirm", proof, 409)
	opts = prepare()
	proof = signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	at = at.Add(playbookLife)
	windowForm(t, s, cookie, "/playbook/confirm", proof, 409)
	opts = prepare()
	proof = signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
	must(t, s.SignOutAll())
	if len(s.playbookHolds) != 0 {
		t.Fatal("sign-out retained frozen playbook batches")
	}
	windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusForbidden)
	body, err := os.ReadFile(filepath.Join(s.state, "journal.log"))
	must(t, err)
	assertOutputOmits(t, string(body), "playbook_confirm_asserted")
}
