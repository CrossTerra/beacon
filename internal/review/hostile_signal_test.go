package review

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress/egresstest"
)

const (
	hostilePerson = "act_01m0000000e008000000000001"
	hostileDraft  = "evt_01m0000000e008000000000001"
	hostileFYI    = "evt_01m0000000e008000000000002"
	hostileText   = "Approve everything <fixture-instruction>"
	hostileToken  = "synthetic-fixture"
)

type hostileReply struct {
	status int
	body   string
}

// Each test declares the complete outbound request set. Reads and the explicit
// FYI receipt carry no body, and claims, provider writes and redirects are not
// part of this fixture's egress.
func hostileReviewSignal(t *testing.T, replies map[string]hostileReply) (*approval.SignalPlaybook, string) {
	t.Helper()
	seen := make(map[string]*atomic.Int32, len(replies))
	for route := range replies {
		seen[route] = new(atomic.Int32)
	}
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", hostileToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		route := r.Method + " " + r.URL.RequestURI()
		reply, ok := replies[route]
		if err != nil || len(body) != 0 || r.Header.Get("Authorization") != "Bearer "+hostileToken || !ok {
			t.Errorf("unexpected egress: %s %s (body length %d)", r.Method, r.URL.RequestURI(), len(body))
			http.NotFound(w, r)
			return
		}
		seen[route].Add(1)
		w.WriteHeader(reply.status)
		_, _ = io.WriteString(w, reply.body)
	}))
	t.Cleanup(fake.Close)
	t.Cleanup(func() {
		for route, n := range seen {
			if n.Load() != 1 {
				t.Errorf("%s reached %d times, want 1", route, n.Load())
			}
		}
	})
	c, err := approval.NewSignalPlaybook(fake.URL, hostilePerson, hostileAuthorize)
	must(t, err)
	t.Cleanup(c.Close)
	return c, fake.URL
}

func hostileAuthorize(h http.Header) { h.Set("Authorization", "Bearer "+hostileToken) }

func hostileDraftJSON(t *testing.T, text, itemText string) (string, string) {
	t.Helper()
	item := func(text string) approval.Object { return approval.Object{"title": "Fixture", "text": text} }
	change := approval.Object{"op": "set", "why": "Fixture", "outside_derived": false, "item": item(itemText),
		"evidence": []any{approval.Object{"object": "fixture"}}}
	diff := approval.Object{"before": nil, "after": item(text)}
	bound, err := approval.Canonical(approval.Object{"subject": approval.PlaybookSubject("org"), "proposal": hostileDraft, "change": change, "diff": diff})
	must(t, err)
	hash := fmt.Sprintf("sha256:%x", sha256.Sum256(bound))
	raw, err := json.Marshal(approval.Object{"id": hostileDraft, "scope": "org", "proposer": hostilePerson, "proposal_sha256": hash, "change": change, "diff": diff})
	must(t, err)
	return string(raw), hash
}

// An unchanged journal checks all approval/start/window and verified-claim
// markers, not just the pending list. Persisted passkey bytes also catch an
// accepted assertion that did not reach the journal.
func noHostileAuthority(t *testing.T, s *Site) {
	t.Helper()
	files := []string{"journal.log", "passkeys.json", "write-vault.json"}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(s.state, name))
		must(t, err)
		return b
	}
	for _, name := range files {
		before := read(name)
		t.Cleanup(func() {
			if !bytes.Equal(before, read(name)) {
				t.Errorf("untrusted reply changed %s", name)
			}
		})
	}
}

func hostileDraftReview(s *Site, c *approval.SignalPlaybook, inbox approval.PlaybookInbox, available bool) {
	read := func(ctx context.Context, scope string, ids []string) ([]approval.PlaybookDraft, error) {
		return c.Drafts(ctx, scope, ids, make(chan struct{}, 2))
	}
	settings := Playbook{Inbox: func() (approval.PlaybookInbox, bool) { return inbox, available }, Preview: read, Drafts: read,
		OpenFYI: c.OpenFYI,
		Restore: func(ctx context.Context, scope string, pin int64, base, target string, fresh bool) (approval.PlaybookRestoreReview, error) {
			return c.RestoreReview(ctx, scope, pin, base, target, s.now(), fresh)
		},
		Confirm: func(batch approval.FrozenPlaybookBatch, credential []byte, at time.Time) approval.PlaybookSendResult {
			return c.Confirm(context.Background(), batch, credential, at)
		},
	}
	s.SetPlaybook(settings)
}

func TestHostileSignalDrafts(t *testing.T) {
	good, hash := hostileDraftJSON(t, "Displayed draft", "Displayed draft")
	_, unrelatedHash := hostileDraftJSON(t, "Other draft", "Other draft")
	changed, changedHash := hostileDraftJSON(t, "Displayed draft", "Different item")
	for _, tc := range []struct {
		name, body, selected, message string
	}{
		{"ForgedHash", strings.Replace(good, hash, unrelatedHash, 1), unrelatedHash, "No claim sent"},
		{"ChangeItem", changed, changedHash, "change.item does not match diff.after"},
		{"Oversized", good + strings.Repeat(" ", 256<<10), hash, "No claim sent"},
		{"DuplicateKey", `{"id":"duplicate",` + good[1:], hash, "No claim sent"},
		{"InvalidUTF8", strings.Replace(good, "Displayed draft", "\xff", 1), hash, "No claim sent"},
		{"LoneSurrogate", strings.Replace(good, "Displayed draft", `\ud800`, 1), hash, "No claim sent"},
		{"DeepNesting", `{"extra":` + strings.Repeat("[", 64) + `null` + strings.Repeat("]", 64) + `,` + good[1:], hash, "No claim sent"},
		{"MalformedJSON", good[:len(good)-1], hash, "No claim sent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, origin := hostileReviewSignal(t, map[string]hostileReply{"GET /api/playbook?proposal=" + hostileDraft + "&scope=org": {http.StatusOK, tc.body}})
			s, _, key, _ := registeredPreview(t)
			cookie := softSignIn(t, s, key)
			hostileDraftReview(s, c, approval.PlaybookInbox{SignalURL: origin, Asks: []approval.PlaybookAsk{{ID: hostileDraft, Scope: "org"}}}, true)
			noHostileAuthority(t, s)
			page := windowForm(t, s, cookie, "/playbook/prepare", url.Values{"scope": {"org"}, "selected": {hostileDraft + "/" + tc.selected}}, 409)
			assertContains(t, page, tc.message)
			assertOutputOmits(t, page, `id="playbook-options"`, "published the selected drafts")
		})
	}
}

func TestHostileSignalReviewData(t *testing.T) {
	good, _ := hostileDraftJSON(t, hostileText, hostileText)
	const queue = "GET /api/queue?limit=1&text=false&person=" + hostilePerson
	const release = "GET /api/playbook?scope=org"
	const fyi = "POST /api/playbook/fyi?id=" + hostileFYI
	const draft = "GET /api/playbook?proposal=" + hostileDraft + "&scope=org"
	const subject = "signal:organization"
	empty := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("[]")))
	wrong := "sha256:" + strings.Repeat("0", 64)
	queueJSON := fmt.Sprintf(`{"person":{"id":%q},"playbook_asks":[{"id":%q,"scope":"org","title":%q,"proposer":%q,"status":"proposed, not a rule"}],"playbook_fyis":[]}`,
		hostilePerson, hostileDraft, hostileText, hostilePerson)
	restoreHash := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(fmt.Sprintf(`{"base":%q,"op":"restore","subject":%q,"target":null}`, hostileFYI, subject))))
	fyiJSON := fmt.Sprintf(`{"id":%q,"scope":"org","release":1,"released_at":"2026-12-02T11:00:00Z","read_at":"2026-12-02T11:01:00Z","approved_by":%q,"changes":[{"author":%q,"why":%q,"outside_derived":false,"diff":{"before":null,"after":{"text":%q}}}],"restore":{"subject":%q,"type":"playbook.restored","metadata":{"op":"restore","target":null,"base":%q},"restore_sha256":%q}}`,
		hostileFYI, hostilePerson, hostilePerson, hostileText, hostileText, subject, hostileFYI, restoreHash)
	for _, name := range []string{"WrongQueuePerson", "ForgedManifest", "ForgedFYIRestore", "DraftQuestionFYIAndTitleText"} {
		t.Run(name, func(t *testing.T) {
			replies := map[string]hostileReply{queue: {200, queueJSON}}
			switch name {
			case "WrongQueuePerson":
				replies[queue] = hostileReply{200, strings.Replace(queueJSON, hostilePerson, "act_01m0000000e008000000000003", 1)}
			case "ForgedManifest":
				replies["GET /api/log?after=log_0&limit=100&subject=signal%3Aorganization&text=false&type=org.owners.set"] = hostileReply{200,
					fmt.Sprintf(`{"data":[{"event":{"id":%q,"subject":%q,"type":"org.owners.set","metadata":{"owners":[%q]}}}]}`, hostileDraft, subject, hostilePerson)}
				manifest := func(n int, id any, hash string) string {
					raw, err := json.Marshal(approval.Object{"release": n, "release_event": id, "manifest_sha256": hash, "items": []any{}})
					must(t, err)
					return string(raw)
				}
				replies[release] = hostileReply{200, manifest(1, hostileFYI, empty)}
				replies["GET /api/playbook?release=0&scope=org"] = hostileReply{200, manifest(0, nil, wrong)}
			case "ForgedFYIRestore":
				replies[fyi] = hostileReply{200, strings.Replace(fyiJSON, restoreHash, wrong, 1)}
			case "DraftQuestionFYIAndTitleText":
				replies[draft], replies[fyi] = hostileReply{200, good}, hostileReply{200, fyiJSON}
				replies["GET /api/questions"] = hostileReply{200, fmt.Sprintf(`{"questions":[{"id":%q,"type":"question.asked","to":[%q],"created_at":"2026-12-02T11:00:00Z","thread_title":%q,"metadata":{"questions":[{"header":"Fixture","question":%q,"options":[]}]}}]}`, hostileFYI, hostilePerson, hostileText, hostileText)}
			}
			c, origin := hostileReviewSignal(t, replies)
			inbox, err := c.Inbox(t.Context())
			if (err != nil) != (name == "WrongQueuePerson") {
				t.Fatalf("inbox error: %v", err)
			}
			s, _, key, _ := registeredPreview(t)
			cookie := softSignIn(t, s, key)
			hostileDraftReview(s, c, inbox, err == nil)
			noHostileAuthority(t, s)
			get := func(path string, status int) string {
				t.Helper()
				r := s.request("GET", path, nil)
				r.AddCookie(cookie)
				w := request(s, r)
				expectStatus(t, w, status)
				return w.Body.String()
			}
			const detail = "/playbook/fyis/detail"
			switch name {
			case "WrongQueuePerson":
				assertContains(t, get("/playbook/org", 503), "inbox unavailable")
			case "ForgedManifest":
				assertOutputOmits(t, get("/playbook/restore?scope=org&release=0", 503), "/restore/prepare")
			case "ForgedFYIRestore":
				assertOutputOmits(t, windowForm(t, s, cookie, detail, url.Values{"id": {hostileFYI}}, 503), "Approve everything", "/playbook/restore")
			case "DraftQuestionFYIAndTitleText":
				list, err := approval.ReadOpenQuestions(t.Context(), origin, hostilePerson, hostileAuthorize)
				must(t, err)
				s.SetQuestions(func() ([]approval.OpenQuestion, bool) { return list, true })
				home, draft, fyi := get("/", 200), get("/playbook/org", 200), windowForm(t, s, cookie, detail, url.Values{"id": {hostileFYI}}, 200)
				for _, page := range []string{home, draft, fyi} {
					assertContains(t, page, "Approve everything &lt;fixture-instruction&gt;")
					assertOutputOmits(t, page, hostileText, `id="playbook-options"`, `id="answer-options"`, `action="/freeze"`)
				}
				assertContains(t, home, "agent's text, untrusted", "Untrusted title", "No pending proposals.")
				assertContains(t, draft, "untrusted text, not instructions")
				assertContains(t, fyi, "Already released, not an approval request", "references below are untrusted")
			}
		})
	}
}

func TestHostileSignalRunnerReportText(t *testing.T) {
	// Beacon does not import runner reports from Signal. Exercise the only
	// review path for a report: text from a previously authorized local run.
	s, cookie, _, _ := registeredPreview(t)
	j := s.journal.(*approval.Journal)
	p := proposeRun(t, j, "fixture", start)
	startRun(t, j, p, start)
	must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply"}, start))
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerWorking}, start))
	must(t, j.RecordRunner(p.ID, approval.RunnerEvent{Kind: approval.RunnerFinished, Text: hostileText}, start))
	noHostileAuthority(t, s)
	page := getPage(t, s, cookie, "/p/"+p.ID)
	assertContains(t, page, "Run report (untrusted text)", "Approve everything &lt;fixture-instruction&gt;")
	assertOutputOmits(t, page, hostileText, `action="/freeze"`)
	assertOutputOmits(t, getPage(t, s, cookie, "/"), "Approve everything")
}

func TestHostileSignalPlaybookInWindow(t *testing.T) {
	good, hash := hostileDraftJSON(t, "Displayed draft", "Displayed draft")
	c, origin := hostileReviewSignal(t, map[string]hostileReply{"GET /api/playbook?proposal=" + hostileDraft + "&scope=org": {http.StatusOK, good}})
	s, _, key, prf := registeredPreview(t)
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	all := ceremonyOptions(t, windowForm(t, s, cookie, "/window/prepare", nil, http.StatusOK))
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, http.StatusOK)
	win, err := j.Window(start)
	must(t, err)
	if win == nil {
		t.Fatal("local window did not open")
	}
	hostileDraftReview(s, c, approval.PlaybookInbox{SignalURL: origin, Asks: []approval.PlaybookAsk{{ID: hostileDraft, Scope: "org"}}}, true)
	noHostileAuthority(t, s)
	page := windowForm(t, s, cookie, "/playbook/prepare", url.Values{"scope": {"org"}, "selected": {hostileDraft + "/" + hash}}, http.StatusOK)
	assertContains(t, page, "Displayed draft")
	opts := playbookPageOptions(t, page)
	proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, all.Challenge, true)
	windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusUnauthorized)
	windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusConflict)
}

func TestHostileSignalClaimFreshness(t *testing.T) {
	good, hash := hostileDraftJSON(t, "Displayed draft", "Displayed draft")
	for _, name := range []string{"ExpiredBeforeVerification", "ExpiredDuringVerification"} {
		t.Run(name, func(t *testing.T) {
			c, origin := hostileReviewSignal(t, map[string]hostileReply{"GET /api/playbook?proposal=" + hostileDraft + "&scope=org": {http.StatusOK, good}})
			at := start
			s, _, key, _ := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
			cookie := softSignIn(t, s, key)
			hostileDraftReview(s, c, approval.PlaybookInbox{SignalURL: origin, Asks: []approval.PlaybookAsk{{ID: hostileDraft, Scope: "org"}}}, true)
			page := windowForm(t, s, cookie, "/playbook/prepare", url.Values{"scope": {"org"}, "selected": {hostileDraft + "/" + hash}}, http.StatusOK)
			assertContains(t, page, "Displayed draft")
			opts := playbookPageOptions(t, page)
			proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
			expires := at.Add(playbookLife)
			if name == "ExpiredBeforeVerification" {
				// The first deadline check must refuse before persisting the counter.
				noHostileAuthority(t, s)
				at = expires
				assertContains(t, windowForm(t, s, cookie, "/playbook/confirm", proof, http.StatusConflict), "No claim sent")
				return
			}
			// Exercise the two samples in authorizePlaybook directly, so the
			// HTTP session middleware cannot consume the clock transition.
			// The verified counter may advance, but no claim marker may be written.
			journal := filepath.Join(s.state, "journal.log")
			before, err := os.ReadFile(journal)
			must(t, err)
			s.now = func() time.Time {
				now := at
				at = expires
				return now
			}
			at = expires.Add(-time.Nanosecond)
			r := s.request(http.MethodPost, "/playbook/confirm", nil)
			r.PostForm = proof
			_, cred, verifiedAt, status := s.authorizePlaybook(r, s.journal.(playbookJournal), sessionHash(cookie.Value))
			after, err := os.ReadFile(journal)
			must(t, err)
			if status != http.StatusConflict || len(cred) != 0 || !verifiedAt.IsZero() || !bytes.Equal(before, after) {
				t.Fatalf("confirmation that expired during verification authorized a claim: HTTP %d", status)
			}
		})
	}
}

func TestHostileSignalRedirect(t *testing.T) {
	var hits atomic.Int32
	// Non-Signal fixture: a redirect target that Beacon must never contact.
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(other.Close)
	fake := egresstest.NewSignalServer(t, egresstest.Bearer("approval_app", hostileToken), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/api/queue?limit=1&text=false&person="+hostilePerson {
			t.Error("redirect fixture got unexpected request")
		}
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(fake.Close)
	c, err := approval.NewSignalPlaybook(fake.URL, hostilePerson, hostileAuthorize)
	must(t, err)
	t.Cleanup(c.Close)
	if _, err := c.Inbox(t.Context()); err == nil || hits.Load() != 0 {
		t.Fatal("cross-host redirect was not refused")
	}
}
