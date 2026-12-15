package actionexec

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const (
	prPath = "/repos/acme/project"
	prHead = "0123456789abcdef0123456789abcdef01234567"
	prBase = "abcdef0123456789abcdef0123456789abcdef01"
)

type prFixture struct {
	t           *testing.T
	h           *prCreateHandler
	request     approval.Request
	draft       prDraft
	readOpens   int
	writes      int
	lastRead    string
	head, reply string
	readOnly    bool
	baseMissing bool
	open        []prReceipt
}

func testPR(t *testing.T) *prFixture {
	t.Helper()
	f := &prFixture{t: t, head: prHead, readOnly: true, open: []prReceipt{}, draft: prDraft{"topic/from-agent", "main", "<Title>", "**Body**\nsecond line", true}}
	f.request = approval.Request{Type: approval.PRCreate, Agent: "fixture", Reason: "fixture", Params: approval.Object{
		"repo": "Acme/Project", "head": f.draft.Head, "head_sha": prHead, "base": f.draft.Base,
		"title": f.draft.Title, "body": f.draft.Body, "draft": f.draft.Draft,
	}}
	settings := Settings{GitHub: &GitHubSettings{Origin: "https://api.github.com", UserID: 123, PRCreateRepositories: []string{"aCmE/PROJECT"}}}
	p, err := New(settings, t.TempDir(), time.Now, func([]string) http.RoundTripper { return tripFunc(f.http) })
	requireOK(t, err)
	f.h = p.Handlers()[approval.PRCreate].(*prCreateHandler)
	if f.h.provider != p.github.provider || p.PRCreateIntake() == nil || !strings.Contains(settings.Hosts()[0].Purpose, "github.pr.create") {
		t.Fatal("PR create does not share the declared GitHub provider")
	}
	f.h.read = func() (keychain.Secret, error) { f.readOpens++; return secret("fixture-read"), nil }
	return f
}

func (f *prFixture) receipt() prReceipt {
	r := prRepo{456, "Acme/Project"}
	return prReceipt{Number: 23, State: "open", User: githubUser{ID: 123},
		Head: prRef{f.draft.Head, prHead, r}, Base: prRef{f.draft.Base, prBase, r},
		Title: f.draft.Title, Body: f.draft.Body, Draft: &f.draft.Draft}
}

func (f *prFixture) http(r *http.Request) (*http.Response, error) {
	write := r.Header.Get("Authorization") == "Bearer fixture-write"
	if r.URL.Host != "api.github.com" || (write && f.readOnly) || (!write && r.Header.Get("Authorization") != "Bearer fixture-read") {
		f.t.Error("wrong credential or destination")
	}
	path := r.URL.EscapedPath()
	if write && r.Method == "GET" {
		f.lastRead = path
	}
	switch r.Method + " " + path {
	case "GET /user":
		return jsonReply(200, githubUser{ID: 123, Type: "User", Login: "fixture"}), nil
	case "GET " + prPath:
		return jsonReply(200, prRepo{456, "Acme/Project"}), nil
	case "GET " + prPath + "/branches/main":
		if f.baseMissing {
			return jsonReply(404, nil), nil
		}
		return jsonReply(200, approval.Object{"name": "main", "commit": approval.Object{"sha": prBase}}), nil
	case "GET " + prPath + "/branches/topic%2Ffrom-agent":
		return jsonReply(200, approval.Object{"name": f.draft.Head, "commit": approval.Object{"sha": f.head}}), nil
	case "GET " + prPath + "/pulls":
		if q := r.URL.Query(); q.Get("state") != "open" || q.Get("head") != "Acme:"+f.draft.Head {
			f.t.Error("list not scoped to open PRs for the proposed head")
		}
		if f.writes != 0 && write {
			f.t.Error("read-back used the write credential")
		}
		return jsonReply(200, f.open), nil
	case "GET " + prPath + "/compare/" + prBase + "..." + prHead:
		if write || r.URL.Query().Get("per_page") != "1" {
			f.t.Error("comparison not bounded to review")
		}
		return jsonReply(200, approval.Object{"total_commits": 2, "files": []any{
			approval.Object{"filename": "private-name", "patch": "private-patch", "additions": 7, "deletions": 3},
		}}), nil
	case "POST " + prPath + "/pulls":
		f.writes++
		defer r.Body.Close()
		var payload prDraft
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if !write || r.GetBody != nil || f.lastRead != prPath+"/branches/topic%2Ffrom-agent" || decoder.Decode(&payload) != nil || payload != f.draft {
			f.t.Error("PR did not use the exact, non-replayable approved write after checking the head")
		}
		p := f.receipt()
		switch f.reply {
		case "raced":
			p.Head.SHA = prBase
		case "lost without evidence":
			p.User.ID = 999
		case "forbidden":
			return jsonReply(http.StatusForbidden, nil), nil
		case "server error":
			return jsonReply(http.StatusServiceUnavailable, nil), nil
		}
		f.open = []prReceipt{p}
		switch f.reply {
		case "lost", "lost without evidence":
			return nil, io.ErrUnexpectedEOF
		case "duplicate":
			return jsonReply(422, nil), nil
		default:
			return jsonReply(201, p), nil
		}
	default:
		f.t.Errorf("unexpected request: %s %s", r.Method, path)
		return jsonReply(404, nil), nil
	}
}

func TestPRCreateIntake(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		change     func(*prFixture)
		vault      bool
	}{
		{"allowed", "", func(*prFixture) {}, true},
		{"moved", "head_moved", func(f *prFixture) { f.head = prBase }, true},
		{"missing base", "base_missing", func(f *prFixture) { f.baseMissing = true }, true},
		{"duplicate", "pr_exists", func(f *prFixture) { f.open = []prReceipt{f.receipt()} }, true},
		{"fork", "", func(f *prFixture) { p := f.receipt(); p.Head.Repo = prRepo{999, "Acme/Fork"}; f.open = []prReceipt{p} }, true},
		{"unconfigured repo", "repository_not_configured", func(f *prFixture) { f.request.Params["repo"] = "acme/unlisted" }, false},
		{"short SHA", "/params/head_sha", func(f *prFixture) { f.request.Params["head_sha"] = "123abc" }, false},
		{"overlong title", "/params/title", func(f *prFixture) { f.request.Params["title"] = strings.Repeat("ü", 257) }, false},
		{"overlong body", "/params/body", func(f *prFixture) { f.request.Params["body"] = strings.Repeat("ü", 20001) }, false},
		{"boundary sizes", "", func(f *prFixture) {
			f.request.Params["title"], f.request.Params["body"] = strings.Repeat("ü", 256), strings.Repeat("ü", 20000)
		}, true},
		{"wrong draft type", "/params/draft", func(f *prFixture) { f.request.Params["draft"] = "true" }, false},
		{"invalid ref", "/params/head", func(f *prFixture) { f.request.Params["head"] = "topic/../main" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := testPR(t)
			tc.change(f)
			err := f.h.validateIntake(t.Context(), f.request)
			var field approval.Invalid
			var got string
			if errors.As(err, &field) {
				got = string(field)
			} else if err != nil {
				got = err.Error()
			}
			if got != tc.want || f.writes != 0 || (f.readOpens != 0) != tc.vault {
				t.Fatalf("got %q, %d writes and %d vault opens", got, f.writes, f.readOpens)
			}
		})
	}
}

func TestPRCreateIntakeSaturatedIsBusy(t *testing.T) {
	f := testPR(t)
	for range 2 {
		leave, err := f.h.intake.enter()
		requireOK(t, err)
		defer leave()
	}
	err := f.h.validateIntake(t.Context(), f.request)
	if code, _ := reason(err); !errors.Is(err, approval.ErrReadSlotBusy) || code != "busy" || f.readOpens != 0 {
		t.Fatalf("got %v with %d vault opens", err, f.readOpens)
	}
}

func TestPRCreateIntakeCountsItsReads(t *testing.T) {
	f := testPR(t)
	f.head = prBase
	ctx, timing := approval.WithReviewTiming(t.Context())
	if err := f.h.validateIntake(ctx, f.request); err != refusal("head_moved") {
		t.Fatal(err)
	}
	timing.IntakeRefused(approval.PRCreate, "head_moved")
	if line := timing.Line(false); !strings.Contains(line, " vault_reads=1 ") || !strings.Contains(line, " vault=ok reads=5 ") ||
		!strings.HasSuffix(line, " outcome=refused code=head_moved intake=github.pr.create") {
		t.Fatalf("intake reads not counted: %s", line)
	}
}

func TestPRCreateExecution(t *testing.T) {
	for _, tc := range []struct {
		reply, state, by, code string
		writes                 int
	}{
		{"", "executed", "reply", "", 1},
		{"lost", "executed", "read_back", "", 1},
		{"lost without evidence", "outcome_unknown", "", "", 1},
		{"existing", "executed", "read_back", "", 0},
		{"duplicate", "executed", "read_back", "", 1},
		{"forbidden", "failed", "reply", "github_403", 1},
		{"server error", "outcome_unknown", "", "", 1},
		{"wrong base", "failed", "pre_dispatch", "pr_exists", 0},
		{"moved", "failed", "pre_dispatch", "head_moved", 0},
		{"raced", "failed", "reply", "pr_created_with_other_head", 1},
	} {
		t.Run(tc.reply, func(t *testing.T) {
			f := testPR(t)
			j, err := approval.OpenJournal(filepath.Join(t.TempDir(), "state"), f.h.now(), "")
			requireOK(t, err)
			defer j.Close()
			p, err := j.Add(f.request, approval.PeerLabel{}, f.h.now())
			requireOK(t, err)
			r, err := f.h.Resolve(t.Context(), p)
			requireOK(t, err)
			if len(r.Facts) != 1 || r.Facts["Diffstat at review (display only)"] != "2 commits · 1 files · +7 / −3 lines" {
				t.Fatal("comparison contents escaped the counts-only projection")
			}
			frozen, err := r.Freeze(p, "")
			requireOK(t, err)
			requireOK(t, j.ApproveAll([]approval.Frozen{frozen}, []byte("fixture-credential"), nil, f.h.now()))
			v, err := j.StartAsserted(p.ID, f.h.now())
			requireOK(t, err)
			f.reply, f.readOnly = tc.reply, false
			switch tc.reply {
			case "moved":
				f.head = prBase
			case "existing", "wrong base":
				receipt := f.receipt()
				receipt.Title = "A different title is fine for an existing matching PR"
				if tc.reply == "wrong base" {
					receipt.Base.Ref = "other"
				}
				f.open = []prReceipt{receipt}
			}
			token := secret("fixture-write")
			defer token.Clear()
			requireOK(t, f.h.Run(t.Context(), j, v, token))
			requireOK(t, f.h.Reconcile(t.Context(), j, v.ID)) // never writes, even for unknown outcomes
			v, _, err = j.Get(v.ID, f.h.now())
			requireOK(t, err)
			var result approval.Result
			if v.Outcome != nil {
				result = *v.Outcome
			}
			if v.Status != tc.state || f.writes != tc.writes || result.ConfirmedBy != tc.by || result.Error != tc.code {
				t.Fatalf("got %s, %+v and %d writes", v.Status, result, f.writes)
			}
			if v.Status == "executed" && (result.Native != "github:pr:acme/project#23" || approval.GitHubPRURL(result.Native, frozen.Origin) != "https://github.com/acme/project/pull/23") {
				t.Fatalf("unexpected PR receipt: %+v", result)
			}
			if tc.reply == "server error" {
				// The failed reply might have followed a successful creation. Once visible, only a read can settle it.
				f.open = []prReceipt{f.receipt()}
				requireOK(t, f.h.Reconcile(t.Context(), j, v.ID))
				v, _, err = j.Get(v.ID, f.h.now())
				requireOK(t, err)
				if v.Status != "executed" || v.Outcome == nil || v.Outcome.ConfirmedBy != "read_back" || f.writes != 1 {
					t.Fatalf("5xx recovery was not read-only: %s, %+v, %d writes", v.Status, v.Outcome, f.writes)
				}
			}
		})
	}
}
