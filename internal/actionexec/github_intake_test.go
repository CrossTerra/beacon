package actionexec

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func labelFixture(t *testing.T, do tripFunc, repos ...string) (*MergeLabeler, *time.Time) {
	t.Helper()
	at := time.Unix(1_800_000_000, 0)
	dir := filepath.Join(t.TempDir(), "journal")
	j, err := approval.OpenJournal(dir, at, "")
	requireOK(t, err)
	t.Cleanup(func() { requireOK(t, j.Close()) })
	p := labelProviders(t, dir, func() time.Time { return at }, do, repos...)
	return p.NewMergeLabeler(j, j.OpenMergeLabels()), &at
}

func labelProviders(t *testing.T, dir string, now func() time.Time, do tripFunc, repos ...string) *Providers {
	t.Helper()
	p, err := New(Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 123, IntakeRepositories: repos}}, dir,
		now, func([]string) http.RoundTripper { return do })
	requireOK(t, err)
	p.github.read = func() (keychain.Secret, error) { return secret("fixture-read"), nil }
	p.github.write = func([]byte) (keychain.Secret, error) {
		t.Error("label worker accessed write credential")
		return keychain.Secret{}, nil
	}
	return p
}

func labelParams(repo string, number int64) approval.Object {
	return approval.Object{"repo": repo, "base": "main", "number": number, "head": fixtureHead, "method": "squash"}
}

func addLabelProposal(t *testing.T, w *MergeLabeler, repo string, number int64) approval.Proposal {
	t.Helper()
	p, err := w.journal.Add(approval.Request{Type: approval.Merge, Agent: "fixture", Reason: "fixture", Params: labelParams(repo, number)}, approval.PeerLabel{}, w.h.now())
	requireOK(t, err)
	return p
}

func labelPull(number int64, repo, base, head, title, author string) map[string]any {
	return map[string]any{"number": number, "title": title, "user": map[string]string{"login": author},
		"head": map[string]string{"sha": head}, "base": map[string]any{"ref": base, "repo": map[string]string{"full_name": repo}}}
}

func TestMergeLabelPinsCleansAndKeepsLateLabels(t *testing.T) {
	const repo = "CrossTerra/signal"
	var calls int
	var decide func()
	w, _ := labelFixture(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "Bearer fixture-read" ||
			req.URL.String() != fmt.Sprintf("%s%s/pulls/%d", githubHost, fixtureRepo, calls) {
			t.Errorf("unexpected label request %s %s", req.Method, req.URL)
		}
		if d, ok := req.Context().Deadline(); !ok || time.Until(d) > 10*time.Second {
			t.Error("missing request deadline")
		}
		number, name, base, head := int64(calls), "crossterra/signal", "main", fixtureHead
		switch calls {
		case 1:
			decide()
		case 2:
			head = strings.Repeat("b", 40)
		case 3:
			name = "different/repo"
		case 4:
			base = "other"
		case 5:
			number++
		}
		return jsonReply(http.StatusOK, labelPull(number, name, base, head,
			"Beacon approved\u202e\x01 "+strings.Repeat("ü", 10_000)+"\nnot this line", "bad--\u202elogin")), nil
	}, "crossterra/signal")
	var ids []string
	for i := int64(1); i <= 5; i++ {
		ids = append(ids, addLabelProposal(t, w, repo, i).ID)
	}
	unlisted := addLabelProposal(t, w, "other/repo", 6)
	decide = func() { requireOK(t, w.journal.Decline(ids[0], "", w.h.now())) }
	w.batch(t.Context())
	data := w.journal.OpenMergeLabels().Snapshot().Entries
	if calls != 5 || data[unlisted.ID].State != approval.MergeLabelUnlisted {
		t.Fatalf("allowlist not honored: %d calls", calls)
	}
	l := data[ids[0]]
	if l.State != approval.MergeLabelReady || l.Author != "" || !strings.HasPrefix(l.Title, "Beacon approved ü") ||
		utf8.RuneCountInString(l.Title) > approval.MergeTitleLimit+1 || strings.ContainsAny(l.Title, "\u202e\n\x01") {
		t.Fatalf("late or unsafe label: %+v", l)
	}
	for _, id := range ids[1:] {
		if l := data[id]; l.State != approval.MergeLabelMoved || l.Title != "" || l.Author != "" {
			t.Fatalf("mismatched pin exposed a label: %+v", l)
		}
	}
}

func TestExistingMergeReadsRetireOnlyMatchingPendingProposals(t *testing.T) {
	for _, useLabel := range []bool{false, true} {
		for _, merged := range []bool{false, true} {
			t.Run(fmt.Sprintf("label=%t/merged=%t", useLabel, merged), func(t *testing.T) {
				const repo = "fixture/project"
				const path = "/repos/" + repo + "/pulls/1"
				var pulls int
				w, at := labelFixture(t, func(req *http.Request) (*http.Response, error) {
					if req.URL.Path == "/user" && !useLabel {
						return jsonReply(200, githubUser{ID: 123, Type: "User"}), nil
					}
					if req.URL.Path != path || req.Method != "GET" {
						t.Fatalf("unexpected GitHub read: %s %s", req.Method, req.URL)
					}
					pulls++
					p := labelPull(1, "Fixture/Project", "other-base", strings.Repeat("d", 40), "Fixture closed PR", "fixture")
					p["state"], p["merged"] = "closed", merged
					p["base"].(map[string]any)["repo"] = map[string]any{"id": 456, "full_name": "Fixture/Project"}
					return jsonReply(200, p), nil
				}, repo)
				w.h.mergeJournal = w.journal
				p := addLabelProposal(t, w, repo, 1)
				other := addLabelProposal(t, w, "different/project", 1)
				if useLabel {
					w.batch(t.Context())
				} else {
					_, err := w.h.Resolve(t.Context(), p)
					var r approval.Refusal
					if !errors.As(err, &r) || merged && r.Code != "already_merged" || !merged && r.Code != "not_open" {
						t.Fatalf("unexpected preflight result: %v", err)
					}
				}
				want := approval.MergeClosed
				if merged {
					want = approval.MergeMergedOtherwise
				}
				v, _, err := w.journal.Get(p.ID, *at)
				requireOK(t, err)
				unrelated, _, err := w.journal.Get(other.ID, *at)
				requireOK(t, err)
				if v.Status != want || v.Version != p.Version+1 || v.Frozen != nil || v.Outcome != nil || unrelated.Status != "pending" || pulls != 1 {
					t.Fatalf("unexpected proposal state %s/v%d, other=%s, pulls=%d", v.Status, v.Version, unrelated.Status, pulls)
				}
			})
		}
	}
}

func TestMergeLabelRollingReadAndVaultBudgets(t *testing.T) {
	for _, failVault := range []bool{true, false} {
		t.Run(fmt.Sprint(failVault), func(t *testing.T) {
			const repo = "CrossTerra/signal"
			var opens, reads int
			w, at := labelFixture(t, func(req *http.Request) (*http.Response, error) {
				reads++
				if req.Method != "GET" || !strings.HasPrefix(req.URL.Path, fixtureRepo+"/pulls/") {
					t.Error("wrong URL")
				}
				return nil, errors.New("fixture failure")
			})
			w.h.read = func() (keychain.Secret, error) {
				opens++
				if failVault {
					return keychain.Secret{}, errors.New("private vault error")
				}
				return secret("fixture-read"), nil
			}
			for i := range 50 {
				addLabelProposal(t, w, repo, int64(i+1))
				if failVault {
					w.batch(t.Context())
					*at = at.Add(time.Minute)
				}
			}
			if !failVault {
				for range 50 {
					w.batch(t.Context())
					*at = at.Add(time.Minute)
				}
			}
			if failVault && (opens != 12 || reads != 0) || !failVault && (opens > 12 || reads != 30) {
				t.Fatalf("unexpected hourly usage: %d vaults, %d reads", opens, reads)
			}
			for _, b := range []*budget{w.h.preflight, w.h.final, w.h.recovery} {
				if len(b.reads) != 0 {
					t.Fatal("worker spent another budget")
				}
			}
			*at = at.Add(time.Hour)
			oldOpens := opens
			w.batch(t.Context())
			if opens != oldOpens+1 {
				t.Fatal("rolling window did not clear")
			}
		})
	}
}

func TestMergeLabelRetriesThenStops(t *testing.T) {
	var calls int
	w, at := labelFixture(t, func(*http.Request) (*http.Response, error) {
		calls++
		res := jsonReply(http.StatusMovedPermanently, "private body")
		res.Header.Set("Location", githubHost+"/repos/other/repo/pulls/812")
		return res, nil
	})
	p := addLabelProposal(t, w, "CrossTerra/signal", 812)
	for i, delay := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 0} {
		w.batch(t.Context())
		got := w.journal.OpenMergeLabels().Snapshot().Entries[p.ID]
		if got.Attempts != i+1 || calls != i+1 || got.State != approval.MergeLabelFailed || got.Failure != approval.MergeLabelRead {
			t.Fatalf("attempt %d: %+v (%d calls)", i+1, got, calls)
		}
		if delay == 0 {
			if !got.NextAttempt.IsZero() {
				t.Fatal("retrying after final attempt")
			}
			break
		}
		if !got.NextAttempt.Equal(at.Add(delay)) {
			t.Fatalf("wrong retry delay: %v", got.NextAttempt.Sub(*at))
		}
		*at = at.Add(delay - time.Second)
		w.batch(t.Context())
		if calls != i+1 {
			t.Fatal("retried early")
		}
		*at = at.Add(time.Second)
	}
	*at = at.Add(2 * time.Hour)
	w.batch(t.Context())
	if calls != 4 {
		t.Fatal("read after final attempt")
	}
}

func TestMergeLabelQuotaPauseSurvivesRestart(t *testing.T) {
	const repo = "CrossTerra/signal"
	for _, cause := range []string{"low", "429", "retry-after", "secondary"} {
		t.Run(cause, func(t *testing.T) {
			var calls int
			w, at := labelFixture(t, func(*http.Request) (*http.Response, error) {
				calls++
				if calls != 1 {
					return jsonReply(http.StatusOK, labelPull(int64(calls-1), repo, "main", fixtureHead, "The title", "dependabot[bot]")), nil
				}
				res := jsonReply(http.StatusForbidden, map[string]string{"message": "You have exceeded a secondary rate limit"})
				switch cause {
				case "low":
					res = jsonReply(http.StatusForbidden, nil)
					res.Header.Set("X-RateLimit-Remaining", "119")
				case "429":
					res = jsonReply(http.StatusTooManyRequests, nil)
				case "retry-after":
					res = jsonReply(http.StatusForbidden, nil)
					res.Header.Set("Retry-After", "13")
				}
				return res, nil
			})
			a := addLabelProposal(t, w, repo, 1)
			b := addLabelProposal(t, w, repo, 2)
			w.batch(t.Context())
			requireOK(t, w.journal.Close())
			j, err := approval.OpenJournal(w.h.dir, *at, "")
			requireOK(t, err)
			defer j.Close()
			w = (&Providers{github: w.h}).NewMergeLabeler(j, j.OpenMergeLabels())
			for _, id := range []string{a.ID, b.ID} {
				if l := w.data.Entries[id]; l.State != approval.MergeLabelPaused || !l.NextAttempt.Equal(at.Add(time.Hour)) || l.Attempts != 0 {
					t.Fatalf("not paused: %+v", l)
				}
			}
			*at = at.Add(time.Hour - time.Second)
			w.batch(t.Context())
			if calls != 1 || len(w.data.VaultOpens) != 1 {
				t.Fatal("paused batch did I/O")
			}
			*at = at.Add(time.Second)
			w.batch(t.Context())
			if calls != 3 || w.journal.OpenMergeLabels().Snapshot().Entries[b.ID].Author != "dependabot[bot]" {
				t.Fatal("did not resume labelling")
			}
		})
	}
}

func TestMergeLabelClearsTokenOnFailurePanicAndPreemption(t *testing.T) {
	for _, mode := range []string{"error", "panic", "preempt"} {
		t.Run(mode, func(t *testing.T) {
			const repo = "CrossTerra/signal"
			var calls, opens int
			var preflight *budget
			var leave func()
			w, _ := labelFixture(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					return jsonReply(http.StatusOK, labelPull(1, repo, "main", fixtureHead, "Echo fixture-read", "fixture-read")), nil
				}
				switch mode {
				case "panic":
					panic("do not log sensitive provider data")
				case "preempt":
					var err error
					leave, err = preflight.enter()
					requireOK(t, err)
					if !errors.Is(req.Context().Err(), context.Canceled) {
						t.Error("review did not cancel the in-flight read")
					}
				}
				return nil, errors.New("private error body")
			})
			preflight = w.h.preflight
			key := secret("fixture-read")
			w.h.read = func() (keychain.Secret, error) { opens++; return key, nil }
			first := addLabelProposal(t, w, repo, 1)
			second := addLabelProposal(t, w, repo, 2)
			hold, err := preflight.enter()
			requireOK(t, err)
			w.batch(t.Context())
			hold()
			if opens != 0 {
				t.Fatal("worker opened the vault with a preflight slot held")
			}
			w.batch(t.Context())
			if leave != nil {
				leave()
			}
			if opens != 1 || calls != 2 || !key.Same(secret(strings.Repeat("\x00", len("fixture-read")))) {
				t.Fatal("did not clear the batch token")
			}
			if l := w.journal.OpenMergeLabels().Snapshot().Entries[first.ID]; l.Title != "Echo [redacted]" || l.Author != "" {
				t.Fatalf("token echo reached the sidecar: %+v", l)
			}
			if l := w.journal.OpenMergeLabels().Snapshot().Entries[second.ID]; mode == "preempt" && l.Attempts != 0 || mode != "preempt" && l.Failure != approval.MergeLabelRead {
				t.Fatalf("wrong attempt accounting: %+v", l)
			}
		})
	}
}
