package actionexec

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func intakeFixture(t *testing.T, do tripFunc, repos ...string) (*Providers, approval.Request) {
	t.Helper()
	p, err := New(Settings{GitHub: &GitHubSettings{Origin: githubHost, UserID: 123, IntakeRepositories: repos}}, t.TempDir(),
		func() time.Time { return time.Unix(1_800_000_000, 0) }, func([]string) http.RoundTripper { return do })
	requireOK(t, err)
	p.github.read = func() (keychain.Secret, error) { return secret("fixture-read"), nil }
	p.github.write = func([]byte) (keychain.Secret, error) {
		t.Error("intake accessed write credential")
		return keychain.Secret{}, nil
	}
	return p, approval.Request{Type: approval.Merge, Params: approval.Object{
		"repo": "CrossTerra/signal", "base": "main", "number": int64(812), "head": fixtureHead, "method": "squash",
	}}
}

func TestMergeIntakeReadsOnlyNamedAllowlistedPullOnItsOwnBudget(t *testing.T) {
	var calls atomic.Int32
	p, r := intakeFixture(t, func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		if req.Method != http.MethodGet || req.URL.String() != githubHost+fixtureRepo+"/pulls/812" ||
			req.Header.Get("Authorization") != "Bearer fixture-read" {
			t.Errorf("unexpected intake request %s %s", req.Method, req.URL)
		}
		return jsonReply(http.StatusOK, map[string]any{"number": 812, "title": "Verified \u202e title", "user": map[string]string{"login": "author"},
			"base": map[string]any{"repo": map[string]string{"full_name": "CrossTerra/signal"}}, "html_url": "https://ignored.test"}), nil
	}, "crossterra/signal")
	lookup := p.MergeIntake()
	for _, repo := range []string{"Other/repo", "../signal", "https://unconfigured.test/x"} {
		r.Params["repo"] = repo
		if got := lookup(t.Context(), r); got != (approval.MergeDisplay{}) || calls.Load() != 0 {
			t.Fatal("intake read an unconfigured repository")
		}
	}
	r.Params["repo"] = "CrossTerra/signal"
	for used := 1; used <= mergeIntakeHourly; used++ {
		if got := lookup(t.Context(), r); got.Title != "Verified  title" || got.Author != "author" {
			t.Fatalf("wrong provider label: %+v", got)
		}
		if len(p.github.intake.reads.reads) != used || calls.Load() != int32(used) {
			t.Fatal("a fast lookup did not spend exactly one read")
		}
	}
	refused := secret("fixture-refused")
	var readVault bool
	p.github.read = func() (keychain.Secret, error) {
		readVault = true
		return refused, nil
	}
	m, err := pinMerge(r.Params)
	requireOK(t, err)
	if got := p.github.readDisplay(t.Context(), m); got != (approval.MergeDisplay{}) || calls.Load() != mergeIntakeHourly {
		t.Fatal("intake did not enforce its hourly budget")
	}
	if !readVault || !refused.Same(secret(strings.Repeat("\x00", len("fixture-refused")))) {
		t.Fatal("intake did not clear the credential when the budget refused")
	}
	for _, b := range []*budget{p.github.preflight, p.github.final, p.github.recovery} {
		if len(b.reads) != 0 {
			t.Fatal("intake spent another budget")
		}
		leave, err := b.enter()
		requireOK(t, err)
		leave()
	}
}

func TestMergeIntakeDefaultsToAnyPinnedRepository(t *testing.T) {
	for _, tc := range []struct {
		name  string
		repos []string
	}{{"omitted", nil}, {"empty", []string{}}} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			p, r := intakeFixture(t, func(req *http.Request) (*http.Response, error) {
				calls.Add(1)
				if req.Method != http.MethodGet || req.URL.String() != githubHost+"/repos/Other/repo/pulls/812" {
					t.Errorf("unexpected intake request %s %s", req.Method, req.URL)
				}
				return jsonReply(http.StatusOK, map[string]any{"number": 812, "title": "Default title",
					"base": map[string]any{"repo": map[string]string{"full_name": "Other/repo"}}}), nil
			}, tc.repos...)
			lookup := p.MergeIntake()
			if lookup == nil {
				t.Fatal("default intake is disabled")
			}
			r.Params["repo"] = "../repo"
			if got := lookup(t.Context(), r); got != (approval.MergeDisplay{}) || calls.Load() != 0 {
				t.Fatal("intake read an invalid repository")
			}
			r.Params["repo"] = "Other/repo"
			if got := lookup(t.Context(), r); got.Title != "Default title" || calls.Load() != 1 {
				t.Fatalf("no default lookup: %+v", got)
			}
		})
	}
}

func TestMergeIntakeTimeoutAndBusyAreOptional(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	defer close(release)
	p, r := intakeFixture(t, func(*http.Request) (*http.Response, error) {
		t.Error("timed out vault read should not reach the network")
		return nil, context.DeadlineExceeded
	})
	p.github.read = func() (keychain.Secret, error) {
		close(started)
		<-release
		return secret("fixture-read"), nil
	}
	lookup := p.MergeIntake()
	result := make(chan approval.MergeDisplay, 1)
	go func() { result <- lookup(t.Context(), r) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("vault read never started")
	}
	if got := lookup(t.Context(), r); got != (approval.MergeDisplay{}) {
		t.Fatal("busy intake returned a label")
	}
	select {
	case got := <-result:
		if got != (approval.MergeDisplay{}) {
			t.Fatalf("timed-out intake returned %+v", got)
		}
	case <-time.After(2 * mergeIntakeDeadline):
		t.Fatal("intake waited for a blocked vault")
	}
}

func TestMergeIntakeVaultTimeoutDoesNotSpendReadBudget(t *testing.T) {
	var calls int
	p, r := intakeFixture(t, func(*http.Request) (*http.Response, error) {
		calls++
		return jsonReply(http.StatusOK, map[string]any{"number": 812, "title": "Fast lookup",
			"base": map[string]any{"repo": map[string]string{"full_name": "CrossTerra/signal"}}}), nil
	})
	m, err := pinMerge(r.Params)
	requireOK(t, err)
	fastRead := p.github.read
	// Exercise the worker directly so each timed-out vault read has finished before the next attempt.
	for range mergeIntakeHourly + 1 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		p.github.read = func() (keychain.Secret, error) {
			<-ctx.Done()
			return fastRead()
		}
		got := p.github.readDisplay(ctx, m)
		cancel()
		if got != (approval.MergeDisplay{}) {
			t.Fatalf("timed-out lookup returned %+v", got)
		}
	}
	if calls != 0 || len(p.github.intake.reads.reads) != 0 {
		t.Fatal("timed-out vault reads reached GitHub or spent the budget")
	}
	p.github.read = fastRead
	if got := p.github.readDisplay(t.Context(), m); got.Title != "Fast lookup" || calls != 1 || len(p.github.intake.reads.reads) != 1 {
		t.Fatalf("fast lookup after timeouts did not use exactly one read: %+v", got)
	}
}

func TestMergeIntakeIgnoresRedirectAndMismatchedReply(t *testing.T) {
	var calls atomic.Int32
	p, r := intakeFixture(t, func(req *http.Request) (*http.Response, error) {
		if !strings.HasPrefix(req.URL.String(), githubHost+fixtureRepo+"/pulls/") {
			t.Error("followed a redirect")
		}
		if calls.Add(1) == 1 {
			res := jsonReply(http.StatusMovedPermanently, nil)
			res.Header.Set("Location", githubHost+"/repos/other/repo/pulls/812")
			return res, nil
		}
		return jsonReply(http.StatusOK, map[string]any{"number": 813, "title": "Mismatch"}), nil
	})
	for range 2 {
		if got := p.MergeIntake()(t.Context(), r); got != (approval.MergeDisplay{}) {
			t.Fatalf("unexpected label: %+v", got)
		}
	}
	if calls.Load() != 2 {
		t.Fatal("unexpected number of requests")
	}
}

func TestMergeIntakePausesWhenReportedQuotaIsLow(t *testing.T) {
	var calls atomic.Int32
	p, r := intakeFixture(t, func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		res := jsonReply(http.StatusForbidden, nil)
		res.Header.Set("X-RateLimit-Remaining", "2")
		return res, nil
	})
	for range 2 {
		if got := p.MergeIntake()(t.Context(), r); got != (approval.MergeDisplay{}) {
			t.Fatalf("low quota produced a label: %+v", got)
		}
	}
	if calls.Load() != 1 || len(p.github.preflight.reads) != 0 {
		t.Fatal("low quota did not pause intake only")
	}
}
