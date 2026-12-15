// Package prgates evaluates the playbook's GitHub pull request gates. It has no
// credentials, write operation, or approval authority.
package prgates

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	GraphQLPath = "/graphql"
	pageSize    = 100
	pageLimit   = 10
	maxBody     = 4 << 20
)

// Read uses the caller's bound GitHub client, with its egress and quota checks.
// Evaluate selects all paths and bodies. POST is used only for a fixed GraphQL query.
type Read func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error)

// CheckFallback supplies alternate CI and Bugbot evidence. EvaluateObserved
// calls it only when Read explicitly signals ErrCheckRunsUnreadable on page one.
// The count is the number of observed CI checks when the CI gate passes.
type CheckFallback func(context.Context, Gate) (ci, bugbot Gate, checks int)

type Target struct {
	Repo         string
	Number       int64
	ExpectedHead string // optional for a status read; approval callers must supply their pin
	ExpectedBase string // optional; the branch name, not its current commit
	// Optional GraphQL node IDs the repository and pull request must have, as a review loop
	// bound them at freeze. Empty checks nothing, as before.
	RepoNode, PullNode string
}

var sha = regexp.MustCompile(`^[0-9a-f]{40}$`)

func (t Target) Valid() bool {
	return approval.MergeRepository(t.Repo) && t.Number > 0 && t.Number <= 1<<31-1 &&
		(t.ExpectedHead == "" || sha.MatchString(t.ExpectedHead))
}

type State string

const (
	Pass    State = "pass"
	Pending State = "pending"
	Fail    State = "fail"
)

type Gate struct {
	State  State  `json:"state"`
	Reason string `json:"reason"`
}

type Result struct {
	HeadSHA string `json:"head_sha,omitempty"`
	Verdict string `json:"verdict"`
	Gates   Gates  `json:"gates"`
	// The fields below are what the same reads showed beside the gates. The gates themselves
	// are unchanged; only review loops read these, and they are never serialized.
	Bugbot BugbotRuns `json:"-"`
	// Failing lists the CI check runs (other than Bugbot's) and commit statuses that made the
	// CI gate fail, as the gate classified them.
	Failing []FailingCheck `json:"-"`
	// BaseTipMoved reports that the base branch's tip, and not its name, changed between the
	// first and final reads or between thread pages.
	BaseTipMoved bool `json:"-"`
	// Changed is "pull_request" when a page named another repository or pull request (against
	// the target's node IDs or the first page), and "base_ref" when one named another base ref.
	// Either is definite, whatever else the read saw.
	Changed string `json:"-"`
}

// BugbotRuns is what Bugbot's own runs showed on the head.
type BugbotRuns struct {
	NotRun  bool // the gate failed only because runs completed skipped or neutral, none pending
	Pending bool // a run is still pending
}

// FailingCheck is one failing check run or commit status, with GitHub's URL for it.
type FailingCheck struct{ Name, Conclusion, URL string }

type Gates struct {
	Head          Gate `json:"head"`
	CI            Gate `json:"ci"`
	Reviews       Gate `json:"reviews"`
	BugbotCheck   Gate `json:"bugbot_check"`
	BugbotThreads Gate `json:"bugbot_threads"`
	MergeState    Gate `json:"merge_state"`
}

func (g Gates) list() [6]Gate {
	return [6]Gate{g.Head, g.CI, g.Reviews, g.BugbotCheck, g.BugbotThreads, g.MergeState}
}

func (r Result) finish() Result {
	r.Verdict = "ready"
	for _, g := range r.Gates.list() {
		switch g.State {
		case Pass:
		case Pending:
			r.Verdict = "waiting"
		default:
			r.Verdict = "blocked"
			return r
		}
	}
	return r
}

// ForMergeWait relaxes only the waiting path. Neither possibly unfinished
// checks nor the independent thread grace can turn this result into ready.
func (r Result) ForMergeWait(threadGrace bool) Result {
	g := &r.Gates
	if threadGrace && g.BugbotThreads.Reason == "bugbot_thread_unresolved" {
		g.BugbotThreads.State = Pending
	}
	if (g.CI.State == Pending || g.BugbotCheck.State == Pending) &&
		(g.MergeState.Reason == "unstable" || g.MergeState.Reason == "blocked") &&
		g.Head.State == Pass && g.CI.State != Fail && g.Reviews.State != Fail &&
		g.BugbotCheck.State != Fail && g.BugbotThreads.State != Fail {
		g.MergeState.State = Pending
	}
	return r.finish()
}

// WithBugbotCheck replaces the Bugbot check gate with evidence read separately
// and recomputes the verdict.
func (r Result) WithBugbotCheck(g Gate) Result {
	r.Gates.BugbotCheck, r.Bugbot = g, BugbotRuns{}
	return r.finish()
}

func (r Result) Unavailable() bool {
	for _, g := range r.Gates.list() {
		if strings.HasSuffix(g.Reason, "_unavailable") {
			return true
		}
	}
	return false
}

func (r Result) Reasons() approval.MergeGates {
	g := r.Gates
	return approval.MergeGates{g.Head.Reason, g.CI.Reason, g.Reviews.Reason, g.BugbotCheck.Reason, g.BugbotThreads.Reason, g.MergeState.Reason}
}

// Evaluate returns evidence for a single, rechecked head. It is a snapshot: CI,
// reviews and threads can change after their read even while the SHA stays fixed.
func Evaluate(ctx context.Context, read Read, t Target) Result {
	return EvaluateObserved(ctx, read, t, nil, nil)
}

// EvaluateObserved optionally uses a check fallback and reports terminal PR
// observations after validating repository and pull request identity.
func EvaluateObserved(ctx context.Context, read Read, t Target, fallback CheckFallback, observeClosed func(string)) Result {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	notRead := Gate{Pending, "not_evaluated"}
	r := Result{Gates: Gates{notRead, notRead, notRead, notRead, notRead, notRead}}
	if !t.Valid() {
		r.Gates.Head = Gate{Fail, "invalid_target"}
		return r.finish()
	}
	p, got := pull(ctx, read, t, nil, true, observeClosed)
	switch got {
	case pullChanged:
		r.Gates.Head, r.Changed = Gate{Fail, "pull_request_changed"}, "pull_request"
		return r.finish()
	case pullUnavailable:
		r.Gates.Head = Gate{Fail, "pull_request_unavailable"}
		return r.finish()
	}
	r.HeadSHA = p.Head
	if t.ExpectedHead != "" && t.ExpectedHead != p.Head {
		r.Gates.Head = Gate{Fail, "head_moved"}
		return r.finish()
	}
	r.Gates.Head = Gate{Pass, "head_verified"}
	if t.ExpectedBase != "" && t.ExpectedBase != p.BaseRef {
		r.Gates.MergeState, r.Changed = Gate{Fail, "base_changed"}, "base_ref"
		return r.finish()
	}
	r.Gates.MergeState = p.mergeGate()
	var change pageChange
	r.Gates.BugbotThreads, change = threadsGate(ctx, read, t, p, observeClosed)
	switch change {
	case pagePullChanged:
		r.Changed = "pull_request"
	case pageBaseRefChanged:
		r.Changed = "base_ref"
	case pageTipMoved:
		r.BaseTipMoved = true
	}
	if r.Gates.BugbotThreads.Reason == "head_moved" {
		r.Gates.Head = Gate{Fail, "head_moved"}
		return r.finish()
	}
	repoPath := "/repos/" + t.Repo
	reviewHead := ""
	if fallback != nil {
		reviewHead = p.Head
	}
	var bugbotReview Gate
	r.Gates.Reviews, bugbotReview = reviewsGate(ctx, read, repoPath+"/pulls/"+strconv.FormatInt(t.Number, 10)+"/reviews", reviewHead)
	// The first pinned snapshot can already prove an objection, even if an
	// auxiliary read or the final recheck is unavailable. It cannot prove ready.
	if p.Decision == `"CHANGES_REQUESTED"` {
		r.Gates.Reviews = Gate{Fail, "changes_requested"}
	}
	commitPath := repoPath + "/commits/" + p.Head
	r.Gates.CI, r.Gates.BugbotCheck, r.Bugbot, r.Failing = checksGate(ctx, read, commitPath, p.Head, fallback, bugbotReview)

	// Recheck the binding and GitHub's current merge and review verdicts after the other reads.
	fresh, got := pull(ctx, read, t, nil, false, observeClosed)
	switch {
	case got == pullChanged:
		r.Gates.Head, r.Changed = Gate{Fail, "pull_request_changed"}, "pull_request"
	case got != pullOK || ctx.Err() != nil:
		r.Gates.Head = Gate{Fail, "pull_request_recheck_unavailable"}
	case fresh.ID != p.ID || fresh.RepoID != p.RepoID:
		r.Gates.Head, r.Changed = Gate{Fail, "pull_request_changed"}, "pull_request"
	case fresh.Head != p.Head:
		r.Gates.Head = Gate{Fail, "head_moved"}
	case fresh.BaseRef != p.BaseRef:
		r.Gates.MergeState, r.Changed = Gate{Fail, "base_changed"}, "base_ref"
	case fresh.Base != p.Base:
		r.Gates.MergeState, r.BaseTipMoved = Gate{Fail, "base_changed"}, true
	default:
		r.Gates.MergeState = fresh.mergeGate()
		if fresh.Decision == `"CHANGES_REQUESTED"` {
			r.Gates.Reviews = Gate{Fail, "changes_requested"}
		}
	}
	return r.finish()
}

func decode(status int, b []byte, out any) bool {
	if status != http.StatusOK || len(b) > maxBody {
		return false
	}
	// ParseObject rejects duplicate keys, invalid Unicode and excessive nesting,
	// including inside fields we do not retain. Reviews have an array at the root.
	strict := b
	if _, ok := out.(*[]review); ok {
		strict = append(append([]byte(`{"reviews":`), b...), '}')
	}
	o, err := approval.ParseObject(strict)
	return err == nil && uniqueFoldedKeys(o) && json.Unmarshal(b, out) == nil
}

// encoding/json also accepts case-folded keys for struct fields. Refuse aliases
// that could overwrite a conflicting exact-key value, including nested fields.
func uniqueFoldedKeys(v any) bool {
	switch x := v.(type) {
	case approval.Object:
		keys := make(map[string]bool, len(x))
		for key, child := range x {
			key = strings.Map(func(r rune) rune {
				for next := unicode.SimpleFold(r); next > r; next = unicode.SimpleFold(r) {
					r = next
				}
				return unicode.SimpleFold(r) // the smallest rune in the fold orbit
			}, key)
			if keys[key] || !uniqueFoldedKeys(child) {
				return false
			}
			keys[key] = true
		}
	case []any:
		for _, child := range x {
			if !uniqueFoldedKeys(child) {
				return false
			}
		}
	}
	return true
}

func restPages(ctx context.Context, read Read, path string, filterAll bool, use func(int, []byte) (bool, bool)) bool {
	for page := 1; page <= pageLimit && ctx.Err() == nil; page++ {
		q := url.Values{"page": {strconv.Itoa(page)}, "per_page": {strconv.Itoa(pageSize)}}
		if filterAll {
			q.Set("filter", "all")
		}
		status, headers, b, err := read(ctx, http.MethodGet, path, q, nil)
		if err != nil || status != http.StatusOK || len(b) > maxBody {
			return false
		}
		more, ok := use(page, b)
		if !ok {
			return false
		}
		if !more && !strings.Contains(strings.Join(headers.Values("Link"), ","), `rel="next"`) {
			return true
		}
	}
	return false
}

type review struct {
	ID          int64
	State, Body string
	Commit      string `json:"commit_id"`
	User        struct {
		ID          int64
		Login, Type string
	}
}

func reviewsGate(ctx context.Context, read Read, path, head string) (Gate, Gate) {
	latest := map[int64]string{}
	bots := map[string]review{}
	seen := map[int64]bool{}
	ok := restPages(ctx, read, path, false, func(page int, b []byte) (bool, bool) {
		var rows []review
		if !decode(http.StatusOK, b, &rows) || rows == nil || len(rows) > pageSize {
			return false, false
		}
		// GitHub returns reviews chronologically. A comment-only review doesn't dismiss an objection.
		for _, row := range rows {
			if row.ID <= 0 || seen[row.ID] {
				return false, false
			}
			seen[row.ID] = true
			if head != "" && row.Commit == head && row.State != "PENDING" && row.User.ID > 0 && row.User.Type == "Bot" {
				login := strings.ToLower(row.User.Login)
				if login == "cursor[bot]" || login == "cursor-bugbot[bot]" {
					bots[login] = row // REST returns historical reviews in submission order
				}
			}
			switch row.State {
			case "COMMENTED", "PENDING":
			case "APPROVED", "DISMISSED", "CHANGES_REQUESTED":
				if row.User.ID <= 0 {
					return false, false
				}
				latest[row.User.ID] = row.State
			default:
				return false, false
			}
		}
		// A full page can be the last one. Probe if there is room; at the cap
		// require GitHub to have no next link, without requesting an 11th page.
		return len(rows) == pageSize && page < pageLimit, true
	})
	if !ok {
		return Gate{Fail, "reviews_unavailable"}, bugbotUnreadable()
	}
	bugbot := bugbotReviewGate(bots)
	for _, state := range latest {
		if state == "CHANGES_REQUESTED" {
			return Gate{Fail, "changes_requested"}, bugbot
		}
	}
	return Gate{Pass, "no_changes_requested"}, bugbot
}
