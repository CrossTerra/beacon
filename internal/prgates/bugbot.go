package prgates

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

const bugbotRollupQuery = `query BeaconBugbotRollup($owner: String!, $repo: String!, $head: GitObjectID!, $after: String) {
  repository(owner: $owner, name: $repo) {
    nameWithOwner
    object(oid: $head) {
      ... on Commit {
        oid
        statusCheckRollup {
          contexts(first: 100, after: $after) {
            totalCount pageInfo { hasNextPage endCursor }
            nodes {
              __typename
			  ... on CheckRun { id name status conclusion checkSuite { app { id slug } commit { oid } } }
            }
          }
        }
      }
    }
  }
}`

func bugbotUnreadable() Gate { return Gate{Fail, approval.BugbotResultNotReadable} }

// ErrBugbotRollupForbidden is supplied by the caller after verifying a definite
// HTTP permission refusal, not a rate limit or other ambiguous 403.
var ErrBugbotRollupForbidden = errors.New("rollup permission refused")

type RollupRead uint8

const (
	RollupIncomplete RollupRead = iota
	RollupAbsent
	RollupForbidden
	RollupComplete
	// RollupNodesRefused is a complete, consistent page set for the pinned
	// commit whose only problem is check-run nodes that are null or refused with
	// only FORBIDDEN errors (and NOT_FOUND alongside them), as for a token
	// without Checks access, and whose visible Bugbot runs, if any, all passed.
	RollupNodesRefused
	// RollupUnrecognised is an HTTP 200 reply that is not a GraphQL response.
	RollupUnrecognised
)

// Code names the classification with a fixed local diagnostic token.
func (r RollupRead) Code() string {
	switch r {
	case RollupAbsent:
		return "absent"
	case RollupForbidden:
		return "forbidden"
	case RollupComplete:
		return "complete"
	case RollupNodesRefused:
		return "nodes_refused"
	case RollupUnrecognised:
		return "unrecognised_reply"
	}
	return "incomplete"
}

// BugbotRollup reads the full bounded connection. Fall back to a review only
// for an absent or refused rollup, never a partial or inconsistent result.
// explicit additionally reports that an absent or refused rollup was shown by a
// complete reply, an explicit null or a recognised permission refusal. It is
// informational: since the DEC-90 amendment it no longer decides deferral.
func BugbotRollup(ctx context.Context, read Read, repo, head string) (_ Gate, _ RollupRead, explicit bool) {
	gate, rollup, explicit, _ := BugbotRollupObserved(ctx, read, repo, head)
	return gate, rollup, explicit
}

// BugbotRollupObserved is BugbotRollup that also reports what Bugbot's runs showed on a
// complete read (see Result.Bugbot).
func BugbotRollupObserved(ctx context.Context, read Read, repo, head string) (_ Gate, _ RollupRead, explicit bool, _ BugbotRuns) {
	owner, name, _ := strings.Cut(repo, "/")
	var runs []checkRun
	seen := map[string]bool{}
	cursors := map[string]bool{}
	count := pageCount{total: -1}
	var cursor *string
	var withheld bool
	for i := 0; i < pageLimit && ctx.Err() == nil; i++ {
		status, _, raw, err := read(ctx, http.MethodPost, GraphQLPath, nil, map[string]any{
			"query": bugbotRollupQuery, "variables": map[string]any{"owner": owner, "repo": name, "head": head, "after": cursor},
		})
		if i == 0 && ctx.Err() == nil && errors.Is(err, ErrBugbotRollupForbidden) {
			return bugbotUnreadable(), RollupForbidden, true, BugbotRuns{}
		}
		if err != nil || ctx.Err() != nil {
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		if i == 0 && (status == http.StatusForbidden || status == http.StatusNotFound) {
			return bugbotUnreadable(), RollupAbsent, false, BugbotRuns{} // not a recognised permission refusal
		}
		var response struct {
			Errors json.RawMessage
			Data   struct {
				Repository struct {
					Name   string `json:"nameWithOwner"`
					Object *struct {
						OID               string
						StatusCheckRollup *struct {
							Contexts *struct {
								TotalCount *int
								PageInfo   struct {
									HasNextPage *bool
									EndCursor   *string
								}
								Nodes []*struct {
									Type                         string `json:"__typename"`
									ID, Name, Status, Conclusion string
									CheckSuite                   *struct {
										App    *struct{ ID, Slug string }
										Commit struct{ OID string }
									}
								}
							}
						}
					}
				}
			}
		}
		if !decode(status, raw, &response) {
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		if !graphQLEnvelope(raw) {
			if i == 0 {
				return bugbotUnreadable(), RollupUnrecognised, false, BugbotRuns{}
			}
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		repository := response.Data.Repository
		commit := repository.Object
		if commit == nil || commit.StatusCheckRollup == nil {
			// GraphQL permission errors may null the entire selected object or
			// just the rollup. No partially readable connection is accepted.
			if i == 0 && (repository.Name == "" || strings.EqualFold(repository.Name, repo)) && (commit == nil || commit.OID == head) {
				strict := nulledRollup(raw, repo, head)
				return bugbotUnreadable(), absentRollup(response.Errors), strict == RollupAbsent || strict == RollupForbidden, BugbotRuns{}
			}
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		if !strings.EqualFold(repository.Name, repo) || commit.OID != head {
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		if response.Errors != nil {
			// Only a permission refusal is classified; a rate limit or any other
			// error stays incomplete. The rest of the page is still checked.
			if absentRollup(response.Errors) != RollupForbidden {
				return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
			}
			withheld = true
		}
		page := commit.StatusCheckRollup.Contexts
		if page == nil || page.Nodes == nil || page.PageInfo.HasNextPage == nil || !count.add(page.TotalCount, len(page.Nodes)) ||
			*page.PageInfo.HasNextPage != (count.read < count.total) {
			return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
		}
		for _, row := range page.Nodes {
			if row == nil {
				withheld = true // a node GitHub withheld
				continue
			}
			if row.Type == "StatusContext" {
				continue // a commit status cannot establish the app's conclusion
			}
			if row.Type != "CheckRun" || row.Name == "" {
				return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
			}
			if row.Name != BugbotCheckName {
				continue
			}
			if row.CheckSuite == nil || row.CheckSuite.App == nil || row.CheckSuite.App.Slug == "" || row.CheckSuite.Commit.OID != head {
				return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
			}
			app := row.CheckSuite.App
			if app.Slug != "cursor" && app.Slug != "cursor-bugbot" {
				continue
			}
			r := checkRun{Name: row.Name, Status: strings.ToLower(row.Status), Conclusion: strings.ToLower(row.Conclusion)}
			if !opaque(row.ID) || seen[row.ID] || !opaque(app.ID) || r.state() == "" {
				return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
			}
			seen[row.ID] = true
			r.App.Slug = app.Slug
			runs = append(runs, r)
		}
		if !*page.PageInfo.HasNextPage {
			// GraphQL node IDs are opaque. If GitHub reports multiple runs,
			// don't infer chronology from them or ignore a non-passing run.
			gate := bugbotCheckGate(slices.Values(runs))
			switch {
			case withheld && (gate.State == Pending && gate.Reason != "bugbot_check_missing" || gate.State == Fail):
				// A visible pending or failed Bugbot run decides, whatever is withheld.
				return gate, RollupComplete, false, BugbotRuns{Pending: true} // a withheld node could be a pending run
			case withheld:
				return bugbotUnreadable(), RollupNodesRefused, false, BugbotRuns{}
			case len(runs) == 0:
				return bugbotUnreadable(), RollupAbsent, true, BugbotRuns{}
			}
			return gate, RollupComplete, false, observeBugbot(slices.Values(runs), gate)
		}
		cursor = page.PageInfo.EndCursor
		if cursor == nil || !opaque(*cursor) || cursors[*cursor] {
			break
		}
		cursors[*cursor] = true
	}
	return bugbotUnreadable(), RollupIncomplete, false, BugbotRuns{}
}

// graphQLEnvelope reports whether a reply has GraphQL's top level: data or
// errors, and no member other than data, errors and extensions.
func graphQLEnvelope(raw []byte) bool {
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || top == nil {
		return false
	}
	_, data := top["data"]
	_, errs := top["errors"]
	for key := range top {
		if key != "data" && key != "errors" && key != "extensions" {
			return false
		}
	}
	return data || errs
}

// nulledRollup classifies a first reply with no readable rollup. Absence must be
// explicit: a null rollup or commit object, or a null repository or data only
// alongside recognised errors. An omitted or malformed field is incomplete and
// never counts as absence.
func nulledRollup(raw []byte, repo, head string) RollupRead {
	null := func(field json.RawMessage) bool { return bytes.Equal(field, []byte("null")) }
	var reply struct {
		Errors json.RawMessage `json:"errors"`
		Data   json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &reply) != nil {
		return RollupIncomplete
	}
	errs := reply.Errors
	if null(errs) {
		errs = nil
	}
	refused := func() RollupRead {
		if errs == nil {
			return RollupIncomplete
		}
		return absentRollup(errs)
	}
	var data struct {
		Repository json.RawMessage `json:"repository"`
	}
	switch {
	case reply.Data == nil:
		return RollupIncomplete
	case null(reply.Data):
		return refused()
	case json.Unmarshal(reply.Data, &data) != nil || data.Repository == nil:
		return RollupIncomplete
	case null(data.Repository):
		return refused()
	}
	var repository struct {
		Name   *string         `json:"nameWithOwner"`
		Object json.RawMessage `json:"object"`
	}
	if json.Unmarshal(data.Repository, &repository) != nil || repository.Object == nil ||
		repository.Name != nil && !strings.EqualFold(*repository.Name, repo) {
		return RollupIncomplete
	}
	if null(repository.Object) {
		return absentRollup(errs)
	}
	var commit struct {
		OID    string          `json:"oid"`
		Rollup json.RawMessage `json:"statusCheckRollup"`
	}
	if json.Unmarshal(repository.Object, &commit) != nil || commit.OID != head || !null(commit.Rollup) {
		return RollupIncomplete
	}
	return absentRollup(errs)
}

func absentRollup(raw json.RawMessage) RollupRead {
	if raw == nil {
		return RollupAbsent
	}
	var errs []struct{ Type string }
	if json.Unmarshal(raw, &errs) != nil || len(errs) == 0 {
		return RollupIncomplete
	}
	access := RollupAbsent
	for _, e := range errs {
		switch e.Type {
		case "FORBIDDEN":
			access = RollupForbidden
		case "NOT_FOUND":
		default:
			return RollupIncomplete
		}
	}
	return access
}

// GitHub's submitted review carries the exact commit_id and bot identity. Do
// not infer success from a COMMENTED/APPROVED state, a lack of threads, a short
// SHA or an arbitrary mention of Bugbot in review text.
func bugbotReviewGate(latest map[string]review) Gate {
	if len(latest) == 0 {
		return bugbotUnreadable()
	}
	for _, review := range latest {
		marker, rest, _ := strings.Cut(strings.TrimSpace(review.Body), "\n")
		line, _, _ := strings.Cut(strings.TrimSpace(rest), "\n")
		if review.State != "COMMENTED" || strings.TrimSpace(marker) != "<!-- BUGBOT_REVIEW -->" ||
			strings.TrimSpace(line) != "✅ Bugbot reviewed your changes and found no new issues!" {
			return bugbotUnreadable()
		}
	}
	return Gate{Pass, approval.BugbotCheckReview}
}
