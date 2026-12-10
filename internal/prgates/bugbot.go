package prgates

import (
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
)

// BugbotRollup reads the full bounded connection. Fall back to a review only
// for an absent or refused rollup, never a partial or inconsistent result.
func BugbotRollup(ctx context.Context, read Read, repo, head string) (Gate, RollupRead) {
	owner, name, _ := strings.Cut(repo, "/")
	var runs []checkRun
	seen := map[string]bool{}
	cursors := map[string]bool{}
	count := pageCount{total: -1}
	var cursor *string
	for i := 0; i < pageLimit && ctx.Err() == nil; i++ {
		status, _, raw, err := read(ctx, http.MethodPost, GraphQLPath, nil, map[string]any{
			"query": bugbotRollupQuery, "variables": map[string]any{"owner": owner, "repo": name, "head": head, "after": cursor},
		})
		if i == 0 && ctx.Err() == nil && errors.Is(err, ErrBugbotRollupForbidden) {
			return bugbotUnreadable(), RollupForbidden
		}
		if err != nil || ctx.Err() != nil {
			return bugbotUnreadable(), RollupIncomplete
		}
		if i == 0 && (status == http.StatusForbidden || status == http.StatusNotFound) {
			return bugbotUnreadable(), RollupAbsent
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
								Nodes []struct {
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
			return bugbotUnreadable(), RollupIncomplete
		}
		repository := response.Data.Repository
		commit := repository.Object
		if commit == nil || commit.StatusCheckRollup == nil {
			// GraphQL permission errors may null the entire selected object or
			// just the rollup. No partially readable connection is accepted.
			if i == 0 && (repository.Name == "" || strings.EqualFold(repository.Name, repo)) && (commit == nil || commit.OID == head) {
				return bugbotUnreadable(), absentRollup(response.Errors)
			}
			return bugbotUnreadable(), RollupIncomplete
		}
		if response.Errors != nil || !strings.EqualFold(repository.Name, repo) || commit.OID != head {
			return bugbotUnreadable(), RollupIncomplete
		}
		page := commit.StatusCheckRollup.Contexts
		if page == nil || page.Nodes == nil || page.PageInfo.HasNextPage == nil || !count.add(page.TotalCount, len(page.Nodes)) ||
			*page.PageInfo.HasNextPage != (count.read < count.total) {
			return bugbotUnreadable(), RollupIncomplete
		}
		for _, row := range page.Nodes {
			if row.Type == "StatusContext" {
				continue // a commit status cannot establish the app's conclusion
			}
			if row.Type != "CheckRun" || row.Name == "" {
				return bugbotUnreadable(), RollupIncomplete
			}
			if row.Name != bugbotCheckName {
				continue
			}
			if row.CheckSuite == nil || row.CheckSuite.App == nil || row.CheckSuite.App.Slug == "" || row.CheckSuite.Commit.OID != head {
				return bugbotUnreadable(), RollupIncomplete
			}
			app := row.CheckSuite.App
			if app.Slug != "cursor" && app.Slug != "cursor-bugbot" {
				continue
			}
			r := checkRun{Name: row.Name, Status: strings.ToLower(row.Status), Conclusion: strings.ToLower(row.Conclusion)}
			if !opaque(row.ID) || seen[row.ID] || !opaque(app.ID) || r.state() == "" {
				return bugbotUnreadable(), RollupIncomplete
			}
			seen[row.ID] = true
			r.App.Slug = app.Slug
			runs = append(runs, r)
		}
		if !*page.PageInfo.HasNextPage {
			if len(runs) == 0 {
				return bugbotUnreadable(), RollupAbsent
			}
			// GraphQL node IDs are opaque. If GitHub reports multiple runs,
			// don't infer chronology from them or ignore a non-passing run.
			return bugbotCheckGate(slices.Values(runs)), RollupComplete
		}
		cursor = page.PageInfo.EndCursor
		if cursor == nil || !opaque(*cursor) || cursors[*cursor] {
			break
		}
		cursors[*cursor] = true
	}
	return bugbotUnreadable(), RollupIncomplete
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
