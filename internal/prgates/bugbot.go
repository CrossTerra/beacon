package prgates

import (
	"context"
	"encoding/json"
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

// BugbotRollup reads the full bounded connection. The second result permits a
// review fallback only if the rollup wasn't visible or had no Bugbot run, not
// if a partial or inconsistent result might conceal a newer run.
func BugbotRollup(ctx context.Context, read Read, repo, head string) (Gate, bool) {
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
		if err != nil || ctx.Err() != nil {
			return bugbotUnreadable(), false
		}
		if i == 0 && (status == http.StatusForbidden || status == http.StatusNotFound) {
			return bugbotUnreadable(), true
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
			return bugbotUnreadable(), false
		}
		repository := response.Data.Repository
		commit := repository.Object
		if commit == nil || commit.StatusCheckRollup == nil {
			// GraphQL permission errors may null the entire selected object or
			// just the rollup. No partially readable connection is accepted.
			return bugbotUnreadable(), i == 0 && absentRollup(response.Errors) &&
				(repository.Name == "" || strings.EqualFold(repository.Name, repo)) && (commit == nil || commit.OID == head)
		}
		if response.Errors != nil || !strings.EqualFold(repository.Name, repo) || commit.OID != head {
			return bugbotUnreadable(), false
		}
		page := commit.StatusCheckRollup.Contexts
		if page == nil || page.Nodes == nil || page.PageInfo.HasNextPage == nil || !count.add(page.TotalCount, len(page.Nodes)) ||
			*page.PageInfo.HasNextPage != (count.read < count.total) {
			return bugbotUnreadable(), false
		}
		for _, row := range page.Nodes {
			if row.Type == "StatusContext" {
				continue // a commit status cannot establish the app's conclusion
			}
			if row.Type != "CheckRun" || row.Name == "" {
				return bugbotUnreadable(), false
			}
			if row.Name != bugbotCheckName {
				continue
			}
			if row.CheckSuite == nil || row.CheckSuite.App == nil || row.CheckSuite.App.Slug == "" || row.CheckSuite.Commit.OID != head {
				return bugbotUnreadable(), false
			}
			app := row.CheckSuite.App
			if app.Slug != "cursor" && app.Slug != "cursor-bugbot" {
				continue
			}
			r := checkRun{Name: row.Name, Status: strings.ToLower(row.Status), Conclusion: strings.ToLower(row.Conclusion)}
			if !opaque(row.ID) || seen[row.ID] || !opaque(app.ID) || r.state() == "" {
				return bugbotUnreadable(), false
			}
			seen[row.ID] = true
			r.App.Slug = app.Slug
			runs = append(runs, r)
		}
		if !*page.PageInfo.HasNextPage {
			if len(runs) == 0 {
				return bugbotUnreadable(), true
			}
			// GraphQL node IDs are opaque. If GitHub reports multiple runs,
			// don't infer chronology from them or ignore a non-passing run.
			return bugbotCheckGate(slices.Values(runs), true), false
		}
		cursor = page.PageInfo.EndCursor
		if cursor == nil || !opaque(*cursor) || cursors[*cursor] {
			break
		}
		cursors[*cursor] = true
	}
	return bugbotUnreadable(), false
}

func absentRollup(raw json.RawMessage) bool {
	if raw == nil {
		return true
	}
	var errs []struct{ Type string }
	if json.Unmarshal(raw, &errs) != nil || len(errs) == 0 {
		return false
	}
	for _, e := range errs {
		if e.Type != "FORBIDDEN" && e.Type != "NOT_FOUND" {
			return false
		}
	}
	return true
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
