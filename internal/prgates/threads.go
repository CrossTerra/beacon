package prgates

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The thread listing a review loop gives its children. It requests each thread's path, line
// and first comment, which the gates read never does; the text is data for a child, never a
// decision.
const bugbotThreadsQuery = `query BeaconBugbotThreads($owner: String!, $repo: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $repo) {
    id nameWithOwner
    pullRequest(number: $number) {
      id number headRefOid baseRefName state
      reviewThreads(first: 100, after: $after) {
        totalCount pageInfo { hasNextPage endCursor }
        nodes { id isResolved path line originalLine comments(first: 1) { nodes { body author { __typename login } replyTo { id } } } }
      }
    }
  }
}`

// Thread is one unresolved Bugbot review thread.
type Thread struct {
	ID   string
	Path string
	Line int64  // 0 when GitHub gives no line
	Text string // the first line of its first comment, on one line and cut
}

// ThreadsRead is how a thread listing ended.
type ThreadsRead uint8

const (
	ThreadsUnavailable ThreadsRead = iota
	ThreadsListed
	ThreadsHeadMoved
	ThreadsBaseChanged
	ThreadsNotOpen
	ThreadsChanged // another repository or pull request than the target's node IDs
)

const threadTextMax = 200

// BugbotThreads lists the unresolved threads whose first comment is from a Bugbot app, on the
// pull request at the pinned head. Every page must name the same pull request, head and base
// ref, and the target's node IDs when it names them; the base ref's tip may advance between
// pages without changing the listing.
func BugbotThreads(ctx context.Context, read Read, t Target) ([]Thread, ThreadsRead) {
	if !t.Valid() || t.ExpectedHead == "" || t.ExpectedBase == "" {
		return nil, ThreadsUnavailable
	}
	owner, repo, _ := strings.Cut(t.Repo, "/")
	var out []Thread
	var cursor *string
	var pullID, repoID string
	seen, cursors := map[string]bool{}, map[string]bool{}
	count := pageCount{total: -1}
	for i := 0; i < pageLimit && ctx.Err() == nil; i++ {
		status, _, b, err := read(ctx, http.MethodPost, GraphQLPath, nil, map[string]any{"query": bugbotThreadsQuery,
			"variables": map[string]any{"owner": owner, "repo": repo, "number": t.Number, "after": cursor}})
		var response struct {
			Errors json.RawMessage `json:"errors"`
			Data   struct {
				Repo struct {
					ID   string `json:"id"`
					Name string `json:"nameWithOwner"`
					Pull struct {
						ID      string `json:"id"`
						Number  int64  `json:"number"`
						Head    string `json:"headRefOid"`
						BaseRef string `json:"baseRefName"`
						State   string `json:"state"`
						Threads *struct {
							Total *int `json:"totalCount"`
							Page  struct {
								More *bool   `json:"hasNextPage"`
								Next *string `json:"endCursor"`
							} `json:"pageInfo"`
							Nodes []struct {
								ID           string `json:"id"`
								Resolved     *bool  `json:"isResolved"`
								Path         string `json:"path"`
								Line         *int64 `json:"line"`
								OriginalLine *int64 `json:"originalLine"`
								Comments     struct {
									Nodes []struct {
										Body    string          `json:"body"`
										ReplyTo json.RawMessage `json:"replyTo"`
										Author  *struct {
											Type  string `json:"__typename"`
											Login string `json:"login"`
										} `json:"author"`
									} `json:"nodes"`
								} `json:"comments"`
							} `json:"nodes"`
						} `json:"reviewThreads"`
					} `json:"pullRequest"`
				} `json:"repository"`
			} `json:"data"`
		}
		if err != nil || !decode(status, b, &response) || response.Errors != nil {
			return nil, ThreadsUnavailable
		}
		r := response.Data.Repo
		p := r.Pull
		if !opaque(r.ID) || !opaque(p.ID) || !strings.EqualFold(r.Name, t.Repo) || p.Number != t.Number || !sha.MatchString(p.Head) ||
			p.BaseRef == "" {
			return nil, ThreadsUnavailable
		}
		switch {
		case t.RepoNode != "" && r.ID != t.RepoNode || t.PullNode != "" && p.ID != t.PullNode,
			pullID != "" && (p.ID != pullID || r.ID != repoID):
			// Another repository or pull request on any page is definite, never retried.
			return nil, ThreadsChanged
		case p.BaseRef != t.ExpectedBase:
			return nil, ThreadsBaseChanged // a binding change, before a moved head or a closed state
		case p.Head != t.ExpectedHead:
			return nil, ThreadsHeadMoved
		case p.State != "OPEN":
			return nil, ThreadsNotOpen
		}
		pullID, repoID = p.ID, r.ID
		page := p.Threads
		if page == nil || page.Page.More == nil || page.Nodes == nil || !count.add(page.Total, len(page.Nodes)) ||
			*page.Page.More != (count.read < count.total) {
			return nil, ThreadsUnavailable
		}
		for _, thread := range page.Nodes {
			if !opaque(thread.ID) || seen[thread.ID] || thread.Resolved == nil {
				return nil, ThreadsUnavailable
			}
			seen[thread.ID] = true
			if *thread.Resolved {
				continue
			}
			root := thread.Comments.Nodes
			if len(root) != 1 || string(root[0].ReplyTo) != "null" || root[0].Author == nil ||
				root[0].Author.Type == "" || root[0].Author.Login == "" {
				return nil, ThreadsUnavailable // cannot establish that this unresolved thread isn't Bugbot's
			}
			if !bugbotAuthor(root[0].Author.Type, root[0].Author.Login) {
				continue
			}
			if !validThreadPath(thread.Path) {
				return nil, ThreadsUnavailable
			}
			listed := Thread{ID: thread.ID, Path: thread.Path, Text: firstLine(root[0].Body)}
			if thread.Line != nil && *thread.Line > 0 {
				listed.Line = *thread.Line
			} else if thread.OriginalLine != nil && *thread.OriginalLine > 0 {
				listed.Line = *thread.OriginalLine
			}
			out = append(out, listed)
		}
		if !*page.Page.More {
			return out, ThreadsListed
		}
		next := page.Page.Next
		if next == nil || !opaque(*next) || cursors[*next] {
			return nil, ThreadsUnavailable
		}
		cursors[*next] = true
		cursor = next
	}
	return nil, ThreadsUnavailable
}

func bugbotAuthor(kind, login string) bool {
	if kind != "Bot" {
		return false
	}
	switch strings.ToLower(login) {
	case "cursor", "cursor[bot]", "cursor-bugbot", "cursor-bugbot[bot]":
		return true
	}
	return false
}

func validThreadPath(path string) bool {
	return path != "" && len(path) <= 1024 && utf8.ValidString(path) &&
		!strings.ContainsFunc(path, func(r rune) bool { return unicode.IsControl(r) })
}

// firstLine is the first nonblank line of a comment, with control characters and runs of
// space collapsed, cut to threadTextMax scalars.
func firstLine(body string) string {
	for _, line := range strings.Split(body, "\n") {
		line = strings.Join(strings.FieldsFunc(line, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
		if line == "" {
			continue
		}
		if utf8.RuneCountInString(line) > threadTextMax {
			line = string([]rune(line)[:threadTextMax]) + "…"
		}
		return line
	}
	return ""
}
