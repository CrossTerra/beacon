package prgates

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// Use variables only. The minimal recheck needs no thread page, and neither
// operation requests titles, bodies, review text or links.
const pullFields = `id number headRefOid baseRefOid baseRefName state isDraft mergeable mergeStateStatus reviewDecision`
const pullQuery = `query BeaconPR($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    id nameWithOwner
    pullRequest(number: $number) { ` + pullFields + ` }
  }
}`
const threadsQuery = `query BeaconPRThreads($owner: String!, $repo: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $repo) {
    id nameWithOwner
    pullRequest(number: $number) {
      ` + pullFields + `
      reviewThreads(first: 100, after: $after) {
        totalCount pageInfo { hasNextPage endCursor }
        nodes { id isResolved comments(first: 1) { nodes { author { __typename login } replyTo { id } } } }
      }
    }
  }
}`

type pullSnapshot struct {
	ID         string          `json:"id"`
	Number     int64           `json:"number"`
	Head       string          `json:"headRefOid"`
	Base       string          `json:"baseRefOid"`
	BaseRef    string          `json:"baseRefName"`
	State      string          `json:"state"`
	Draft      *bool           `json:"isDraft"`
	Mergeable  string          `json:"mergeable"`
	MergeState string          `json:"mergeStateStatus"`
	Review     json.RawMessage `json:"reviewDecision"`
	Threads    *threadPage     `json:"reviewThreads"`
	RepoID     string          `json:"-"`
	Decision   string          `json:"-"`
}

type threadPage struct {
	Total *int `json:"totalCount"`
	Page  struct {
		More *bool   `json:"hasNextPage"`
		Next *string `json:"endCursor"`
	} `json:"pageInfo"`
	Nodes []struct {
		ID       string `json:"id"`
		Resolved *bool  `json:"isResolved"`
		Comments struct {
			Nodes []struct {
				ReplyTo json.RawMessage `json:"replyTo"`
				Author  *struct {
					Type  string `json:"__typename"`
					Login string `json:"login"`
				} `json:"author"`
			} `json:"nodes"`
		} `json:"comments"`
	} `json:"nodes"`
}

func opaque(v string) bool { return v != "" && len(v) <= 512 }

// boundTo is t with the node IDs the first page named, so a later page or the final recheck for
// another repository or pull request is rejected before its closed or merged state is reported.
func boundTo(t Target, first pullSnapshot) Target {
	if t.RepoNode == "" {
		t.RepoNode = first.RepoID
	}
	if t.PullNode == "" {
		t.PullNode = first.ID
	}
	return t
}

// pullRead is how one pull request read ended.
type pullRead uint8

const (
	pullUnavailable pullRead = iota
	pullOK
	pullChanged // another repository or pull request than the target's node IDs
)

func pull(ctx context.Context, read Read, t Target, cursor *string, threads bool, observeClosed func(string)) (pullSnapshot, pullRead) {
	if ctx.Err() != nil {
		return pullSnapshot{}, pullUnavailable
	}
	owner, repo, _ := strings.Cut(t.Repo, "/")
	op := pullQuery
	vars := map[string]any{"owner": owner, "repo": repo, "number": t.Number}
	if threads {
		op = threadsQuery
		vars["after"] = cursor
	}
	status, _, b, err := read(ctx, http.MethodPost, GraphQLPath, nil, map[string]any{"query": op, "variables": vars})
	var response struct {
		Errors json.RawMessage `json:"errors"`
		Data   struct {
			Repo struct {
				ID   string       `json:"id"`
				Name string       `json:"nameWithOwner"`
				Pull pullSnapshot `json:"pullRequest"`
			} `json:"repository"`
		} `json:"data"`
	}
	if err != nil || !decode(status, b, &response) || response.Errors != nil {
		return pullSnapshot{}, pullUnavailable
	}
	r := response.Data.Repo
	p := r.Pull
	if !opaque(r.ID) || !opaque(p.ID) || !strings.EqualFold(r.Name, t.Repo) || p.Number != t.Number {
		return pullSnapshot{}, pullUnavailable
	}
	// A target's node IDs are checked before a closed or merged state is reported, so a reply
	// for another repository or pull request never retires anything for this one.
	if t.RepoNode != "" && r.ID != t.RepoNode || t.PullNode != "" && p.ID != t.PullNode {
		return pullSnapshot{}, pullChanged
	}
	if observeClosed != nil && ctx.Err() == nil && (p.State == "MERGED" || p.State == "CLOSED") {
		observeClosed(p.State)
	}
	if !sha.MatchString(p.Head) || !sha.MatchString(p.Base) || p.BaseRef == "" || p.Draft == nil ||
		(p.State != "OPEN" && p.State != "CLOSED" && p.State != "MERGED") {
		return pullSnapshot{}, pullUnavailable
	}
	p.RepoID, p.Decision = r.ID, string(p.Review)
	switch p.Decision {
	case `null`, `"APPROVED"`, `"REVIEW_REQUIRED"`, `"CHANGES_REQUESTED"`:
		return p, pullOK
	default:
		return pullSnapshot{}, pullUnavailable
	}
}

func (p pullSnapshot) mergeGate() Gate {
	switch {
	case p.State != "OPEN":
		return Gate{Fail, "not_open"}
	case *p.Draft:
		return Gate{Fail, "draft"}
	}
	// A conflicting or unreadable mergeability result must not be masked by a
	// merge state that the deferred path may interpret as pending.
	if p.MergeState == "UNSTABLE" || p.MergeState == "BLOCKED" {
		switch p.Mergeable {
		case "CONFLICTING":
			return Gate{Fail, "conflicting"}
		case "UNKNOWN", "MERGEABLE":
		default:
			return Gate{Fail, "merge_state_unavailable"}
		}
	}
	switch p.MergeState {
	case "UNSTABLE":
		return Gate{Fail, "unstable"}
	case "BEHIND":
		return Gate{Fail, "behind"}
	case "BLOCKED":
		return Gate{Fail, "blocked"}
	case "DIRTY":
		return Gate{Fail, "dirty"}
	case "DRAFT":
		return Gate{Fail, "draft"}
	case "UNKNOWN", "CLEAN", "HAS_HOOKS":
	default:
		return Gate{Fail, "merge_state_unavailable"}
	}
	switch {
	case p.Mergeable == "CONFLICTING":
		return Gate{Fail, "conflicting"}
	case p.Mergeable != "UNKNOWN" && p.Mergeable != "MERGEABLE":
		return Gate{Fail, "merge_state_unavailable"}
	case p.Mergeable == "UNKNOWN" || p.MergeState == "UNKNOWN":
		return Gate{Pending, "mergeability_unknown"}
	case p.MergeState == "HAS_HOOKS":
		return Gate{Pass, "has_hooks"}
	default:
		return Gate{Pass, "clean"}
	}
}

// pageChange is what a later page showed against the first: nothing, only the base branch's tip
// moving, another repository or pull request, or another base ref.
type pageChange uint8

const (
	pageSame pageChange = iota
	pageTipMoved
	pagePullChanged
	pageBaseRefChanged
)

// threadsGate also reports what a later page showed against the first.
func threadsGate(ctx context.Context, read Read, t Target, original pullSnapshot, observeClosed func(string)) (Gate, pageChange) {
	p := original
	seen, cursors := map[string]bool{}, map[string]bool{}
	count := pageCount{total: -1}
	unavailable := Gate{Fail, "bugbot_threads_unavailable"}
	for i := 0; i < pageLimit; i++ {
		page := p.Threads
		if page == nil || page.Page.More == nil || page.Nodes == nil || !count.add(page.Total, len(page.Nodes)) ||
			*page.Page.More != (count.read < count.total) {
			return unavailable, pageSame
		}
		for _, thread := range page.Nodes {
			if !opaque(thread.ID) || seen[thread.ID] || thread.Resolved == nil {
				return unavailable, pageSame
			}
			seen[thread.ID] = true
			if *thread.Resolved {
				continue
			}
			root := thread.Comments.Nodes
			if len(root) != 1 || string(root[0].ReplyTo) != "null" || root[0].Author == nil ||
				root[0].Author.Type == "" || root[0].Author.Login == "" {
				return unavailable, pageSame // Cannot establish that this unresolved thread isn't Bugbot's.
			}
			if root[0].Author.Type == "Bot" {
				switch strings.ToLower(root[0].Author.Login) {
				case "cursor", "cursor[bot]", "cursor-bugbot", "cursor-bugbot[bot]":
					return Gate{Fail, "bugbot_thread_unresolved"}, pageSame
				}
			}
		}
		if !*page.Page.More {
			return Gate{Pass, "no_unresolved_bugbot_threads"}, pageSame
		}
		next := page.Page.Next
		if i+1 == pageLimit || next == nil || !opaque(*next) || cursors[*next] {
			return unavailable, pageSame
		}
		cursors[*next] = true
		var got pullRead
		p, got = pull(ctx, read, boundTo(t, original), next, true, observeClosed)
		// Binding changes are classified before a moved head or a moved base tip.
		switch {
		case got == pullChanged:
			return unavailable, pagePullChanged
		case got != pullOK:
			return unavailable, pageSame
		case p.BaseRef != original.BaseRef:
			return unavailable, pageBaseRefChanged
		case p.Head != original.Head:
			return Gate{Fail, "head_moved"}, pageSame
		case p.Base != original.Base:
			return unavailable, pageTipMoved
		}
	}
	return unavailable, pageSame
}
