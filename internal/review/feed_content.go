package review

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

type feedContent struct {
	Author, Excerpt, ExcerptLabel, Model, FailureCode string
	PullTitle, PullTitleStatus                        string
	GitHubURL, SlackURL                               string
	PullRef, CommitURL, ShortCommit                   string
	Special                                           bool
	RulesCounts                                       *approval.RulesCounts
}

func itemContent(item approval.IncomingItem, githubOrigin string) feedContent {
	c := feedContent{FailureCode: item.FailureCode}
	switch item.Type {
	case approval.Merge:
		c.PullTitleStatus = mergeLabelStatus(item.Merge, item.Changed.State == "pending")
		if m := item.Merge; m != nil {
			if m.Origin != "" {
				githubOrigin = m.Origin // use the recorded server for old approvals
			}
			c.PullTitle, c.Author = m.Title, m.Author
			c.GitHubURL = pullURL(githubOrigin, m.Repo, m.Number)
			if c.GitHubURL != "" {
				c.PullRef = fmt.Sprintf("%s #%d", m.Repo, m.Number)
				if commitSHA.MatchString(m.Commit) {
					c.ShortCommit = m.Commit[:7]
					c.CommitURL = (&url.URL{Scheme: "https", Host: "github.com", Path: "/" + m.Repo + "/commit/" + m.Commit}).String()
				}
			}
		}
	case approval.Post:
		c.Excerpt, c.ExcerptLabel, c.Special = item.Excerpt, "Slack draft excerpt (as proposed)", item.SlackSpecial
		// These components come only from a strictly validated, confirmed journal receipt.
		if item.SlackChannel != "" && item.SlackTS != "" {
			c.SlackURL = (&url.URL{Scheme: "https", Host: "app.slack.com",
				Path: "/archives/" + item.SlackChannel + "/p" + strings.Replace(item.SlackTS, ".", "", 1)}).String()
		}
	case approval.Run:
		switch item.Changed.State {
		case "pending", "approved", "started":
			c.Excerpt, c.ExcerptLabel, c.Model = item.Excerpt, "Prompt excerpt (as proposed)", item.ProposedModel
		}
	case approval.Rules:
		c.RulesCounts = item.RulesCounts
	}
	return c
}

func mergeLabelStatus(m *approval.IncomingMerge, pending bool) string {
	if m != nil && m.Title != "" {
		return ""
	}
	if !pending || m == nil {
		return "title was not read"
	}
	switch m.LabelState {
	case approval.MergeLabelMoved:
		return "did not match the pinned head or base when read"
	case approval.MergeLabelUnlisted:
		return "repository not listed"
	case approval.MergeLabelPaused:
		return "paused (GitHub quota)"
	case approval.MergeLabelFailed:
		code := approval.MergeLabelRead
		switch m.LabelFailure {
		case approval.MergeLabelVault, approval.MergeLabelEmpty:
			code = m.LabelFailure
		}
		if m.LabelRetry {
			return fmt.Sprintf("lookup failed (%s), retrying", code)
		}
		return fmt.Sprintf("lookup failed (%s), retries stopped", code)
	default:
		return "not read yet"
	}
}

var commitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func pullURL(origin, repo string, number int64) string {
	switch origin {
	case "https://api.github.com", "https://api.github.com:443", "https://github.com", "https://github.com:443":
	default:
		// Enterprise settings identify the API host, not necessarily the browser host.
		return ""
	}
	if !approval.MergeRepository(repo) || number <= 0 || number > 1<<53-1 {
		return ""
	}
	return (&url.URL{Scheme: "https", Host: "github.com", Path: "/" + repo + "/pull/" + strconv.FormatInt(number, 10)}).String()
}
