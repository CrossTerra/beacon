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
	GitHubURL, SlackURL                               string
	PullRef, CommitURL, ShortCommit                   string
	Special                                           bool
}

func itemContent(item approval.IncomingItem, githubOrigin string) feedContent {
	c := feedContent{FailureCode: item.FailureCode}
	switch item.Type {
	case approval.Merge:
		if m := item.Merge; m != nil {
			if m.Origin != "" {
				githubOrigin = m.Origin // use the recorded server for old approvals
			}
			c.Author, c.GitHubURL = m.Author, pullURL(githubOrigin, m.Repo, m.Number)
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
	}
	return c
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
