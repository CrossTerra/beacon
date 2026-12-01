package review

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
)

type feedContent struct {
	Author, Excerpt, ExcerptLabel, Model, FailureCode string
	GitHubURL, SlackURL                               string
	Special                                           bool
}

func itemContent(item approval.IncomingItem, githubOrigin string) feedContent {
	c := feedContent{FailureCode: item.FailureCode}
	switch item.Type {
	case approval.Merge:
		if m := item.Merge; m != nil {
			c.Author, c.GitHubURL = m.Author, pullURL(githubOrigin, m.Repo, m.Number)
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

func pullURL(origin, repo string, number int64) string {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || !approval.MergeRepository(repo) || number <= 0 || number > 1<<53-1 {
		return ""
	}
	if u.Hostname() == "api.github.com" && (u.Port() == "" || u.Port() == "443") {
		u.Host = "github.com"
	}
	u.Path = "/" + repo + "/pull/" + strconv.FormatInt(number, 10)
	return u.String()
}
