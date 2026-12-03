package approval

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

func checkPRCreateParams(o Object) error {
	if !MergeRepository(text(o, "repo")) {
		return Invalid("/params/repo")
	}
	for _, key := range []string{"head", "base"} {
		ref := text(o, key)
		if ref == "@" || strings.HasPrefix(ref, "-") || strings.HasSuffix(ref, ".") ||
			strings.ContainsAny(ref, `~^:?*[\`) || strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
			return Invalid("/params/" + key)
		}
		for _, part := range strings.Split(ref, "/") {
			if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
				return Invalid("/params/" + key)
			}
		}
	}
	title := text(o, "title")
	if strings.TrimSpace(title) == "" || strings.ContainsFunc(title, unicode.IsControl) {
		return Invalid("/params/title")
	}
	if strings.ContainsRune(text(o, "body"), 0) {
		return Invalid("/params/body")
	}
	return nil
}

const (
	PRCreated            = "Pull request created."
	PRFound              = "An open pull request matches the approved head and base."
	PRCreatedAtOtherHead = "pr_created_with_other_head"
)

var prCreateHTTPFailure = regexp.MustCompile(`^github_4[0-9]{2}$`)

// prCreateFailureLabel is the Incoming allowlist for PR creation. Keep it in sync with
// actionexec/github_pr.go and the shared provider checks; never show free provider text.
func prCreateFailureLabel(code string) string {
	switch code {
	case "pr_exists":
		return "A pull request is already open for this branch."
	case "head_missing":
		return "The branch was not found."
	case "base_missing":
		return "The base branch was not found."
	case PRCreatedAtOtherHead:
		return "A pull request was opened, but at a different commit — check it on GitHub."
	case "head_moved":
		return "The branch no longer points to the approved commit."
	case "repository_not_configured":
		return "Pull request creation is not enabled for this repository."
	case "repository_changed":
		return "The repository did not match the approved repository."
	case "destination_changed":
		return "The destination no longer matches the approval."
	case "account_mismatch":
		return "The GitHub account did not match the configured account."
	case "not_a_user":
		return "The GitHub account is not a user account."
	case "busy":
		return "GitHub checks were busy or had reached their read limit."
	case "credential_unavailable":
		return "The GitHub credential was unavailable."
	case "unavailable":
		return "Beacon could not verify the pull request before sending it."
	case "stopped":
		return "Beacon stopped before sending the request to GitHub."
	case "rejected":
		return "GitHub rejected the request (HTTP 422)."
	}
	// The POST records other 4xx responses as github_NNN. A 408 is uncertain,
	// and a 422 uses the fixed rejected code after checking for an existing PR.
	if code != "github_408" && code != "github_422" && prCreateHTTPFailure.MatchString(code) {
		return "GitHub rejected the request (HTTP " + strings.TrimPrefix(code, "github_") + ")."
	}
	return ""
}

// GitHubPRNumber validates a canonical native result and extracts its PR number.
func GitHubPRNumber(native string) int64 {
	rest, ok := strings.CutPrefix(native, "github:pr:")
	repository, number, cut := strings.Cut(rest, "#")
	n, err := strconv.ParseInt(number, 10, 64)
	if !ok || !cut || repository != strings.ToLower(repository) || !MergeRepository(repository) ||
		err != nil || !positive.matches(n) || number != strconv.FormatInt(n, 10) {
		return 0
	}
	return n
}

// GitHubPRURL constructs a browser link for GitHub.com only, never from reply text.
// A custom API origin does not identify the corresponding web origin.
func GitHubPRURL(native, origin string) string {
	if GitHubPRNumber(native) == 0 || (origin != "https://api.github.com" && origin != "https://api.github.com:443") {
		return ""
	}
	repository, number, _ := strings.Cut(strings.TrimPrefix(native, "github:pr:"), "#")
	return "https://github.com/" + repository + "/pull/" + number
}

func validPRCreateResult(s *proposalState, r Result) bool {
	if s.Type != PRCreate {
		return true
	}
	if r.Evidence != "" {
		return false
	}
	if r.Error != "" {
		return r.Text == ""
	}
	return strings.HasPrefix(r.Native, "github:pr:"+strings.ToLower(text(s.Params, "repo"))+"#") &&
		(r.Text == PRFound && r.ConfirmedBy == "read_back" || r.Text == PRCreated && r.ConfirmedBy == "reply")
}
