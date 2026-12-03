package approval

import (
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
