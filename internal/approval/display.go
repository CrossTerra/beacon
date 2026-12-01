package approval

import (
	"regexp"
	"strings"
	"unicode"
)

const MergeTitleLimit = 200
const MergeAuthorLimit = 80

// MergeDisplay is local-only metadata from the configured provider, not part of Request or Frozen.
type MergeDisplay struct {
	Title  string `json:"title,omitempty"`
	Author string `json:"author,omitempty"`
}

// MergeRepository accepts only a validated owner/repo pair, never a dot-path segment or URL.
func MergeRepository(value string) bool {
	if !paramsSchemas[Merge]["repo"].matches(value) {
		return false
	}
	a, b, _ := strings.Cut(value, "/")
	return a != "." && a != ".." && b != "." && b != ".."
}

var (
	displayURL   = regexp.MustCompile(`(?i)<(?:[a-z][a-z0-9+.-]*://|mailto:)[^<>\n]*>|\[[^\]\n]*\]\((?:[a-z][a-z0-9+.-]*://|mailto:)[^\n)]*\)|(?:[a-z][a-z0-9+.-]*://|mailto:|\bwww\.)[^\s<>]+`)
	displayPath  = regexp.MustCompile(`(?i)(^|[\s"'(<])(?:~?/|[a-z]:\\|\\\\)[^\s"'<>)]+`)
	displayToken = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|xox[baprs]-|xapp-|sig_)[a-zA-Z0-9_-]{8,}\b`)
	displayLines = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")
)

func normalizeDisplay(s string) string {
	s = displayLines.Replace(s)
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || r == '\u034f' {
			return -1
		}
		return r
	}, s)
}

func displayExcerpt(s string, lines, limit int) string {
	// Select lines before capping; never move later content into the excerpt.
	parts := strings.SplitN(s, "\n", lines+1)
	if len(parts) > lines {
		parts = parts[:lines]
	}
	s = displayURL.ReplaceAllString(strings.Join(parts, "\n"), "[link omitted]")
	s = displayPath.ReplaceAllString(s, "${1}[path omitted]")
	s = displayToken.ReplaceAllString(s, "[credential omitted]")
	for i, r := range s {
		if limit == 0 {
			if r == '…' && s[i:] == "…" {
				return s
			}
			return s[:i] + "…"
		}
		limit--
	}
	return s
}

// Clean bounds provider labels before they leave the intake worker or reach a view.
func (m MergeDisplay) Clean() MergeDisplay {
	return MergeDisplay{Title: displayExcerpt(normalizeDisplay(m.Title), 1, MergeTitleLimit),
		Author: displayExcerpt(normalizeDisplay(m.Author), 1, MergeAuthorLimit)}
}
