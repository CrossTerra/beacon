package approval

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

const MergeTitleLimit = 200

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
	reasonURL    = regexp.MustCompile(`(?i)<[\t\n ]*(?:[a-z][a-z0-9+.-]*://|mailto:)[^<>]*>|` + displayURL.String())
	displayToken = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|xox[baprs]-|xapp-|sig_)[a-zA-Z0-9_-]{8,}\b`)
	reasonMask   = regexp.MustCompile(`\[(?:credential omitted|link omitted|link: [a-z0-9.:-]+)\]`)
	displayLines = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")
	displayHost  = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	githubLogin  = regexp.MustCompile(`^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*$`)
)

// HiddenDisplayRune is the shared set of invisible characters. The feed strips them;
// detail and review pages expose them as code points (except ordinary tabs and newlines).
func HiddenDisplayRune(r rune) bool {
	switch r {
	case 0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2028, 0x2029, 0x3164, 0xFFA0:
		return true
	}
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) ||
		r >= 0x2065 && r <= 0x206F || r >= 0xE0000 && r <= 0xE007F
}

// StripDisplayControls preserves only ordinary newlines for multiline feed text.
func StripDisplayControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && HiddenDisplayRune(r) {
			return -1
		}
		return r
	}, s)
}

func normalizeDisplay(s string) string { return StripDisplayControls(displayLines.Replace(s)) }

// RedactDisplayTokens masks recognized provider token formats in an untrusted display excerpt.
func RedactDisplayTokens(s string) string {
	return displayToken.ReplaceAllString(s, "[credential omitted]")
}

func displayExcerpt(s string, lines, limit int) string {
	return boundedExcerpt(s, lines, limit, func(string) string { return "[link omitted]" })
}

func draftExcerpt(s string, lines, limit int) string {
	return boundedExcerpt(s, lines, limit, displayLinkHost)
}

func reasonExcerpt(s string) string {
	const limit = 240
	s = reasonURL.ReplaceAllStringFunc(normalizeDisplay(s), displayLinkHost)
	s = RedactDisplayTokens(s)
	// Reasons are prose; turn all line breaks and runs of spaces into single spaces.
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) <= limit {
		return string(runes)
	}
	prefix := runes[:limit-1] // leave room for the ellipsis
	if runes[len(prefix)] != ' ' {
		for i := len(prefix) - 1; i > 0; i-- {
			if prefix[i] == ' ' {
				prefix = prefix[:i]
				break
			}
		}
		// A single overlong first word still needs a hard bound.
	}
	cut := len(string(prefix))
	for _, mask := range reasonMask.FindAllStringIndex(s, -1) {
		if mask[0] < cut && cut < mask[1] {
			cut = mask[0] // A redaction is one unit: never display its fragment.
			break
		}
	}
	return strings.TrimRight(s[:cut], " ") + "…"
}

func displayLinkHost(raw string) string {
	const omitted = "[link omitted]"
	// Never repeat the label of a Slack or Markdown link. Only bare web URLs show a host.
	if strings.HasPrefix(raw, "<") || strings.HasPrefix(raw, "[") {
		return omitted
	}
	if strings.HasPrefix(strings.ToLower(raw), "www.") {
		raw = "https://" + raw
	}
	u, err := url.Parse(strings.TrimRight(raw, ".,;!?)]}"))
	if err != nil || !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return omitted
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	if !displayHost.MatchString(host) {
		ip, err := netip.ParseAddr(host)
		if err != nil || ip.Zone() != "" {
			return omitted
		}
	}
	return "[link: " + strings.ToLower(host) + "]"
}

func boundedExcerpt(s string, lines, limit int, maskLink func(string) string) string {
	// Select lines before capping; never move later content into the excerpt.
	parts := strings.SplitN(s, "\n", lines+1)
	if len(parts) > lines {
		parts = parts[:lines]
	}
	s = redactDisplay(strings.Join(parts, "\n"), maskLink)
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

func redactDisplay(s string, maskLink func(string) string) string {
	return RedactDisplayTokens(displayURL.ReplaceAllStringFunc(s, maskLink))
}

// Clean bounds provider titles and drops invalid logins rather than rewriting them.
func (m MergeDisplay) Clean() MergeDisplay {
	name := strings.TrimSuffix(m.Author, "[bot]")
	if len(name) > 39 || !githubLogin.MatchString(name) {
		m.Author = ""
	}
	// Normalize whitespace before stripping controls (e.g. tabs), then collapse
	// again after stripping so a hidden rune cannot split a whitespace run.
	title := strings.Join(strings.Fields(m.Title), " ")
	title = strings.Join(strings.Fields(normalizeDisplay(title)), " ")
	m.Title = displayExcerpt(title, 1, MergeTitleLimit)
	return m
}
