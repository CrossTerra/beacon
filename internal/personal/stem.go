package personal

import (
	"strings"

	"github.com/CrossTerra/beacon/internal/source"
)

// Restrictions indexes the exact stem* prefixes returned by Signal.
type Restrictions map[string]struct{}

func NewRestrictions(prefixes []string) Restrictions {
	stems := make(Restrictions, len(prefixes))
	for _, prefix := range prefixes {
		if strings.HasSuffix(prefix, ":*") {
			stems[strings.TrimSuffix(prefix, "*")] = struct{}{}
		}
	}
	return stems
}

// RestrictingStem is Signal's longest matching stem, before checking its owner.
func (r Restrictions) RestrictingStem(subject string) string {
	for i := len(subject) - 1; i >= 0; i-- {
		if subject[i] == ':' {
			if _, ok := r[subject[:i+1]]; ok {
				return subject[:i+1]
			}
		}
	}
	return ""
}

// GoverningStem is shared by observation and sending. A longer match is
// authoritative even if it moves the owner away from the bound person; in
// that case no stem can authorize the subject. There is no shorter fallback.
func (b Binding) GoverningStem(restricted Restrictions, subject string) string {
	base := source.PersonalStem(subject)
	if base == "" || b.Handle == "" || !strings.HasPrefix(subject, base+b.Handle+":") {
		return ""
	}
	stem := restricted.RestrictingStem(subject)
	if !b.validStem(stem) || !strings.HasPrefix(subject, stem+b.Handle+":") {
		return ""
	}
	return stem
}

func (b Binding) validStem(stem string) bool {
	base := source.PersonalStem(stem)
	if base == "" || len(stem) > 200 || !strings.HasSuffix(stem, ":") || strings.Contains(stem, "*") ||
		(stem != base && !strings.HasPrefix(stem, base+b.Handle+":")) {
		return false
	}
	for _, c := range stem {
		if c < ' ' || c > '~' {
			return false
		}
	}
	return true
}
