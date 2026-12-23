package approval

import "github.com/CrossTerra/beacon/internal/seal"

// ParseRulesPrivate decodes the already canonical private-list parameter and
// uses the same owner-list validation as the collector config.
func ParseRulesPrivate(raw string) (seal.OwnerList, error) {
	var list seal.OwnerList
	bad := Invalid("/params/private")
	o, err := ParseObject([]byte(raw))
	if err != nil || CheckKeys(o, "/params/private", "words", "senders", "labels") != nil {
		return list, bad
	}
	for k, v := range o {
		entries, ok := v.([]any)
		if !ok {
			return list, bad
		}
		for _, entry := range entries {
			s, ok := entry.(string)
			if k == "words" {
				if ok {
					list.Words = append(list.Words, seal.Word{Text: s})
					continue
				}
				m, ok := entry.(Object)
				if !ok || len(m) != 1 {
					return list, bad
				}
				s, ok := m["exact"].(string)
				if !ok {
					return list, bad
				}
				list.Words = append(list.Words, seal.Word{Text: s, Exact: true})
				continue
			}
			if !ok {
				return list, bad
			}
			if k == "senders" {
				list.Senders = append(list.Senders, s)
			} else {
				list.Labels = append(list.Labels, s)
			}
		}
	}
	if list.Validate() != nil {
		return seal.OwnerList{}, bad
	}
	return list, nil
}

// RulesPrivateJSON is the canonical JSON for a config's owner list.
func RulesPrivateJSON(list seal.OwnerList) ([]byte, error) { return list.CanonicalJSON() }

// RulesReview is local display evidence, not part of the binding or journal.
type RulesReview struct {
	Changes, Widens             []string
	PrivateChanges              []string // exact entries, for passkey-signed-in review only
	PrivateBefore, PrivateAfter *PrivateListCounts
	Application                 string
}

type PrivateListCounts struct{ Words, Senders, Labels int }
