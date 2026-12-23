package seal

import "github.com/CrossTerra/beacon/internal/statefile"

// CanonicalJSON is the canonical JSON for the list, as a rules change names it. Empty lists are omitted, so
// equivalent empty lists always give the same bytes.
func (l OwnerList) CanonicalJSON() ([]byte, error) {
	o := statefile.Object{}
	var words []any
	for _, w := range l.Words {
		if w.Exact {
			words = append(words, statefile.Object{"exact": w.Text})
		} else {
			words = append(words, w.Text)
		}
	}
	if len(words) != 0 {
		o["words"] = words
	}
	for k, list := range map[string][]string{"senders": l.Senders, "labels": l.Labels} {
		if len(list) != 0 {
			values := make([]any, len(list))
			for i, v := range list {
				values[i] = v
			}
			o[k] = values
		}
	}
	return statefile.Canonical(o)
}
