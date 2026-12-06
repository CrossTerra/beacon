package personal

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/CrossTerra/beacon/internal/localstate"
)

func TestConfirmationsBoundToOriginAndPerson(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir, err := localstate.Dir(filepath.Join(t.TempDir(), "state"), true)
	must(err)
	s := Store{Dir: dir, Binding: Binding{Origin: "https://signal.example", Person: "person-one", Handle: "owner"}}
	const subject = "gmail:owner:thread:one"
	must(s.Observe([]string{"garbage:*", "gmail:*", "gmail:owner:*"}))
	seen, err := s.Observed()
	must(err)
	if !slices.Equal(seen, []string{"gmail:"}) || s.Allows("gmail:", subject) {
		t.Fatal("observation either included unknown stems or became a confirmation")
	}
	must(s.SetConfirmed("gmail:", true))
	if !s.Allows("gmail:", subject) || s.Allows("gmail:", "gmail:other:thread:one") {
		t.Fatal("allowed the wrong subject owner or refused the bound owner")
	}
	for _, other := range []Binding{
		{Origin: "https://other.example", Person: s.Person, Handle: s.Handle},
		{Origin: s.Origin, Person: "person-two", Handle: s.Handle},
		{Origin: s.Origin, Handle: s.Handle},
		{Origin: s.Origin, Person: s.Person, Handle: "someone-else"},
	} {
		copy := Store{Dir: s.Dir, Binding: other}
		stems, err := copy.Confirmed()
		must(err)
		seen, err := copy.Observed()
		must(err)
		if len(stems) != 0 || len(seen) != 0 {
			t.Fatalf("records crossed bindings to %+v", other)
		}
	}
	must(s.SetConfirmed("gmail:", false))
	if s.Allows("gmail:", subject) {
		t.Fatal("revoked confirmation still allowed sending")
	}
	must(s.SetConfirmed("gmail:", true))
	must(os.Chmod(filepath.Join(s.Dir, confirmed), 0o644))
	if s.Allows("gmail:", subject) {
		t.Fatal("accepted nonprivate state")
	}
}
