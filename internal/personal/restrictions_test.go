package personal

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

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
	restricted := NewRestrictions([]string{"garbage:*", "gmail:*"})
	must(s.Observe(restricted, slices.Values([]string{subject, "garbage:owner:one"})))
	seen, err := s.Observed()
	must(err)
	if !slices.Equal(seen, []string{"gmail:"}) || s.Allows("gmail:") {
		t.Fatal("observation either included unknown stems or became a confirmation")
	}
	must(s.SetConfirmed("gmail:", true))
	if !s.Allows("gmail:") || s.GoverningStem(restricted, "gmail:other:thread:one") != "" {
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
	if s.Allows("gmail:") {
		t.Fatal("revoked confirmation still allowed sending")
	}
	must(s.SetConfirmed("gmail:", true))
	must(os.Chmod(filepath.Join(s.Dir, confirmed), 0o644))
	if s.Allows("gmail:") {
		t.Fatal("accepted nonprivate state")
	}
}

func TestObserveDiscardsLegacyAndShadowedCards(t *testing.T) {
	dir, err := localstate.Dir(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: dir, Binding: Binding{Origin: "https://signal.example", Handle: "winton"}}
	if err := os.WriteFile(filepath.Join(dir, observed), []byte(`{"origin":"https://signal.example","handle":"winton","stems":["gmail:"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if seen, err := s.Observed(); err != nil || len(seen) != 0 {
		t.Fatalf("legacy snapshot can advertise a shadowed stem: %v, %v", seen, err)
	}
	for _, tc := range []struct{ prefixes, want []string }{
		{[]string{"gmail:*"}, []string{"gmail:"}},
		{[]string{"gmail:winton:*"}, nil},
		{[]string{"gmail:*", "gmail:winton:*"}, nil},
		{[]string{"gmail:winton:*", "gmail:*"}, nil},
	} {
		if err := s.Observe(NewRestrictions(tc.prefixes), slices.Values([]string{"gmail:winton:thread:one"})); err != nil {
			t.Fatal(err)
		}
		if seen, err := s.Observed(); err != nil || !slices.Equal(seen, tc.want) {
			t.Errorf("observed %v, %v for %v, want %v", seen, err, tc.prefixes, tc.want)
		}
	}
}

// Two processes change confirmations: the review service confirms and beacon restrictions removes. Each holds the
// lock across its read and write, so neither loses the other's change.
func TestSetConfirmedSerializesWriters(t *testing.T) {
	dir, err := localstate.Dir(filepath.Join(t.TempDir(), "state"), true)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{Origin: "https://signal.example", Person: "person-one", Handle: "owner"}
	s := Store{Dir: dir, Binding: binding}
	if err := s.SetConfirmed("gmail:", true); err != nil {
		t.Fatal(err)
	}
	locked, release := make(chan struct{}), make(chan struct{})
	first := s
	first.afterConfirmLock = func() { close(locked); <-release }
	done := make(chan error, 2)
	go func() { done <- first.SetConfirmed("calendar:", true) }()
	<-locked
	go func() { done <- s.SetConfirmed("gmail:", false) }()
	select {
	case err := <-done:
		t.Fatalf("a second writer finished while the first held the lock: %v", err)
	case <-time.After(time.Second):
	}
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if stems, err := s.Confirmed(); err != nil || !slices.Equal(stems, []string{"calendar:"}) {
		t.Fatalf("confirmations after both writers: %v %v", stems, err)
	}
}
