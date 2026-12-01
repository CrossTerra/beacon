package keychain

import (
	"bytes"
	"os"
	"testing"
)

func TestLockedCopyHasIndependentCustody(t *testing.T) {
	const token = "fixture secret"
	s, err := FromString(token)
	if err != nil {
		t.Fatal(err)
	}
	locked, err := s.LockedCopy()
	if err != nil {
		t.Fatal(err)
	}
	defer locked.Clear()
	s.Clear()
	if len(locked.page) != os.Getpagesize() || !bytes.HasPrefix(locked.page, []byte(token)) {
		t.Fatal("no independent copy on a dedicated page")
	}
	locked.Clear()
	if locked.page != nil {
		t.Fatal("locked page was not released")
	}
}
