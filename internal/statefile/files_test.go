package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenPrivateRefusesDifferentOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "review-sessions.json")
	if err := WritePrivate(path, []byte(`{"version":1,"sessions":[]}`)); err != nil {
		t.Fatal(err)
	}
	f, err := OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if f, err := openPrivateForUID(path, os.O_RDONLY, os.Getuid()^1); !errors.Is(err, ErrPrivate) {
		if f != nil {
			f.Close()
		}
		t.Fatalf("owner mismatch: got %v, want ErrPrivate", err)
	}
}
