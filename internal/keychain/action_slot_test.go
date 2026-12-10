package keychain

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/vault"
)

func TestNamedProviderSlots(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	j, err := approval.OpenJournal(dir, time.Now(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	key := bytes.Repeat([]byte{10}, 32)
	b := vault.Binding{Service: "github", Origin: "https://api.github.com", Account: "github:user:123"}
	r := ActionSlot{Name: "github-read", Kind: "github.read", Binding: b}
	w := ActionSlot{Name: "github-write", Kind: "github.write", Binding: b}
	x := ActionSlot{Name: "example-actions", Kind: "github.actions", Binding: b}
	read, _ := FromString("test-read")
	defer read.Clear()
	write, _ := FromString("test-write")
	defer write.Clear()
	if err := r.StoreRead(dir, read); err != nil || r.SaveStatus(dir) != "saved" {
		t.Fatalf("read slot: %v", err)
	}
	if got, err := ReadAction(dir, b); err != nil || !got.Same(read) {
		t.Fatal("legacy read binding did not open the default named slot")
	} else {
		got.Clear()
	}
	if err := x.Seal(dir, read, key); !errors.Is(err, vault.ErrCredentialReused) {
		t.Fatalf("sealed a credential already in the read vault: %v", err)
	}
	other := ActionSlot{Name: "another-read", Kind: "github.read", Binding: b}
	if err := other.StoreRead(dir, read); !errors.Is(err, vault.ErrCredentialReused) {
		t.Fatalf("reused credential in a read slot: %v", err)
	}
	otherRead, _ := FromString("test-unrelated-read")
	defer otherRead.Clear()
	if err := other.StoreRead(dir, otherRead); err != nil {
		t.Fatal(err)
	}
	if r.SaveStatus(dir) != "saved" || other.SaveStatus(dir) != "saved" {
		t.Fatal("saving another read slot changed the first slot's receipt")
	}
	moved := r
	moved.Binding.Account = "github:user:456"
	if moved.SaveStatus(dir) != "not_saved" {
		t.Fatal("the receipt was reused for another account")
	}
	if err := vault.Put(dir, vault.Binding{Service: "github", Origin: b.Origin, Account: "fixture-collector"}, "test-collector-token"); err != nil {
		t.Fatal(err)
	}
	if r.SaveStatus(dir) != "saved" {
		t.Fatal("collector save invalidated an unrelated read receipt")
	}
	receipt, err := os.ReadFile(r.receiptPath(dir))
	if err != nil || !bytes.HasPrefix(receipt, []byte("v3:")) || bytes.Contains(receipt, read.value) {
		t.Fatal("read receipt did not safely identify the saved credential")
	}
	bound, _, _ := r.location(false)
	if err := vault.Put(dir, bound, "test-rotated-outside-beacon"); err != nil {
		t.Fatal(err)
	}
	statuses := ActionSlotStatuses(dir, []ActionSlot{r, other, moved})
	if statuses[0] != "stored, not confirmed" || statuses[1] != "saved" || statuses[2] != "not_saved" {
		t.Fatalf("rotation changed the wrong slot statuses: %v", statuses)
	}
	if err := w.Seal(dir, write, key); err != nil {
		t.Fatal(err)
	}
	if got, err := UnsealActionWrite(dir, b, key); err != nil || !got.Same(write) {
		t.Fatal("legacy write binding did not open the default named slot")
	} else {
		got.Clear()
	}
	xToken, _ := FromString("test-actions-token")
	defer xToken.Clear()
	if err := x.Seal(dir, xToken, key); err != nil {
		t.Fatal(err)
	}
	if got, err := x.Unseal(dir, key); err != nil || !got.Same(xToken) {
		t.Fatal("named write slot did not open")
	} else {
		got.Clear()
	}
	wrong := x
	wrong.Kind = "github.write"
	if got, err := wrong.Unseal(dir, key); err == nil || !got.Empty() {
		t.Fatal("sealed named slot opened for another kind")
	}
	if err := vault.RemoveWriteCredentials(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "write-example-actions.sealed")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("named write slot survived vault reset: %v", err)
	}
}
