package approvalserve

import (
	"testing"

	"github.com/CrossTerra/beacon/internal/review"
)

func TestCredentialStatusReaderReturnsLastSnapshotWhileBusy(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var reads int
	cache := newCredentialStatusCache([]review.CredentialTarget{{Slot: "github-read", Status: "not_checked"}}, func() []review.CredentialTarget {
		reads++
		if reads == 2 {
			close(entered)
			<-release
		}
		return []review.CredentialTarget{{Slot: "github-read", Status: "saved"}}
	})
	if got := cache.refresh()[0].Status; got != "saved" {
		t.Fatalf("first read: %q", got)
	}
	done := make(chan []review.CredentialTarget, 1)
	go func() { done <- cache.refresh() }()
	<-entered
	if got := cache.refresh()[0].Status; got != "saved" {
		t.Errorf("concurrent read did not get the latest completed status: %q", got)
	}
	cache.saved("github-read", "unconfirmed")
	if got := cache.snapshot()[0].Status; got != "unconfirmed" {
		t.Errorf("save did not update the snapshot: %q", got)
	}
	close(release)
	if got := (<-done)[0].Status; got != "unconfirmed" {
		t.Fatalf("in-flight read overwrote the save: %q", got)
	}
}
