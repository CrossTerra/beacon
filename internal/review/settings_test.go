package review

import (
	"strings"
	"testing"
)

func TestSettingsShowsUnconfirmedProviderSlot(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	s.actions.CredentialTargets = func() []CredentialTarget {
		return []CredentialTarget{{Service: "github-read", Slot: "github-read", Kind: "github.read",
			Origin: "https://api.github.com", Account: "github:user:123", Status: "stored, not confirmed"}}
	}
	page := getPage(t, s, cookie, "/settings")
	if !strings.Contains(page, "Set github-read") || !strings.Contains(page, "stored, not confirmed") {
		t.Fatal(page)
	}
}
