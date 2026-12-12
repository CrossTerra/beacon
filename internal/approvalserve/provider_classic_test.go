package approvalserve

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
)

func TestClassicGitHubWriteTokenNeedsRepoScope(t *testing.T) {
	dir := options(t).StateDir
	seedFastVault(t, dir)
	scopes := map[string]string{}
	var users int
	providers, err := actionexec.New(actionexec.Settings{GitHub: &actionexec.GitHubSettings{Origin: "https://github.fixture.test", UserID: 123}}, dir, time.Now, func([]string) http.RoundTripper {
		return transportFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet || r.URL.Path != "/user" {
				t.Errorf("saving a slot read %s %s", r.Method, r.URL.Path)
				return fixtureTransportAnswer(404, "{}")
			}
			users++
			res, err := fixtureTransportAnswer(200, `{"id":123,"login":"fixture-user","type":"User"}`)
			if value, ok := scopes[r.Header.Get("Authorization")]; ok {
				res.Header.Set("X-OAuth-Scopes", value)
			}
			return res, err
		})
	})
	must(t, err)
	j, err := approval.OpenJournal(dir, time.Now(), "") // saves require the instance this holds
	must(t, err)
	defer j.Close()
	key := make([]byte, 32)
	save := func(slot, token, scope string, present bool) error {
		t.Helper()
		if present {
			scopes["Bearer "+token] = scope
		}
		s, err := keychain.FromString(token)
		must(t, err)
		defer s.Clear()
		_, err = providers.SaveSlotWithStatus(t.Context(), slot, s, key)
		return err
	}
	// The read slot is unchanged: a classic read token is not checked for repo.
	must(t, save("github-read", "ghp_fixtureClassicRead", "read:org", true))
	for i, tc := range []struct {
		name, scope string
		present     bool
	}{
		{"no scopes header", "", false}, {"empty scopes", "", true}, {"public repositories only", "public_repo, read:org", true},
		{"narrower repo scope", "repo:status, repo_deployment", true},
	} {
		var refused approval.Refusal
		if err := save("github-write", "ghp_fixtureClassicWrite"+string(rune('A'+i)), tc.scope, tc.present); !errors.As(err, &refused) || refused.Code != "missing_scope" {
			t.Fatalf("%s: classic write token without repo was not refused: %v", tc.name, err)
		}
	}
	if got := slotStatus(providers.CredentialTargets(), "github-write"); got != "not_saved" {
		t.Fatalf("a refused classic token was sealed: %s", got)
	}
	must(t, save("github-write", "ghp_fixtureClassicWriteRepo", "read:org, repo, workflow", true))
	must(t, save("github-write", "github_pat_fixture_fine_grained_write", "", false))
	if users != 7 {
		t.Fatalf("each save should verify the account once, got %d", users)
	}
}

func slotStatus(targets []actionexec.CredentialTarget, slot string) string {
	for _, target := range targets {
		if target.Slot == slot {
			return target.Status
		}
	}
	return ""
}
