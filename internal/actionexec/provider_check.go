package actionexec

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
)

// GitHubEnterpriseMinimum describes the oldest Enterprise metadata fixture we exercise.
const GitHubEnterpriseMinimum = "3.17.0"

var enterpriseVersion = regexp.MustCompile(`^([0-9]{1,4})\.([0-9]{1,4})\.([0-9]{1,4})(?:-hotpatch\.[0-9]{1,4})?$`)

func meetsEnterpriseMinimum(version string) bool {
	have := enterpriseVersion.FindStringSubmatch(version)
	if have == nil {
		return false
	}
	min := strings.Split(GitHubEnterpriseMinimum, ".")
	for i, part := range min {
		a, _ := strconv.Atoi(have[i+1])
		b, _ := strconv.Atoi(part)
		if a != b {
			return a > b
		}
	}
	return true
}

// CheckLiveGitHub uses the same binding, identity checks, guarded HTTP client and bounded reads as
// the action service. It neither opens a write slot nor attempts to prove write permissions.
func CheckLiveGitHub(ctx context.Context, dir string, s *GitHubSettings, transport func([]string) http.RoundTripper) (problems, warnings []ConfigProblem) {
	if s == nil {
		return nil, nil
	}
	b, err := s.binding()
	if err != nil {
		return []ConfigProblem{{"/github", "invalid_binding", "Correct the GitHub binding before checking it live."}}, nil
	}
	p := newProvider(b, dir, time.Now, transport, newBudget(120, 2))
	read, leave, err := p.readCredential(ctx, p.preflight, true)
	if err != nil {
		return []ConfigProblem{{"/github", "credential_unavailable", "Save the github-read slot in Settings → Provider credentials."}}, nil
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	a := githubAPI{p, read, p.preflight}
	if _, err := a.identify(ctx, s.UserID); err != nil {
		r := approval.Refusal{Code: "unavailable"}
		_ = errors.As(err, &r)
		problems = append(problems, ConfigProblem{"/github/user_id", r.Code, "Use a personal token for the configured GitHub user and check its access."})
	}
	if strings.HasSuffix(b.Origin, "/api/v3") {
		var meta struct {
			InstalledVersion string `json:"installed_version"`
		}
		res, err := p.call(ctx, read, p.preflight, http.MethodGet, "/meta", nil, nil)
		if err != nil || res.decode(&meta) != nil || !meetsEnterpriseMinimum(meta.InstalledVersion) {
			warnings = append(warnings, ConfigProblem{"/github/origin", "host_version_untested", "The Enterprise Server version is unknown or below the metadata fixture minimum (" + GitHubEnterpriseMinimum + ")."})
		}
	}
	if s.WebOrigin == "" && s.Origin != "https://api.github.com" {
		warnings = append(warnings, ConfigProblem{"/github/web_origin", "web_origin_missing", "No web links can be built for this host without a web origin."})
	}
	return problems, warnings
}

type ProviderSlot struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Status string `json:"status"`
}

func (c ProviderConfig) Slots(dir string) []ProviderSlot {
	if c.settings.GitHub == nil {
		return nil
	}
	b, _ := c.settings.GitHub.binding()
	var out []ProviderSlot
	for _, s := range githubSlots(b) {
		out = append(out, ProviderSlot{s.Name, s.Kind, s.SaveStatus(dir)})
	}
	return out
}

func githubSlots(b vault.Binding) []keychain.ActionSlot {
	return []keychain.ActionSlot{{Name: "github-read", Kind: "github.read", Binding: b}, {Name: "github-write", Kind: "github.write", Binding: b}}
}

func (p *Providers) SaveSlot(ctx context.Context, name string, token keychain.Secret, key []byte) error {
	if p == nil || p.github == nil || !keychain.ActionToken(token) || len(key) != 32 {
		return refusal("credential_unavailable")
	}
	var target keychain.ActionSlot
	for _, slot := range githubSlots(p.github.binding) {
		if slot.Name == name {
			target = slot
		}
	}
	if target.Name == "" {
		return refusal("not_configured")
	}
	if !keychain.PersonalGitHubPAT(token) {
		return refusal("not_personal_token")
	}
	var compare []vault.Binding
	if name == "github-read" {
		compare = append(compare, p.github.binding)
	}
	if p.slack != nil {
		compare = append(compare, p.slack.binding)
	}
	for _, b := range compare {
		other, err := keychain.UnsealActionWrite(p.github.dir, b, key)
		same := err == nil && other.Same(token)
		other.Clear()
		if same {
			return refusal("credential_reused")
		}
	}
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	leave, err := p.github.preflight.enter()
	if err != nil {
		return err
	}
	defer leave()
	a := githubAPI{p.github.provider, token, p.github.preflight}
	if _, err := a.identify(ctx, p.github.user); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return refusal("unavailable")
	}
	if name == "github-read" {
		err = target.StoreRead(p.github.dir, token)
	} else {
		err = target.Seal(p.github.dir, token, key)
	}
	if errors.Is(err, vault.ErrCredentialReused) {
		return refusal("credential_reused")
	}
	if err != nil {
		return refusal("credential_unavailable")
	}
	return nil
}
