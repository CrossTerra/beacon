package actionexec

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"regexp"
	"slices"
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
	if s.EnterpriseSetupOnly() {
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
	var slots []keychain.ActionSlot
	if c.settings.GitHub != nil {
		b, _ := c.settings.GitHub.binding()
		slots = githubSlots(b, c.settings.GitHub.WorkflowDispatch)
	}
	if c.settings.HubSpot != nil {
		b, _ := c.settings.HubSpot.binding()
		slots = append(slots, hubSpotSlots(b)...)
	}
	var out []ProviderSlot
	statuses := keychain.ActionSlotStatuses(dir, slots)
	for i, s := range slots {
		out = append(out, ProviderSlot{s.Name, s.Kind, statuses[i]})
	}
	return out
}

func githubSlots(b vault.Binding, workflows []WorkflowSettings) []keychain.ActionSlot {
	kinds := map[string]string{defaultWorkflowRead: "github.read", "github-write": "github.write"}
	for _, workflow := range workflows {
		read, write := workflow.ReadSlot, workflow.WriteSlot
		if read == "" {
			read = defaultWorkflowRead
		}
		if write == "" {
			write = defaultWorkflowWrite
		}
		kinds[read] = "github.read"
		kinds[write] = "github.actions"
	}
	slots := make([]keychain.ActionSlot, 0, len(kinds))
	for _, name := range slices.Sorted(maps.Keys(kinds)) {
		slots = append(slots, keychain.ActionSlot{Name: name, Kind: kinds[name], Binding: b})
	}
	return slots
}

func (p *Providers) SaveSlot(ctx context.Context, name string, token keychain.Secret, key []byte) error {
	_, err := p.SaveSlotWithStatus(ctx, name, token, key)
	return err
}

func (p *Providers) SaveSlotWithStatus(ctx context.Context, name string, token keychain.Secret, key []byte) (string, error) {
	if p != nil && p.hubSpot != nil && (name == hubReadSlot || name == hubWriteSlot) {
		return p.hubSpot.saveSlot(ctx, name, token, key)
	}
	if p == nil || p.github == nil || !keychain.ActionToken(token) || len(key) != 32 {
		return "", refusal("credential_unavailable")
	}
	index := slices.IndexFunc(p.githubSlots, func(slot keychain.ActionSlot) bool { return slot.Name == name })
	if index < 0 {
		return "", refusal("not_configured")
	}
	target := p.githubSlots[index]
	if !keychain.PersonalGitHubPAT(token) {
		return "", refusal("not_personal_token")
	}
	if target.Kind == "github.actions" && !p.githubAllowClassic && !keychain.FineGrainedGitHubPAT(token) {
		return "", refusal("not_fine_grained_token")
	}
	for _, slot := range p.githubSlots {
		if slot.Name == name || slot.Kind == "github.read" {
			continue // the unattended vault checks all read credentials separately
		}
		other, err := slot.Unseal(p.github.dir, key)
		same := err == nil && other.Same(token)
		other.Clear()
		if same {
			return "", refusal("credential_reused")
		}
	}
	if p.slack != nil {
		other, err := keychain.UnsealActionWrite(p.github.dir, p.slack.binding, key)
		same := err == nil && other.Same(token)
		other.Clear()
		if same {
			return "", refusal("credential_reused")
		}
	}
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	leave, err := p.github.preflight.enter()
	if err != nil {
		return "", err
	}
	defer leave()
	a := githubAPI{p.github.provider, token, p.github.preflight}
	_, headers, err := a.identifyHeaders(ctx, p.github.user)
	if err != nil {
		return "", err
	}
	// A classic write token must carry repo so it can read Bugbot's check runs on
	// private repositories. Fine-grained tokens have no OAuth scopes to check.
	if target.Kind == "github.write" && !keychain.FineGrainedGitHubPAT(token) && !classicRepoScope(headers) {
		return "", refusal("missing_scope")
	}
	if ctx.Err() != nil {
		return "", refusal("unavailable")
	}
	var status string
	if target.Kind == "github.read" {
		status, err = target.StoreReadWithStatus(p.github.dir, token)
	} else {
		status, err = target.SealWithStatus(p.github.dir, token, key)
	}
	if errors.Is(err, vault.ErrCredentialReused) {
		return "", refusal("credential_reused")
	}
	if err != nil {
		return "", refusal("credential_unavailable")
	}
	return status, nil
}
