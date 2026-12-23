// Package actionexec implements the Go service's approval handlers. The collector does not use these clients.
package actionexec

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/pairing"
	"github.com/CrossTerra/beacon/internal/prgates"
	"github.com/CrossTerra/beacon/internal/vault"
)

const settingsName = "action-providers.json"

const SignalMCPPath = "/mcp"

func SignalMCPEgress(origin string) (egress.Host, error) {
	host, err := approval.RecordEgress(origin)
	if err != nil {
		return host, err
	}
	routes := append(pairing.IdentityRoutes(), "POST "+SignalMCPPath)
	return host.WithRoutes("beacon mcp: assistant verification and app JSON-RPC", routes), nil
}

type Settings struct {
	GitHub                *GitHubSettings   `json:"github"`
	Slack                 *SlackSettings    `json:"slack"`
	Google                *GoogleSettings   `json:"google,omitempty"`
	HubSpot               *HubSpotSettings  `json:"hubspot,omitempty"`
	Signal                *SignalSettings   `json:"signal"`
	WindowStartsPerHour   *int              `json:"window_starts_per_hour,omitempty"`
	WindowStartsPerMinute *int              `json:"window_starts_per_minute,omitempty"`
	WindowRetrySeconds    *int              `json:"window_preflight_retry_seconds,omitempty"`
	ApprovalNotices       *bool             `json:"approval_notices,omitempty"`
	WindowEndingNotice    bool              `json:"window_ending_notice,omitempty"`
	GmailSendsPerHour     *int              `json:"gmail_sends_per_hour,omitempty"`
	HubSpotDraftsPerHour  *int              `json:"hubspot_drafts_per_hour,omitempty"`
	SignalRecordActions   []approval.Action `json:"signal_record_actions,omitempty"`
}

func (s Settings) ApprovalNoticesEnabled() bool {
	return s.ApprovalNotices == nil || *s.ApprovalNotices
}

func (s Settings) GmailHourlyLimit() int {
	if s.GmailSendsPerHour == nil {
		return approval.DefaultGmailSendsPerHour
	}
	return *s.GmailSendsPerHour
}

func (s Settings) HubSpotHourlyLimit() int {
	if s.HubSpotDraftsPerHour == nil {
		return approval.DefaultHubSpotDraftsPerHour
	}
	return *s.HubSpotDraftsPerHour
}

// WindowHourlyLimit resolves the runtime default without writing it into settings.
func (s Settings) WindowHourlyLimit() int {
	if s.WindowStartsPerHour == nil {
		return approval.DefaultWindowStartsPerHour
	}
	return *s.WindowStartsPerHour
}

func (s Settings) WindowMinuteLimit() int {
	if s.WindowStartsPerMinute == nil {
		return approval.DefaultWindowStartsPerMinute
	}
	return *s.WindowStartsPerMinute
}

func (s Settings) WindowPreflightRetrySeconds() int {
	if s.WindowRetrySeconds == nil {
		return approval.DefaultWindowPreflightRetrySeconds
	}
	return *s.WindowRetrySeconds
}

type GitHubSettings struct {
	Origin             string `json:"origin"`
	WebOrigin          string `json:"web_origin,omitempty"`
	UserID             int64  `json:"user_id"`
	RequireFineGrained *bool  `json:"require_fine_grained,omitempty"`
	// IntakeRepositories narrows display-only PR reads; an omitted or empty list allows any pinned PR.
	IntakeRepositories []string `json:"intake_repositories,omitempty"`
	// PRCreateRepositories explicitly enables PR creation for the listed repositories only.
	PRCreateRepositories []string `json:"pr_create_repositories,omitempty"`
	// WorkflowDispatch is validated configuration only. No handler consumes it yet.
	WorkflowDispatch []WorkflowSettings `json:"workflow_dispatch,omitempty"`
}

const slackOrigin = "https://slack.com"

type SlackSettings struct {
	Workspace string `json:"workspace"`
	UserID    string `json:"user_id"`
}

func (s SlackSettings) binding() (vault.Binding, error) {
	if !slackID.MatchString(s.Workspace) || !slackUserID.MatchString(s.UserID) {
		return vault.Binding{}, errSettings
	}
	return vault.Binding{Service: "slack", Origin: slackOrigin, Account: "slack:user:" + s.UserID, Workspace: s.Workspace}, nil
}

var (
	errSettings  = errors.New("invalid action-providers.json")
	originSyntax = regexp.MustCompile(githubOriginPattern)
)

func validGitHubOrigin(origin string, api bool) bool {
	if !originSyntax.MatchString(origin) {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || !api && u.Path != "" {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 || strconv.FormatUint(port, 10) != u.Port() {
			return false
		}
	}
	for _, part := range strings.Split(u.Hostname(), ".") {
		if part == "" || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
	}
	return true
}

func (s GitHubSettings) binding() (vault.Binding, error) {
	if !validGitHubOrigin(s.Origin, true) || s.WebOrigin != "" && !validGitHubOrigin(s.WebOrigin, false) || s.UserID <= 0 || s.UserID > 1<<53-1 {
		return vault.Binding{}, errSettings
	}
	return vault.Binding{Service: "github", Origin: s.Origin, Account: "github:user:" + strconv.FormatInt(s.UserID, 10)}, nil
}

// EnterpriseSetupOnly reports whether this API address can be used for setup
// and checks but not the merge or pull request creation handlers.
func (s GitHubSettings) EnterpriseSetupOnly() bool { return strings.HasSuffix(s.Origin, "/api/v3") }

func LoadSettings(dir string) (Settings, error) {
	s, _, err := loadProviderSettings(dir)
	if err != nil {
		return Settings{}, err
	}
	return mergePreparedSettings(dir, s)
}

// LoadRuntimeSettings returns problems for startup diagnostics. A broken adapter is
// disabled independently; a file-level error still refuses service startup.
func LoadRuntimeSettings(dir string) (Settings, ProviderConfig, error) {
	c := ReadProviderConfig(ProviderConfigPath(dir))
	c.body = nil // runtime diagnostics do not need the editable document
	if c.invalid {
		return Settings{}, c, errSettings
	}
	s, err := mergePreparedSettings(dir, c.settings)
	return s, c, err
}

func mergePreparedSettings(dir string, s Settings) (Settings, error) {
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p != nil && s.Signal != nil {
		return Settings{}, errSettings
	}
	if p != nil {
		s.Signal = &SignalSettings{Origin: p.Origin, Actor: p.ApprovalActor, Person: p.Person, Handle: p.Handle, prepared: p}
	}
	return s, nil
}

// UnboundSettingsDigest validates the existing provider settings without merging any Signal
// preparation. A legacy Signal binding, even one with no key, is not an unbound installation.
func UnboundSettingsDigest(dir string) ([32]byte, error) {
	s, digest, err := loadProviderSettings(dir)
	if err != nil || s.Signal != nil {
		return [32]byte{}, errors.New("offline setup requires valid provider settings without a legacy Signal binding")
	}
	return digest, nil
}

func loadProviderSettings(dir string) (Settings, [32]byte, error) {
	c := ReadProviderConfig(ProviderConfigPath(dir))
	if c.invalid {
		return Settings{}, c.digest, errSettings
	}
	return c.settings, c.digest, nil
}

func (s Settings) check() error {
	for i, action := range s.SignalRecordActions {
		if !action.ValidSignalRecordOptIn() || slices.Contains(s.SignalRecordActions[:i], action) {
			return errSettings
		}
	}
	if n := s.GmailHourlyLimit(); n < 1 || n > approval.MaxGmailSendsPerHour {
		return errSettings
	}
	if n := s.HubSpotHourlyLimit(); n < 1 || n > approval.MaxHubSpotDraftsPerHour {
		return errSettings
	}
	if s.HubSpot != nil {
		if _, err := s.HubSpot.binding(); err != nil {
			return err
		}
	}
	if n := s.WindowStartsPerHour; n != nil && (*n < 1 || *n > approval.MaxWindowStartsPerHour) {
		return errSettings
	}
	if n := s.WindowMinuteLimit(); n < 1 || n > approval.MaxWindowStartsPerMinute {
		return errSettings
	}
	if !approval.ValidWindowPreflightRetrySeconds(s.WindowPreflightRetrySeconds()) {
		return errSettings
	}
	if s.GitHub != nil {
		if _, err := s.GitHub.binding(); err != nil {
			return err
		}
		for _, repos := range [][]string{s.GitHub.IntakeRepositories, s.GitHub.PRCreateRepositories} {
			for _, repo := range repos {
				if !approval.MergeRepository(repo) {
					return errSettings
				}
			}
		}
	}
	if s.Slack != nil {
		if _, err := s.Slack.binding(); err != nil {
			return err
		}
	}
	if s.Google != nil && !s.Google.valid() {
		return errSettings
	}
	if s.Signal != nil {
		if _, err := s.Signal.identity(); err != nil {
			return err
		}
	}
	return nil
}

// Hosts is the same list used to guard each client. It reads no credentials.
func (s Settings) Hosts() []egress.Host {
	var hosts []egress.Host
	if s.GitHub != nil {
		u, _ := url.Parse(s.GitHub.Origin)
		purpose := "Go approvals: GitHub account validation, background PR labels, github.merge reads and one approved merge; beacon_pr_status read-only gate evaluation"
		const repo = "/repos/{owner}/{repo}"
		const pull = repo + "/pulls/{number}"
		routes := []string{
			"GET /user", "GET " + pull, "GET " + pull + "/reviews", "PUT " + pull + "/merge",
			"GET " + repo + "/rules/branches/{base}", "GET " + repo + "/branches/{ref}",
			"GET " + repo + "/commits/{sha}/check-runs", "GET " + repo + "/commits/{sha}/status",
			"GET " + repo + "/actions/runs", "POST " + prgates.GraphQLPath,
		}
		if u.Path == "/api/v3" {
			purpose = "GitHub Enterprise Server: provider identity and version checks"
			routes = []string{"GET /api/v3/user", "GET /api/v3/meta"}
			hosts = append(hosts, (egress.Host{Address: egress.Address(u)}).WithRoutes(purpose, routes))
		} else {
			if len(s.GitHub.PRCreateRepositories) != 0 {
				purpose += "; github.pr.create repository, branch, open PR and compare reads and one approved PR creation"
				routes = append(routes, "GET "+repo, "GET "+repo+"/pulls", "GET "+repo+"/compare/{base_sha}...{head_sha}", "POST "+repo+"/pulls")
			}
			hosts = append(hosts, (egress.Host{Address: egress.Address(u)}).WithRoutes(purpose, routes))
		}
	}
	if s.Slack != nil {
		u, _ := url.Parse(slackOrigin)
		hosts = append(hosts, egress.Host{Address: egress.Address(u),
			Purpose: "Go approvals: Slack account validation, slack.post reads and one approved post"})
	}
	if s.Google != nil {
		hosts = append(hosts, googleActionHosts()...)
	}
	if s.HubSpot != nil {
		hosts = append(hosts, hubSpotHosts()...)
	}
	if s.Signal != nil {
		if host, err := approval.RecordEgress(s.Signal.Origin); err == nil {
			questions, _ := approval.QuestionEgress(s.Signal.Origin) // same validated origin
			playbook, _ := approval.PlaybookEgress(s.Signal.Origin)
			pair, _ := pairing.SignalPairingEgress(s.Signal.Origin)
			mcp, _ := SignalMCPEgress(s.Signal.Origin)
			capabilities, _ := approval.CapabilitiesEgress(s.Signal.Origin)
			hosts = append(hosts, egress.Sorted([]egress.Host{host, pair, mcp, questions, playbook, capabilities})...)
		}
	}
	return hosts
}

// Handler is the seam at a durable passkey-approved start. A local handler can use the same seam
// without opening provider credentials or implementing provider read-back.
type Handler interface {
	Resolve(context.Context, approval.Proposal) (approval.Resolved, error)
	// Unlock is called only with the data key from a verified assertion, before anything is started.
	// A local handler can return an empty secret without opening any write credential.
	Unlock(*approval.Frozen, []byte) (keychain.Secret, error)
	Run(context.Context, *approval.Journal, approval.View, keychain.Secret) error
}

type ReadBack interface {
	Reconcile(context.Context, *approval.Journal, string) error
	Due(approval.View) bool
}

// Providers is immutable once serving. No request can change the configured origins or accounts.
type Providers struct {
	github             *mergeHandler
	githubSetupOnly    bool
	githubSlots        []keychain.ActionSlot
	githubAllowClassic bool
	prStatus           *budget
	prCreate           *prCreateHandler
	slack              *postHandler
	google             *GoogleActions
	gmail              *gmailHandler
	gmailLimit         int
	hubSpot            *hubSpotHandler
	hubSpotLimit       int
	loopIntake         *budget
	loopEngine         *budget
	loopGates          *budget
}

// New constructs guarded clients without making a request. transport is an injection point for fakes.
func New(s Settings, dir string, now func() time.Time, transport func([]string) http.RoundTripper) (*Providers, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	preflight := newBudget(120, 2)
	p := &Providers{gmailLimit: s.GmailHourlyLimit(), hubSpotLimit: s.HubSpotHourlyLimit(), loopIntake: newBudget(120, 2), loopEngine: newBudget(600, 2),
		loopGates: newBudget(120, 1)}
	if s.GitHub != nil {
		b, _ := s.GitHub.binding()
		p.github = &mergeHandler{provider: newProvider(b, dir, now, transport, preflight), user: s.GitHub.UserID, mergePoll: newBudget(120, 1)}
		p.githubSetupOnly = s.GitHub.EnterpriseSetupOnly()
		p.githubSlots = githubSlots(b, s.GitHub.WorkflowDispatch)
		p.githubAllowClassic = s.GitHub.RequireFineGrained != nil && !*s.GitHub.RequireFineGrained
		p.prStatus = newBudget(120, 1)
		if !p.githubSetupOnly && len(s.GitHub.PRCreateRepositories) != 0 {
			p.prCreate = &prCreateHandler{provider: p.github.provider, user: s.GitHub.UserID,
				repos: make(map[string]bool), intake: newBudget(120, 2)}
			for _, repo := range s.GitHub.PRCreateRepositories {
				p.prCreate.repos[strings.ToLower(repo)] = true
			}
		}
		labelClient := *p.github.client
		if transport == nil {
			u, _ := url.Parse(b.Origin)
			labelClient.Transport = egress.SingleRequestTransport([]string{egress.Address(u)})
		}
		p.github.labelClient = &labelClient
		p.github.labelRepos = make(map[string]bool)
		for _, repo := range s.GitHub.IntakeRepositories {
			p.github.labelRepos[strings.ToLower(repo)] = true
		}
	}
	if s.Slack != nil {
		b, _ := s.Slack.binding()
		p.slack = &postHandler{provider: newProvider(b, dir, now, transport, preflight), user: s.Slack.UserID,
			intake: newBudget(120, 2), intakePerPeer: 30}
	}
	if s.Google != nil {
		p.google = newGoogleActions(*s.Google, dir, transport)
		p.gmail = newGmailHandler(p.google, s.Signal, now, preflight)
	}
	if s.HubSpot != nil {
		p.hubSpot = newHubSpotHandler(*s.HubSpot, dir, now, transport, preflight)
	}
	return p, nil
}

// GoogleActions exposes settings and diagnostics, never a window binding.
func (p *Providers) GoogleActions() *GoogleActions { return p.google }

func (p *Providers) GmailHourlyLimit() int { return p.gmailLimit }

func (p *Providers) HubSpotHourlyLimit() int { return p.hubSpotLimit }

func (p *Providers) HubSpotIntake() func(context.Context, approval.Request) (approval.HubSpotPlacement, error) {
	if p.hubSpot == nil {
		return nil
	}
	return p.hubSpot.place
}

func (p *Providers) GmailIntake() func(context.Context, approval.Request) (approval.GmailPlacement, error) {
	if p.gmail == nil {
		return nil
	}
	return p.gmail.place
}

func (p *Providers) PRCreateIntake() func(context.Context, approval.Request) error {
	if p == nil || p.prCreate == nil {
		return nil
	}
	return p.prCreate.validateIntake
}

// SetDiagnostics configures a fixed local diagnostic before serving. Report at most once
// per service run: failed vault reads do not spend the provider quota.
func (p *Providers) SetDiagnostics(w io.Writer) {
	if w == nil {
		return
	}
	logger := log.New(w, "", 0)
	var reported atomic.Bool
	report := func() {
		if reported.CompareAndSwap(false, true) {
			logger.Print("review_preflight_credential_panic")
		}
	}
	if p.github != nil {
		p.github.reportCredentialPanic = report
	}
	if p.slack != nil {
		p.slack.reportCredentialPanic = report
	}
	if p.hubSpot != nil {
		p.hubSpot.reportCredentialPanic = report
	}
}

func (p *Providers) Handlers() map[approval.Action]Handler {
	h := make(map[approval.Action]Handler)
	if p != nil && p.github != nil && !p.githubSetupOnly {
		h[approval.Merge] = p.github
	}
	if p != nil && p.prCreate != nil {
		h[approval.PRCreate] = p.prCreate
	}
	if p != nil && p.slack != nil {
		h[approval.Post] = p.slack
	}
	if p != nil && p.gmail != nil {
		h[approval.GmailSend] = p.gmail
	}
	if p != nil && p.hubSpot != nil {
		h[approval.HubSpotDraft] = p.hubSpot
	}
	return h
}

func (p *Providers) SlackIntake() func(context.Context, approval.Request, string) (approval.SlackPlacement, error) {
	if p == nil || p.slack == nil {
		return nil
	}
	return p.slack.place
}

type CredentialTarget struct {
	Service, Origin, Account, Workspace string
	Slot, Kind, Status                  string
}

func (p *Providers) Targets() []CredentialTarget {
	return p.targets(false)
}

func (p *Providers) CredentialTargets() []CredentialTarget {
	return p.targets(true)
}

func (p *Providers) targets(readStatus bool) []CredentialTarget {
	var out []CredentialTarget
	if p != nil && p.github != nil {
		out = append(out, slotTargets(p.github.dir, p.githubSlots, readStatus)...)
	}
	if p != nil && p.slack != nil {
		b := p.slack.binding
		out = append(out, CredentialTarget{Service: b.Service, Origin: b.Origin, Account: b.Account, Workspace: b.Workspace})
	}
	if p != nil && p.hubSpot != nil {
		out = append(out, slotTargets(p.hubSpot.dir, p.hubSpot.slots, readStatus)...)
	}
	return out
}

func slotTargets(dir string, slots []keychain.ActionSlot, readStatus bool) []CredentialTarget {
	statuses := make([]string, len(slots))
	if readStatus {
		statuses = keychain.ActionSlotStatuses(dir, slots)
	} else {
		for i := range statuses {
			statuses[i] = "not_checked"
		}
	}
	out := make([]CredentialTarget, 0, len(slots))
	for i, s := range slots {
		b := s.Binding
		out = append(out, CredentialTarget{Service: s.Name, Origin: b.Origin, Account: b.Account, Workspace: b.Workspace, Slot: s.Name, Kind: s.Kind, Status: statuses[i]})
	}
	return out
}

// WindowTokens unseals only configured GitHub and Slack bindings, even for an empty sheet. It consumes the
// key immediately after the last unseal and applies the ordinary token checks before returning.
// The caller owns the returned secrets and must clear them.
func (p *Providers) WindowTokens(key []byte) (map[approval.Action]keychain.Secret, error) {
	defer clear(key)
	if len(key) != 32 {
		return nil, refusal("credential_unavailable")
	}
	providers := map[approval.Action]*provider{}
	if p != nil && p.github != nil && !p.githubSetupOnly {
		providers[approval.Merge] = p.github.provider
	}
	if p != nil && p.slack != nil {
		providers[approval.Post] = p.slack.provider
	}
	tokens := make(map[approval.Action]keychain.Secret, len(providers))
	good := false
	defer func() {
		if !good {
			for _, token := range tokens {
				token.Clear()
			}
		}
	}()
	for a, provider := range providers {
		token, err := provider.write(key)
		tokens[a] = token
		if err != nil {
			return nil, refusal("credential_unavailable")
		}
	}
	clear(key)
	for a, token := range tokens {
		if !providers[a].checkWrite(token) || a == approval.Post && !keychain.ActionSlackUserToken(token) {
			return nil, refusal("credential_unavailable")
		}
	}
	good = true
	return tokens, nil
}

// Save verifies both legacy Slack credentials before touching disk. The supplied data key comes from the separate settings
// assertion, never from the request's form fields.
func (p *Providers) Save(ctx context.Context, service string, read, write keychain.Secret, key []byte) error {
	if !keychain.ActionToken(read) || !keychain.ActionToken(write) || len(key) != 32 {
		return refusal("credential_unavailable")
	}
	if read.Same(write) {
		return refusal("same_credential")
	}
	if p != nil && p.slack != nil && service == "slack" {
		return p.slack.save(ctx, read, write, key)
	}
	return refusal("not_configured")
}
