// Package config reads and writes Beacon's one config file. Secrets are never in it.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/source"
)

// Mode says whether `beacon run` sends.
type Mode string

const (
	// DryRun collects and decides, prints what would be sent, and contacts no Signal host.
	DryRun Mode = "dry-run"
	// Send appends to the outbox and sends while this instance holds the lease.
	Send Mode = "send"
)

// Defaults.
const (
	DefaultLeasePeriod  = 15 * time.Minute
	DefaultPollInterval = time.Minute
)

// Config is the parsed config file. Relative paths are resolved against the file's directory.
type Config struct {
	Signal  Signal   `yaml:"signal"`
	Person  Person   `yaml:"person"`
	Rules   string   `yaml:"rules"`
	State   string   `yaml:"state"`
	Mode    Mode     `yaml:"mode"`
	Lease   Lease    `yaml:"lease,omitempty"`
	Poll    Duration `yaml:"poll_interval,omitempty"`
	Sources []Source `yaml:"sources"`
	// Seal raises items to owner on the machine (DEC-33).
	Seal Seal `yaml:"seal,omitempty"`

	// Path is the file the config was read from.
	Path string `yaml:"-"`
	// RulesSHA256 is the exact rules file digest in a sealed paired config (DEC-66).
	RulesSHA256 string `yaml:"rules_sha256,omitempty"`
	// ManagedSeal is the verified paired config header, not a config setting.
	ManagedSeal string `yaml:"-"`
}

// Signal names the Signal host and the keychain account holding its key.
type Signal struct {
	URL             string `yaml:"url"`
	KeychainAccount string `yaml:"keychain_account,omitempty"`
}

// Person is the one person this Beacon serves.
type Person struct {
	// Handle is the person's Signal actor, "@handle" or "act_…". Asks name it in `to` (DEC-27).
	Handle string `yaml:"handle"`
	// Identities maps a source name to the person's own identity there. `by` is set from it on own acts (DEC-27).
	Identities map[string]string `yaml:"identities,omitempty"`
}

// Seal configures the local raise (DEC-33). owner lists words, senders and labels that seal an item at owner.
type Seal struct {
	Owner seal.OwnerList `yaml:"owner,omitempty"`
}

// Lease configures the send lease (DEC-25).
type Lease struct {
	Period Duration `yaml:"period,omitempty"`
}

// Source enables one source. A credential is never a field here: `beacon source add` stores it in the keychain.
type Source struct {
	Kind string `yaml:"kind"`
	// Name is the source name items and rules use. It defaults to Kind.
	Name string `yaml:"name,omitempty"`
	// Path is a fixture file.
	Path string `yaml:"path,omitempty"`
	// Host is a GitHub API host, host or host:port. Empty means api.github.com.
	Host string `yaml:"host,omitempty"`
	// Repos are GitHub repositories, owner/name or owner/*.
	Repos []string `yaml:"repos,omitempty"`
	// Projects are Jira project keys. On a GitHub source they limit issue-key references (DEC-17).
	Projects []string `yaml:"projects,omitempty"`
	// Site is a Jira Cloud site label. The host is <site>.atlassian.net.
	Site string `yaml:"site,omitempty"`
	// Account is the Google account a Gmail, Calendar or Drive source reads, its primary address. Its grant is in the
	// keychain as google:<account>:client and google:<account>:refresh.
	Account string `yaml:"account,omitempty"`
	// Portal is the numeric HubSpot Hub ID; Objects optionally narrows which CRM types are collected.
	Portal       string            `yaml:"portal,omitempty"`
	Objects      []string          `yaml:"objects,omitempty"`
	Properties   []HubSpotProperty `yaml:"properties,omitempty"`
	UpcomingDays int               `yaml:"upcoming_days,omitempty"`
	// EmailText records consent for a managed Gmail source. A sealed rule is still required to read text.
	EmailText bool `yaml:"email_text,omitempty"`
	// Workspace and User are a Slack source's workspace (team) id and the token's user id. The token is in the
	// keychain as slack:<workspace>:<user>.
	Workspace string `yaml:"workspace,omitempty"`
	User      string `yaml:"user,omitempty"`
	// Channels are the Slack channels a Slack source reads: channel ids, and SlackMember for every channel the person
	// is a member of. `channels: member` is the same as `channels: [member]`.
	Channels SlackChannels `yaml:"channels,omitempty"`
	// Interval is how long the source's loop waits after a pass before the next (DEC-41). Zero is the kind's default.
	Interval Duration `yaml:"interval,omitempty"`
}

type HubSpotProperty struct {
	Object string `yaml:"object"`
	Name   string `yaml:"name"`
}

const HubSpotDefaultUpcomingDays = 60

// DefaultIntervals are each kind's interval when the config sets none (DEC-41). A fixture takes poll_interval.
var DefaultIntervals = map[string]time.Duration{
	"slack":    15 * time.Second,
	"gmail":    30 * time.Second,
	"github":   time.Minute,
	"jira":     time.Minute,
	"calendar": 2 * time.Minute,
	"drive":    2 * time.Minute,
	"hubspot":  2 * time.Minute,
}

// MinInterval is the shortest interval a source may set.
const MinInterval = time.Second

// SourceInterval is how long s's loop waits after a pass: its interval, else its kind's default, else poll_interval.
// A kind's default is at most half the lease period, as a set interval must be, so a pass renews the lease in time.
func (c *Config) SourceInterval(s Source) time.Duration {
	if s.Interval > 0 {
		return time.Duration(s.Interval)
	}
	if d, ok := DefaultIntervals[s.Kind]; ok {
		return min(d, c.LeasePeriod()/2)
	}
	return c.PollInterval()
}

// SlackMember in a Slack source's channels reads every public and private channel the person is a member of.
const SlackMember = "member"

// SlackChannels is a Slack source's channels: a list, or the single word member.
type SlackChannels []string

// UnmarshalYAML implements yaml.Unmarshaler: a scalar is a list of one.
func (c *SlackChannels) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		var s string
		if err := n.Decode(&s); err != nil {
			return err
		}
		*c = SlackChannels{s}
		return nil
	}
	var list []string
	if err := n.Decode(&list); err != nil {
		return err
	}
	*c = list
	return nil
}

// MarshalYAML implements yaml.Marshaler: [member] is written as member.
func (c SlackChannels) MarshalYAML() (any, error) {
	if len(c) == 1 && c[0] == SlackMember {
		return SlackMember, nil
	}
	return []string(c), nil
}

// Member reports whether the list holds member.
func (c SlackChannels) Member() bool {
	for _, v := range c {
		if v == SlackMember {
			return true
		}
	}
	return false
}

// IDs are the channel ids the list names.
func (c SlackChannels) IDs() []string {
	var out []string
	for _, v := range c {
		if v != SlackMember {
			out = append(out, v)
		}
	}
	return out
}

// GoogleKinds are the source kinds that share the Google grant.
var GoogleKinds = []string{"gmail", "calendar", "drive"}

// IsGoogle reports whether a source uses the Google grant.
func (s Source) IsGoogle() bool {
	switch s.Kind {
	case "gmail", "calendar", "drive":
		return true
	}
	return false
}

// SourceName is the name items and rules use.
func (s Source) SourceName() string {
	if s.Name != "" {
		return s.Name
	}
	return s.Kind
}

// Duration is a time.Duration written as "5m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

var (
	handlePattern   = regexp.MustCompile(`^(@[a-z0-9][a-z0-9_.-]*|act_[A-Za-z0-9_-]+)$`)
	repoPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	repoWildPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/\*$`)
	projectPattern  = regexp.MustCompile(`^[A-Z][A-Z0-9]+$`)
	sitePattern     = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	accountPattern  = regexp.MustCompile(`^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$`)
	hubspotID       = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	hubspotProperty = regexp.MustCompile(`^[a-z0-9_]{1,100}$`)
	hostPattern     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
	// Slack ids: a workspace is T… (E… on Enterprise Grid), a user U… or W…, a channel C….
	workspacePattern = regexp.MustCompile(`^[TE][A-Z0-9]{2,30}$`)
	slackUserPattern = regexp.MustCompile(`^[UW][A-Z0-9]{2,30}$`)
	channelPattern   = regexp.MustCompile(`^C[A-Z0-9]{2,30}$`)
)

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	c.Path = abs
	return c, nil
}

// Parse decodes and validates a config. Unknown keys are errors.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) validate() error {
	var errs []error
	if _, err := SignalURL(c.Signal.URL); err != nil {
		errs = append(errs, err)
	}
	if !handlePattern.MatchString(c.Person.Handle) {
		errs = append(errs, fmt.Errorf("person.handle %q is not @handle or act_…", c.Person.Handle))
	}
	for src, id := range c.Person.Identities {
		if !source.ValidName(src) {
			errs = append(errs, fmt.Errorf("person.identities: %q is not a source name", src))
		}
		if strings.HasPrefix(id, "mailto:") {
			errs = append(errs, fmt.Errorf("person.identities.%s: email identities are email:, not mailto: (DEC-27)", src))
		}
		if strings.HasPrefix(id, "signal:") || !strings.Contains(id, ":") || strings.ContainsAny(id, " \t") {
			errs = append(errs, fmt.Errorf("person.identities.%s: %q is not an outside identity", src, id))
		}
	}
	if c.Rules == "" {
		errs = append(errs, errors.New("rules: the path of the rules file is required"))
	}
	if c.State == "" {
		errs = append(errs, errors.New("state: the path of the state directory is required"))
	}
	switch c.Mode {
	case DryRun, Send:
	default:
		errs = append(errs, fmt.Errorf("mode %q is neither dry-run nor send", c.Mode))
	}
	if c.LeasePeriod() < time.Minute {
		errs = append(errs, errors.New("lease.period must be at least 1m"))
	}
	if c.PollInterval() <= 0 || c.PollInterval() > c.LeasePeriod()/2 {
		errs = append(errs, errors.New("poll_interval must be positive and at most half of lease.period, so the lease is renewed in time"))
	}
	if err := c.Seal.Owner.Validate(); err != nil {
		errs = append(errs, err)
	}
	names := map[string]int{}
	for i, s := range c.Sources {
		name := s.SourceName()
		if !source.ValidName(name) {
			errs = append(errs, fmt.Errorf("sources[%d]: name %q is invalid", i, name))
		} else if prev, ok := names[name]; ok {
			errs = append(errs, fmt.Errorf("sources[%d]: name %q is already used by sources[%d]", i, name, prev))
		} else {
			names[name] = i
		}
		if s.Interval != 0 && (time.Duration(s.Interval) < MinInterval || time.Duration(s.Interval) > c.LeasePeriod()/2) {
			errs = append(errs, fmt.Errorf("sources[%d]: interval must be at least %s and at most half of lease.period, so the lease is renewed in time", i, MinInterval))
		}
		if s.Kind != "slack" && s.slackKeys() {
			errs = append(errs, fmt.Errorf("sources[%d]: workspace, user and channels are for a slack source", i))
		}
		if s.EmailText && s.Kind != "gmail" {
			errs = append(errs, fmt.Errorf("sources[%d]: email_text is for a managed gmail source", i))
		}
		if s.Kind != "hubspot" && (s.Portal != "" || s.Objects != nil || s.Properties != nil || s.UpcomingDays != 0) {
			errs = append(errs, fmt.Errorf("sources[%d]: portal, objects, properties and upcoming_days are for a hubspot source", i))
		}
		switch s.Kind {
		case "slack":
			errs = append(errs, s.validateSlack(i)...)
			if !strings.HasPrefix(c.Person.Handle, "@") {
				errs = append(errs, fmt.Errorf("sources[%d]: a slack source needs person.handle as @handle: direct-message subjects carry it (DEC-10)", i))
			}
		case "fixture":
			if s.Path == "" {
				errs = append(errs, fmt.Errorf("sources[%d]: a fixture needs path", i))
			}
			if s.Host != "" || len(s.Repos) > 0 || len(s.Projects) > 0 || s.Site != "" || s.Account != "" {
				errs = append(errs, fmt.Errorf("sources[%d]: a fixture takes only kind, name and path", i))
			}
		case "github":
			errs = append(errs, s.validateGitHub(i)...)
		case "jira":
			errs = append(errs, s.validateJira(i)...)
		case "hubspot":
			if name != "hubspot" {
				errs = append(errs, fmt.Errorf("sources[%d]: HubSpot uses the source name hubspot for its fixed event keys", i))
			}
			if s.Path != "" || s.Host != "" || len(s.Repos) > 0 || len(s.Projects) > 0 || s.Site != "" {
				errs = append(errs, fmt.Errorf("sources[%d]: a hubspot source takes only kind, name, portal, account, objects, properties, upcoming_days and interval", i))
			}
			if err := ValidateHubSpot(s.Portal, s.Account, s.Objects, s.Properties, s.UpcomingDays); err != nil {
				errs = append(errs, fmt.Errorf("sources[%d]: %w", i, err))
			}
			if id, ok := c.Person.Identities[name]; ok && !ValidHubSpotIdentity(id) {
				errs = append(errs, fmt.Errorf("sources[%d]: identity must be hubspot:owner:<numeric ID>", i))
			}
		case "gmail", "calendar", "drive":
			if s.Path != "" || s.Host != "" || len(s.Repos) > 0 || len(s.Projects) > 0 || s.Site != "" {
				errs = append(errs, fmt.Errorf("sources[%d]: a %s source takes only kind, name and account; beacon source add google stores its grant", i, s.Kind))
			}
			if !accountPattern.MatchString(s.Account) {
				errs = append(errs, fmt.Errorf("sources[%d]: a %s source needs account, the Google account's address in lowercase", i, s.Kind))
			}
			if !strings.HasPrefix(c.Person.Handle, "@") {
				errs = append(errs, fmt.Errorf("sources[%d]: a %s source needs person.handle as @handle: personal subjects carry it (DEC-10)", i, s.Kind))
			}
		default:
			errs = append(errs, fmt.Errorf("sources[%d]: unknown kind %q", i, s.Kind))
		}
	}
	return errors.Join(errs...)
}

func ValidateHubSpot(portal, account string, kinds []string, properties []HubSpotProperty, upcomingDays int) error {
	if !hubspotID.MatchString(portal) {
		return errors.New("hubspot: portal must be the numeric Hub ID")
	}
	a, err := mail.ParseAddress(account)
	if err != nil || a.Name != "" || a.Address != account || strings.ContainsAny(account, " \t\r\n") {
		return errors.New("hubspot: account must be an email address")
	}
	allowed := []string{"deals", "tickets", "tasks", "contacts", "companies", "notes", "marketing_emails"}
	seen := map[string]bool{}
	if kinds != nil && len(kinds) == 0 {
		return errors.New("hubspot: omit objects for the default CRM types, or name at least one type")
	}
	for _, kind := range kinds {
		if !slices.Contains(allowed, kind) || seen[kind] {
			return errors.New("hubspot: objects must be a subset of deals, tickets, tasks, contacts, companies, notes, marketing_emails, without repeats")
		}
		seen[kind] = true
	}
	if len(properties) > 10 {
		return errors.New("hubspot: at most 10 properties may be tracked")
	}
	tracked := map[HubSpotProperty]bool{}
	for _, prop := range properties {
		if (prop.Object != "contacts" && prop.Object != "companies") || !hubspotProperty.MatchString(prop.Name) {
			return errors.New("hubspot: tracked properties need object contacts or companies and a name matching [a-z0-9_]{1,100}")
		}
		if tracked[prop] {
			return errors.New("hubspot: tracked properties must not repeat")
		}
		tracked[prop] = true
	}
	if upcomingDays < 0 || upcomingDays > 366 {
		return errors.New("hubspot: upcoming_days must be between 0 (default 60) and 366")
	}
	return nil
}

func ValidHubSpotIdentity(identity string) bool {
	id, ok := strings.CutPrefix(identity, "hubspot:owner:")
	return ok && hubspotID.MatchString(id)
}

func (s Source) slackKeys() bool {
	return s.Workspace != "" || s.User != "" || len(s.Channels) > 0
}

func (s Source) validateSlack(i int) []error {
	var errs []error
	at := fmt.Sprintf("sources[%d]", i)
	if s.Path != "" || s.Host != "" || len(s.Repos) > 0 || len(s.Projects) > 0 || s.Site != "" || s.Account != "" {
		errs = append(errs, fmt.Errorf("%s: a slack source takes only kind, name, workspace, user and channels; beacon source add slack writes them", at))
	}
	if !workspacePattern.MatchString(s.Workspace) {
		errs = append(errs, fmt.Errorf("%s: a slack source needs workspace, the workspace id (T…)", at))
	}
	if !slackUserPattern.MatchString(s.User) {
		errs = append(errs, fmt.Errorf("%s: a slack source needs user, the token's user id (U…)", at))
	}
	seen := map[string]bool{}
	for _, c := range s.Channels {
		if c != SlackMember && !channelPattern.MatchString(c) {
			errs = append(errs, fmt.Errorf("%s: channel %q is not a channel id (C…) or member", at, c))
		}
		if seen[c] {
			errs = append(errs, fmt.Errorf("%s: channel %q is listed twice", at, c))
		}
		seen[c] = true
	}
	return errs
}

func (s Source) validateGitHub(i int) []error {
	var errs []error
	at := fmt.Sprintf("sources[%d]", i)
	if s.Path != "" || s.Site != "" || s.Account != "" {
		errs = append(errs, fmt.Errorf("%s: a github source takes no path, site or account", at))
	}
	if len(s.Repos) == 0 {
		errs = append(errs, fmt.Errorf("%s: a github source needs repos", at))
	}
	for _, r := range s.Repos {
		if !repoPattern.MatchString(r) && !repoWildPattern.MatchString(r) {
			errs = append(errs, fmt.Errorf("%s: repo %q is not owner/name or owner/*", at, r))
		}
	}
	if s.Host != "" && !hostPattern.MatchString(s.Host) {
		errs = append(errs, fmt.Errorf("%s: host %q is not a host", at, s.Host))
	}
	for _, p := range s.Projects {
		if !projectPattern.MatchString(p) {
			errs = append(errs, fmt.Errorf("%s: project %q is not a Jira project key", at, p))
		}
	}
	return errs
}

func (s Source) validateJira(i int) []error {
	var errs []error
	at := fmt.Sprintf("sources[%d]", i)
	if s.Path != "" || s.Host != "" || len(s.Repos) > 0 || s.Account != "" {
		errs = append(errs, fmt.Errorf("%s: a jira source takes no path, host, repos or account", at))
	}
	if !sitePattern.MatchString(s.Site) {
		errs = append(errs, fmt.Errorf("%s: site %q is not a site label", at, s.Site))
	}
	if len(s.Projects) == 0 {
		errs = append(errs, fmt.Errorf("%s: a jira source needs projects", at))
	}
	for _, p := range s.Projects {
		if !projectPattern.MatchString(p) {
			errs = append(errs, fmt.Errorf("%s: project %q is not a Jira project key", at, p))
		}
	}
	return errs
}

// SignalURL parses a Signal base URL. It must be https, or http to a loopback address.
func SignalURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("signal.url %q is not a base URL", raw)
	}
	if strings.Trim(u.Path, "/") != "" {
		return nil, fmt.Errorf("signal.url %q must not have a path", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback(u.Hostname()) {
			return nil, fmt.Errorf("signal.url %q: http is allowed only to a loopback address", raw)
		}
	default:
		return nil, fmt.Errorf("signal.url %q must be https", raw)
	}
	u.Path = ""
	return u, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// SignalHost returns host:port of the Signal URL, with the scheme's default port filled in.
func (c *Config) SignalHost() string {
	u, err := SignalURL(c.Signal.URL)
	if err != nil {
		return ""
	}
	return HostPort(u)
}

// HostPort returns u's host with an explicit port.
func HostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "443"
	if u.Scheme == "http" {
		port = "80"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// KeychainAccount is the keychain account holding the Signal key.
func (c *Config) KeychainAccount() string {
	if c.Signal.KeychainAccount != "" {
		return c.Signal.KeychainAccount
	}
	return "signal:" + c.SignalHost()
}

// LeasePeriod is the lease period, defaulted.
func (c *Config) LeasePeriod() time.Duration {
	if c.Lease.Period == 0 {
		return DefaultLeasePeriod
	}
	return time.Duration(c.Lease.Period)
}

// PollInterval is a fixture's interval, and the base of the wait after a pass that failed, defaulted.
func (c *Config) PollInterval() time.Duration {
	if c.Poll == 0 {
		return DefaultPollInterval
	}
	return time.Duration(c.Poll)
}

// Resolve returns p relative to the config file's directory, unless it is absolute.
func (c *Config) Resolve(p string) string {
	if filepath.IsAbs(p) || c.Path == "" {
		return p
	}
	return filepath.Join(filepath.Dir(c.Path), p)
}

// RulesPath is the rules file.
func (c *Config) RulesPath() string { return c.Resolve(c.Rules) }

// StatePath is the state directory: the outbox, the hold queue and the decisions log.
func (c *Config) StatePath() string { return c.Resolve(c.State) }

// Marshal writes the config as YAML.
func (c *Config) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// DefaultPath is where the config lives unless --config or BEACON_CONFIG says otherwise.
func DefaultPath() (string, error) {
	if p := os.Getenv("BEACON_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "beacon", "config.yaml"), nil
}
