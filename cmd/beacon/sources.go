package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/github"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/hubspot"
	"github.com/CrossTerra/beacon/internal/jira"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/seed"
	"github.com/CrossTerra/beacon/internal/slack"
	"github.com/CrossTerra/beacon/internal/source"
)

type credentialLookup func(string) func() (keychain.Secret, error)

func (a *app) buildSources(cfg *config.Config) ([]source.Source, error) {
	return a.buildSourcesWith(cfg, nil)
}

func (a *app) buildSourcesWith(cfg *config.Config, lookup credentialLookup) ([]source.Source, error) {
	if lookup == nil {
		lookup = func(account string) func() (keychain.Secret, error) { return a.secretFunc(cfg, account) }
	}
	var jiraProjects []string
	for _, s := range cfg.Sources {
		if s.Kind == "jira" {
			jiraProjects = append(jiraProjects, s.Projects...)
		}
	}
	var out []source.Source
	names := map[string]bool{}
	// One grant per Google account, shared by that account's sources.
	auths := map[string]*google.Auth{}
	hubspotPacing := map[string]*hubspot.Pacer{}
	for _, s := range cfg.Sources {
		var src source.Source
		if s.IsGoogle() && auths[s.Account] == nil {
			auth, err := google.NewAuth(google.AuthOptions{
				TokenURL: a.google.tokenURL,
				Client:   lookup(keychain.GoogleClientAccount(s.Account)),
				Refresh:  lookup(keychain.GoogleRefreshAccount(s.Account)),
				Now:      a.now,
			})
			if err != nil {
				return nil, err
			}
			auths[s.Account] = auth
		}
		gopts := google.Options{
			Name: s.SourceName(), Person: strings.TrimPrefix(cfg.Person.Handle, "@"), Account: s.Account,
			Identity: cfg.Person.Identities[s.SourceName()], Auth: auths[s.Account], Now: a.now,
		}
		switch s.Kind {
		case "gmail":
			gopts.Base = a.google.gmailBase
			g, err := google.NewGmail(gopts)
			if err != nil {
				return nil, err
			}
			src = g
		case "calendar":
			gopts.Base = a.google.apiBase
			c, err := google.NewCalendar(gopts)
			if err != nil {
				return nil, err
			}
			src = c
		case "drive":
			gopts.Base = a.google.apiBase
			d, err := google.NewDrive(gopts)
			if err != nil {
				return nil, err
			}
			src = d
		case "slack":
			sl, err := slack.New(slack.Options{
				Name: s.SourceName(), Person: strings.TrimPrefix(cfg.Person.Handle, "@"),
				Workspace: s.Workspace, User: s.User, Channels: s.Channels.IDs(), Member: s.Channels.Member(),
				Identity: cfg.Person.Identities[s.SourceName()],
				Token:    lookup(keychain.SlackAccount(s.Workspace, s.User)),
				Cache:    filepath.Join(cfg.StatePath(), slack.CacheFile(s.SourceName())),
				Base:     a.slackBase, Now: a.now, Sleep: a.sleep,
			})
			if err != nil {
				return nil, err
			}
			src = sl
		case "fixture":
			f, err := source.LoadFixture(cfg.Resolve(s.Path))
			if err != nil {
				return nil, err
			}
			src = f
		case "github":
			projects := append([]string{}, s.Projects...)
			seen := map[string]bool{}
			for _, p := range projects {
				seen[p] = true
			}
			for _, p := range jiraProjects {
				if !seen[p] {
					projects = append(projects, p)
					seen[p] = true
				}
			}
			g, err := github.New(github.Options{
				Name: s.SourceName(), Host: s.Host, Repos: s.Repos, Projects: projects,
				Identity: cfg.Person.Identities[s.SourceName()],
				Token:    lookup(keychain.SourceAccount(s.SourceName())),
				Now:      a.now,
			})
			if err != nil {
				return nil, err
			}
			src = g
		case "jira":
			j, err := jira.New(jira.Options{
				Name: s.SourceName(), Site: s.Site, Projects: s.Projects,
				Identity: cfg.Person.Identities[s.SourceName()],
				Creds:    lookup(keychain.SourceAccount(s.SourceName())),
				Now:      a.now,
			})
			if err != nil {
				return nil, err
			}
			src = j
		case "hubspot":
			if hubspotPacing[s.Portal] == nil {
				hubspotPacing[s.Portal] = new(hubspot.Pacer)
			}
			h, err := hubspot.New(hubspot.Options{
				Name: s.SourceName(), Portal: s.Portal, Account: s.Account, Objects: s.Objects,
				Properties: s.Properties, UpcomingDays: s.UpcomingDays, Log: func(code string) { fmt.Fprintln(a.stderr, code) },
				Identity: cfg.Person.Identities[s.SourceName()], Token: lookup(keychain.SourceAccount(s.SourceName())),
				Now: a.now, Sleep: a.sleep, Pacer: hubspotPacing[s.Portal],
			})
			if err != nil {
				return nil, err
			}
			src = h
		default:
			return nil, fmt.Errorf("unknown source kind %q", s.Kind)
		}
		if names[src.Name()] {
			return nil, fmt.Errorf("two sources are named %q", src.Name())
		}
		names[src.Name()] = true
		out = append(out, src)
	}
	return out, nil
}

// live reports whether a source reads a real service. Its first run reads open state and is a dry run until
// beacon accept-first (DEC-23). Only the fixture is not.
func live(s source.Source) bool {
	_, fixture := s.(*source.Fixture)
	return !fixture
}

// personal maps each personal source to its subject stem. A send waits until Signal restricts that stem.
func personal(sources []source.Source) map[string]string {
	out := map[string]string{}
	for _, s := range sources {
		if p, ok := s.(interface{ PersonalStem() string }); ok {
			out[s.Name()] = p.PersonalStem()
		}
	}
	return out
}

func (a *app) secretFunc(cfg *config.Config, account string) func() (keychain.Secret, error) {
	return func() (keychain.Secret, error) {
		store, err := a.collectorStore(cfg, false)
		if err != nil {
			return keychain.Secret{}, err
		}
		return store.Get(account)
	}
}

// prepare loads the cursor, the seed and the first-run acceptance. A send pass may commit a cursor. A dry run
// and explain open the store read-only: they write no cursor, so no lock is taken.
func (a *app) prepare(e *env, r *runner.Runner, send bool) error {
	return a.prepareStore(e, r, send)
}

func (a *app) prepareStore(e *env, r *runner.Runner, writable bool) error {
	var st *cursor.Store
	var err error
	if writable {
		st, err = cursor.Open(e.cfg.StatePath())
	} else {
		st, err = cursor.Read(e.cfg.StatePath())
	}
	if err != nil {
		return err
	}
	r.Cursors = st
	r.Unaccepted = map[string]bool{}
	for _, s := range e.sources {
		if live(s) && !st.Accepted(s.Name()) {
			r.Unaccepted[s.Name()] = true
		}
	}
	sf, err := seed.ReadDir(e.cfg.StatePath())
	if err != nil {
		return err
	}
	r.Seed = sf
	// The subject floor (DEC-34). A send pass writes it; a dry run and explain read it and raise in memory only.
	var floor *seal.Floor
	if writable {
		floor, err = seal.OpenFloor(e.cfg.StatePath())
	} else {
		floor, err = seal.ReadFloor(e.cfg.StatePath())
	}
	if err != nil {
		return err
	}
	r.Floor = floor
	return nil
}

func (a *app) cmdSource(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "review" {
		return a.reviewPairedSource(ctx, args[1:])
	}
	if len(args) < 2 || args[0] != "add" {
		return fmt.Errorf("usage: beacon source add github|jira|google|slack|hubspot [flags]")
	}
	switch args[1] {
	case "slack":
		return a.addSlack(ctx, args[2:])
	case "github":
		return a.addGitHub(ctx, args[2:])
	case "jira":
		return a.addJira(ctx, args[2:])
	case "hubspot":
		return a.addHubSpot(ctx, args[2:])
	case "google":
		return a.addGoogle(ctx, args[2:])
	default:
		return fmt.Errorf("usage: beacon source add github|jira|google|slack|hubspot [flags]")
	}
}

// addSlack reads the person's user token, checks it with auth.test, stores it under the workspace and user, and
// enables the source. Beacon calls only read methods with it.
func (a *app) addSlack(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("source add slack")
	var channels repeatFlag
	fs.Var(&channels, "channel", "channel id (C…) to read, or member for every channel you are in (repeatable)")
	name := fs.String("name", "slack", "source name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("usage: beacon source add slack [--channel ID]... [--name NAME]")
	}
	cfg, _, err := a.loadEditableCollectorConfig(*cfgPath, "")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(cfg.Person.Handle, "@") {
		return errors.New("a slack source needs person.handle as @handle: direct-message subjects carry it (DEC-10)")
	}
	fmt.Fprint(a.stderr, "Slack user token, xoxp-… (input hidden): ")
	token, err := keychain.ReadSecret(ctx, a.stdin)
	fmt.Fprintln(a.stderr)
	if err != nil {
		return err
	}
	defer token.Clear()
	id, err := a.checkSlackReadGrant(ctx, token)
	if err != nil {
		return err
	}
	src := config.Source{Kind: "slack", Name: *name, Workspace: id.Workspace, User: id.User, Channels: config.SlackChannels(channels)}
	if src.Name == "slack" {
		src.Name = ""
	}
	cfg.Sources = upsert(cfg.Sources, src)
	if err := validateConfig(cfg); err != nil {
		return err
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	account := keychain.SlackAccount(id.Workspace, id.User)
	if err := store.Set(account, token); err != nil {
		return err
	}
	if err := writeConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Stored the Slack token in the unattended vault (%s)\nEnabled source %s (workspace %s, user %s)\n",
		account, src.SourceName(), id.Workspace, id.User)
	if cfg.Person.Identities[src.SourceName()] == "" {
		fmt.Fprintf(a.stdout, "Set person.identities.%s: slack:user:%s so your own messages carry by.\n", src.SourceName(), id.User)
	}
	return nil
}

// addGoogle stores the person's OAuth client, runs the installed-app flow, stores the refresh token, and enables
// the chosen Google sources. Every scope is read-only.
func (a *app) addGoogle(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("source add google")
	manageService := pairedManageFlag(fs)
	account := fs.String("account", "", "the Google account to read (defaults to the single email in a paired grant)")
	clientFile := fs.String("client-file", "", "OAuth client JSON of a Desktop app, stored in the unattended vault (default: reuse the stored client)")
	gmail := fs.Bool("gmail", false, "enable Gmail")
	calendar := fs.Bool("calendar", false, "enable Calendar")
	drive := fs.Bool("drive", false, "enable Drive comments and meeting notes")
	bodies := fs.Bool("bodies", false, "grant gmail.readonly instead of gmail.metadata, so a rule that lists body can send a mail body")
	emailText := fs.Bool("email-text", false, "paired Gmail: opt in to sending colleague email text sealed; requires a terminal")
	noEmailText := fs.Bool("no-email-text", false, "paired Gmail: enroll with headers only, without the email-text prompt")
	reconsent := fs.Bool("reconsent", false, "paired Gmail: request fresh consent to enable email text for the enrolled account")
	open := fs.Bool("open", false, "open the consent URL in the default browser")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("usage: beacon source add google [--account EMAIL] [--client-file FILE] [--gmail] [--calendar] [--drive] [--bodies | --email-text | --no-email-text] [--reconsent] [--open]")
	}
	if *emailText && *noEmailText {
		return errors.New("--email-text and --no-email-text cannot be used together")
	}
	if *reconsent && (!*emailText || *clientFile != "" || *gmail || *calendar || *drive || *bodies) {
		return errors.New("use --email-text --reconsent with the stored OAuth client and existing sources (no --client-file or source flags)")
	}
	email := strings.ToLower(strings.TrimSpace(*account))
	cfg, paired, err := a.loadEditableCollectorConfig(*cfgPath, "google")
	if err != nil {
		return err
	}
	if paired != nil {
		if *reconsent {
			return a.reconsentPairedGoogle(ctx, paired, cfg, email, *open, *manageService)
		}
		if *drive || *bodies || *calendar && !*gmail {
			return errors.New("paired Google enrollment supports Gmail plus Calendar, or --gmail alone; use --email-text for sealed colleague mail, not --bodies; no Drive")
		}
		return a.addPairedGoogle(ctx, paired, cfg, email, *clientFile, pairedGoogleOptions{
			calendar: !*gmail || *calendar, open: *open, manageService: *manageService, emailText: *emailText, noEmailText: *noEmailText,
		})
	}
	if *emailText || *noEmailText || *reconsent {
		return errors.New("--email-text, --no-email-text and --reconsent require a paired collector; use --bodies for an ordinary collector")
	}
	if *manageService {
		return errors.New("--manage-service requires a paired collector")
	}
	if email == "" {
		return errors.New("pass --account with the Google account's address")
	}
	chosen := map[string]bool{"gmail": *gmail, "calendar": *calendar, "drive": *drive}
	if !*gmail && !*calendar && !*drive {
		chosen = map[string]bool{"gmail": true, "calendar": true, "drive": true}
	}
	for _, k := range config.GoogleKinds {
		if chosen[k] {
			cfg.Sources = upsert(cfg.Sources, config.Source{Kind: k, Account: email})
		}
	}
	if err := validateConfig(cfg); err != nil {
		return err
	}
	// One grant serves every Google source in the config that reads this account, so it asks for all their scopes.
	var kinds, names []string
	for _, s := range cfg.Sources {
		if s.IsGoogle() && s.Account == email {
			kinds = append(kinds, s.Kind)
			names = append(names, s.SourceName())
		}
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	var client keychain.Secret
	if *clientFile != "" {
		client, err = keychain.ReadOAuthClientFile(*clientFile)
		if err != nil {
			return err
		}
		if err := store.Set(keychain.GoogleClientAccount(email), client); err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "Stored the OAuth client in the unattended vault (%s)\n", keychain.GoogleClientAccount(email))
	} else {
		client, err = store.Get(keychain.GoogleClientAccount(email))
		if errors.Is(err, keychain.ErrNotFound) {
			return errors.New("no Google OAuth client is stored for that account; pass --client-file with the JSON of a Desktop app client")
		}
		if err != nil {
			return err
		}
	}
	srcs, err := a.buildSources(cfg)
	if err != nil {
		return err
	}
	u, _ := config.SignalURL(cfg.Signal.URL)
	transport := a.transport
	if transport == nil {
		transport = egress.Transport
	}
	flow := google.Flow{
		AuthURL: a.google.authURL, TokenURL: a.google.tokenURL,
		HTTP:   limited.HTTPClient(transport(egress.Addresses(egress.List(u, srcs)))),
		Scopes: google.Scopes(kinds, *bodies),
		Out:    a.stderr, LoginHint: email,
	}
	if *open {
		flow.Open = a.google.open
		if flow.Open == nil {
			flow.Open = openBrowser
		}
	}
	tok, err := flow.Run(ctx, client)
	if err != nil {
		return err
	}
	if err := store.Set(keychain.GoogleRefreshAccount(email), tok.Refresh); err != nil {
		return err
	}
	if err := writeConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Stored the Google refresh token in the unattended vault (%s)\nGranted read-only: %s\nEnabled sources %s\n",
		keychain.GoogleRefreshAccount(email), strings.Join(tok.Scopes, " "), strings.Join(names, ", "))
	return nil
}

// openBrowser opens a URL with the system's opener. The browser, not Beacon, contacts the consent page.
func openBrowser(u string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	return exec.Command(name, u).Start()
}

type repeatFlag []string

func (r *repeatFlag) String() string { return strings.Join(*r, ",") }

func (r *repeatFlag) Set(v string) error {
	*r = append(*r, v)
	return nil
}

func (a *app) addGitHub(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("source add github")
	manageService := pairedManageFlag(fs)
	var repos, projects repeatFlag
	fs.Var(&repos, "repo", "repository owner/name or owner/* (repeatable)")
	fs.Var(&projects, "project", "Jira project key to recognize in titles and branches (repeatable)")
	host := fs.String("host", "", "GitHub API host (default api.github.com; an enterprise host uses /api/v3)")
	name := fs.String("name", "github", "source name")
	fromGH := fs.Bool("from-gh", false, "import the token `gh auth token` prints")
	newRead := fs.Bool("new-read-token", false, "confirm direct entry of a newly issued fine-grained PAT with only read permissions")
	yes := fs.Bool("yes", false, "confirm the import; required when input is not a terminal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *fromGH && *newRead {
		return errors.New("--new-read-token requires direct entry, not --from-gh")
	}
	cfg, paired, err := a.loadEditableCollectorConfig(*cfgPath, "github")
	if err != nil {
		return err
	}
	src := config.Source{Kind: "github", Name: *name, Host: *host, Repos: repos, Projects: projects}
	if src.Name == "github" {
		src.Name = ""
	}
	if paired != nil {
		if *fromGH || *yes || *host != "" || *name != "github" || fs.NArg() != 0 {
			return errors.New("paired GitHub enrollment requires direct token entry for github.com and the default source name")
		}
		return a.addPairedGitHub(ctx, paired, cfg, src, *newRead, *manageService)
	}
	if *manageService {
		return errors.New("--manage-service requires a paired collector")
	}
	cfg.Sources = upsert(cfg.Sources, src)
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if *fromGH {
		if err := a.confirm("Import the token from `gh auth token` into the unattended vault? [y/N] ", *yes); err != nil {
			return err
		}
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	token, err := a.readGitHubToken(ctx, *fromGH, *host)
	if err != nil {
		return err
	}
	account := keychain.SourceAccount(src.SourceName())
	defer token.Clear()
	if _, err := a.checkGitHubReadGrant(ctx, collectorBindings(cfg)[account].Origin, token, *newRead); err != nil {
		return err
	}
	if err := store.Set(account, token); err != nil {
		return err
	}
	if err := writeConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Stored the GitHub token in the unattended vault (%s)\nEnabled source %s\n", account, src.SourceName())
	return nil
}

func (a *app) addJira(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("source add jira")
	var projects repeatFlag
	fs.Var(&projects, "project", "project key (repeatable)")
	site := fs.String("site", "", "Jira Cloud site label, the <site> in <site>.atlassian.net")
	name := fs.String("name", "jira", "source name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := a.loadEditableCollectorConfig(*cfgPath, "")
	if err != nil {
		return err
	}
	src := config.Source{Kind: "jira", Name: *name, Site: *site, Projects: projects}
	if src.Name == "jira" {
		src.Name = ""
	}
	cfg.Sources = upsert(cfg.Sources, src)
	if err := validateConfig(cfg); err != nil {
		return err
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	secret, err := keychain.ReadJiraCredential(ctx, a.stdin, a.stderr)
	if err != nil {
		return err
	}
	account := keychain.SourceAccount(src.SourceName())
	if err := store.Set(account, secret); err != nil {
		return err
	}
	if err := writeConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Stored the Jira credential in the unattended vault (%s)\nEnabled source %s (%s.atlassian.net)\n", account, src.SourceName(), *site)
	return nil
}

func (a *app) readGitHubToken(ctx context.Context, fromGH bool, host string) (keychain.Secret, error) {
	if fromGH {
		return keychain.ReadGitHubToken(ctx, host)
	}
	fmt.Fprint(a.stderr, "GitHub read-only token (input hidden): ")
	s, err := keychain.ReadSecret(ctx, a.stdin)
	fmt.Fprintln(a.stderr)
	return s, err
}

func (a *app) confirm(prompt string, yes bool) error {
	if yes {
		return nil
	}
	if !isTerminal(a.stdin) {
		return errors.New("pass --yes to confirm")
	}
	fmt.Fprint(a.stderr, prompt)
	line, err := readLine(a.stdin)
	if err != nil {
		return err
	}
	switch strings.ToLower(line) {
	case "y", "yes":
		return nil
	default:
		return errors.New("not confirmed")
	}
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func readLine(r io.Reader) (string, error) {
	line, err := bufio.NewReader(r).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func (a *app) cmdSeed(args []string) error {
	fs, cfgPath := a.flags("seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: beacon seed [--config PATH] FILE")
	}
	cfg, err := a.loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	f, err := seed.Write(cfg.StatePath(), data)
	if err != nil {
		return err
	}
	n, s := f.Counts()
	fmt.Fprintf(a.stdout, "Imported %d never and %d send. A never line drops that subject before the rules file. A send line does not force a send.\n", n, s)
	return nil
}

func (a *app) cmdAcceptFirst(args []string) error {
	fs, cfgPath := a.flags("accept-first")
	if err := fs.Parse(args); err != nil {
		return err
	}
	e, err := a.load(*cfgPath)
	if err != nil {
		return err
	}
	names := fs.Args()
	if len(names) == 0 {
		for _, s := range e.sources {
			if live(s) {
				names = append(names, s.Name())
			}
		}
	}
	if len(names) == 0 {
		return errors.New("no source to accept; add one with beacon source add")
	}
	known := map[string]bool{}
	for _, s := range e.sources {
		known[s.Name()] = true
	}
	for _, n := range names {
		if !known[n] {
			return fmt.Errorf("no source is named %q", n)
		}
	}
	st, err := cursor.Open(e.cfg.StatePath())
	if err != nil {
		return err
	}
	for _, n := range names {
		if !st.FirstDone(n) {
			return fmt.Errorf("%s has no completed beacon run --first; review that summary first", n)
		}
	}
	if err := st.Accept(names); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Accepted the first run of %s. A send pass may now send their items.\n", strings.Join(names, ", "))
	return nil
}

func (a *app) recordFirst(e *env, rep *runner.Report) error {
	failed := map[string]bool{}
	for _, f := range rep.Failed {
		failed[f.Name] = true
	}
	partial := map[string]bool{}
	for _, n := range append(rep.Partial, rep.Continued...) {
		partial[n] = true
	}
	var names []string
	for _, s := range e.sources {
		// A read that stopped at a rate limit, or that only finished a scan an earlier pass started, is not a
		// completed summary: the items are not the whole window.
		if live(s) && !failed[s.Name()] && !partial[s.Name()] {
			names = append(names, s.Name())
		}
	}
	if len(names) == 0 {
		return nil
	}
	st, err := cursor.Open(e.cfg.StatePath())
	if err != nil {
		return err
	}
	return st.MarkFirst(names)
}

func upsert(sources []config.Source, s config.Source) []config.Source {
	name := s.SourceName()
	for i := range sources {
		if sources[i].SourceName() == name {
			sources[i] = s
			return sources
		}
	}
	return append(sources, s)
}

func validateConfig(cfg *config.Config) error {
	data, err := cfg.Marshal()
	if err != nil {
		return err
	}
	_, err = config.Parse(data)
	return err
}

func writeConfig(cfg *config.Config) error {
	data, err := cfg.Marshal()
	if err != nil {
		return err
	}
	_, err = writeConfigBytes(cfg.Path, data)
	return err
}

// writeConfigBytes reports whether the candidate was published even if directory sync failed.
func writeConfigBytes(path string, data []byte) (bool, error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "config.yaml.tmp")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, err
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return true, err
	}
	defer d.Close()
	return true, d.Sync()
}
