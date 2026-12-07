package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/logs"
	personalstate "github.com/CrossTerra/beacon/internal/personal"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/signal"
	"github.com/CrossTerra/beacon/internal/source"
	"github.com/CrossTerra/beacon/internal/vault"
)

const pairedGitHubLegacyBaseRules = `rules:
  - {name: starter-github-review, match: {source: github, type: review_requested, addressed: true}, tier: send, fields: [url, repo, number, title, actor], ask: me}
  - {name: starter-github-mention, match: {source: github, type: {regex: 'commented|reviewed|opened'}, addressed: true, own: false}, tier: send, fields: [url, repo, number, title, actor], ask: me}
  - {name: starter-github-own, match: {source: github, own: true, type: {regex: 'reviewed|commented'}}, tier: send, fields: [url]}
  - {name: starter-github-done, match: {source: github, type: {regex: 'merged|closed'}}, tier: send, fields: [url], close_by_others: true}
`

const pairedGitHubLegacyRules = pairedGitHubLegacyBaseRules + `  - {name: starter-github-withdrawn, match: {source: github, type: review_request_removed, addressed: true}, tier: send, fields: [url], close_by_others: true}
`

const pairedGitHubRules = `rules:
  - {name: starter-github-review, match: {source: github, type: review_requested, addressed: true}, tier: send, fields: [url, repo, number, title, actor], ask: me, close_when_resolved: true}
  - {name: starter-github-mention, match: {source: github, type: {regex: 'commented|reviewed|opened'}, addressed: true, own: false}, tier: send, fields: [url, repo, number, title, actor], ask: me, close_when_resolved: true}
  - {name: starter-github-own, match: {source: github, own: true, type: {regex: 'reviewed|commented'}}, tier: send, fields: [url]}
  - {name: starter-github-done, match: {source: github, type: {regex: 'merged|closed'}}, tier: send, fields: [url]}
  - {name: starter-github-withdrawn, match: {source: github, type: review_request_removed, addressed: true}, tier: send, fields: [url]}
`

const githubTokenTemplate = "https://github.com/settings/personal-access-tokens/new?name=Beacon+read-only&pull_requests=read&issues=read&metadata=read&members=read"

type pairedEnrollment struct {
	dir      string
	prep     localstate.SignalPreparation
	original []byte // canonical config, without its seal
	rules    []byte // nil means the file has never been created
}

func pairedCollectorPrep(dir string) (string, *localstate.SignalPreparation, error) {
	dir, err := localstate.Dir(dir, false)
	if err != nil {
		return "", nil, err
	}
	prep, err := localstate.LoadSignalPreparation(dir)
	if err != nil || prep == nil || prep.CheckInstance(dir) != nil {
		return "", nil, localstate.ErrPairedCollector
	}
	return dir, prep, nil
}

func (a *app) loadPairedEnrollment(dir string) (*config.Config, *pairedEnrollment, error) {
	dir, prep, err := pairedCollectorPrep(dir)
	if err != nil {
		return nil, nil, err
	}
	if a.vaultDir != "" {
		requested, err := localstate.Dir(a.vaultDir, false)
		if err != nil || requested != dir {
			return nil, nil, vault.ErrConflict
		}
	}
	p := &pairedEnrollment{dir: dir, prep: *prep}
	cfg, body, err := localstate.LoadPairedCollector(dir, *prep)
	if errors.Is(err, os.ErrNotExist) {
		if err := vault.CheckSignalPairActivation(context.Background(), dir, prep.Pair()); err != nil {
			return nil, nil, errors.New("paired Signal activation is unavailable")
		}
		cfg = prep.NewPairedCollector(dir)
		// A previous accepted enrollment can have published rules before a failed config write.
		body, err = localstate.ReadPairedCollectorRules(dir)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else if err == nil {
		p.original, err = cfg.Marshal()
	}
	if err != nil {
		return nil, nil, err
	}
	p.rules = body
	return cfg, p, nil
}

func (a *app) pairedRelay(ctx context.Context, p *pairedEnrollment, cfg *config.Config) ([]string, error) {
	store, err := a.collectorStore(cfg, false)
	if err != nil {
		return nil, err
	}
	key, err := store.Get(cfg.KeychainAccount())
	if err != nil {
		return nil, err
	}
	defer key.Clear()
	return actionexec.CollectorRelay(ctx, actionexec.SignalCheckTarget{Origin: p.prep.Origin,
		PersonID: p.prep.Person, CollectorActor: p.prep.CollectorActor}, key, a.transport)
}

func requirePairedIdentity(grant []string, identity string) error {
	if !slices.Contains(grant, identity) {
		return fmt.Errorf("the collector key cannot write as %s; ask a Signal admin to attach the identity, then pair again", identity)
	}
	return nil
}

// GitHub logins ignore case, but Signal authorizes the exact identity in its grant.
func pairedGitHubIdentity(grant []string, login string) (string, error) {
	const stem = "github:user:"
	exact := stem + login
	if slices.Contains(grant, exact) {
		return exact, nil
	}
	var match string
	for _, id := range grant {
		name, ok := strings.CutPrefix(id, stem)
		if !ok || !githubLogin.MatchString(name) || !strings.EqualFold(name, login) {
			continue
		}
		if match != "" {
			return "", errors.New("the collector key has multiple spellings of this GitHub login; ask a Signal admin to keep one identity, then pair again")
		}
		match = id
	}
	if match == "" {
		return "", requirePairedIdentity(grant, exact)
	}
	return match, nil
}

func addPairedSource(cfg *config.Config, src config.Source, identity string) error {
	name := src.SourceName()
	for _, s := range cfg.Sources {
		if s.SourceName() == name {
			return fmt.Errorf("%s is already enrolled; use beacon source review %s", name, name)
		}
	}
	cfg.Sources = append(cfg.Sources, src)
	if cfg.Person.Identities == nil {
		cfg.Person.Identities = map[string]string{}
	}
	cfg.Person.Identities[name] = identity
	return validateConfig(cfg)
}

func (a *app) addPairedGitHub(ctx context.Context, p *pairedEnrollment, cfg *config.Config, src config.Source, newRead, manageService bool) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	for _, s := range cfg.Sources {
		if s.SourceName() == "github" {
			return errors.New("github is already enrolled; use beacon source review github")
		}
	}
	fmt.Fprintln(a.stderr, "Create a fine-grained read-only token:", githubTokenTemplate)
	fmt.Fprintln(a.stderr, "Choose the resource owner and repositories. Check that every permission is read-only.")
	in := bufio.NewReader(a.stdin)
	fmt.Fprint(a.stderr, "GitHub read-only token (input hidden): ")
	token, err := keychain.ReadBufferedSecret(ctx, a.stdin, in)
	fmt.Fprintln(a.stderr)
	if err != nil {
		return err
	}
	defer token.Clear()
	login, err := a.checkGitHubReadGrant(ctx, "https://api.github.com", token, newRead)
	if err != nil {
		return err
	}
	grant, err := a.pairedRelay(ctx, p, cfg)
	if err != nil {
		return err
	}
	identity, err := pairedGitHubIdentity(grant, login)
	if err != nil {
		return err
	}
	if len(cfg.Sources) == 0 {
		if err := a.pairedPrivacy(cfg, in); err != nil {
			return err
		}
	}
	if err := addPairedSource(cfg, src, identity); err != nil {
		return err
	}
	var otherStarters [][]byte
	for _, s := range cfg.Sources {
		if s.Kind == "gmail" && s.SourceName() == "gmail" {
			calendar := cfg.Person.Identities["calendar"] != ""
			otherStarters = append(otherStarters, pairedGoogleStarter(s.Account, calendar, s.EmailText))
		}
	}
	body := a.pairedRules(p.rules, []byte(pairedGitHubRules), otherStarters...)
	return a.previewPaired(ctx, p, cfg, []string{"github"}, body,
		[]pairedCredential{{keychain.SourceAccount("github"), token}}, in, manageService)
}

type pairedCredential struct {
	slot   string
	secret keychain.Secret
}

func (a *app) pairedCredentialLookup(cfg *config.Config, creds []pairedCredential) credentialLookup {
	return func(slot string) func() (keychain.Secret, error) {
		for _, c := range creds {
			if c.slot == slot {
				return func() (keychain.Secret, error) { return c.secret.Clone(), nil }
			}
		}
		return a.secretFunc(cfg, slot)
	}
}

// Preview uses only the selected sources, no cursor, no persistent cache, and no Signal writer.
func (a *app) previewPaired(ctx context.Context, p *pairedEnrollment, cfg *config.Config, names []string, body []byte, creds []pairedCredential, in *bufio.Reader, manageService bool) error {
	rf, err := rules.Parse(body)
	if err != nil {
		return err
	}
	e, err := a.collectorEnv(cfg, rf, a.pairedCredentialLookup(cfg, creds))
	if err != nil {
		return err
	}
	for _, problem := range rf.Check(e.checkSources()) {
		if problem.Error() {
			return fmt.Errorf("paired rules: %s", problem)
		}
	}
	e.sources = slices.DeleteFunc(e.sources, func(s source.Source) bool { return !slices.Contains(names, s.Name()) })
	r := &runner.Runner{Sources: e.sources, Rules: rf, Person: e.person, Log: logs.Discard(), Now: a.now, SealOwner: &cfg.Seal.Owner}
	// Use the same local floors/defaults as the eventual send, but do not read or advance cursors.
	if err := a.prepare(e, r, false); err != nil {
		return err
	}
	r.Cursors = nil
	var gathered []runner.Gathered
	for _, src := range e.sources {
		g := runner.Gather(ctx, src, nil)
		if errors.Is(g.Err, source.ErrIdentity) {
			return fmt.Errorf("%s: the provider verified a different account; nothing was saved", src.Name())
		}
		if g.Err != nil {
			return fmt.Errorf("%s: %s; could not complete the first run; nothing was saved", src.Name(), runner.Classify(g.Err))
		}
		gathered = append(gathered, g)
	}
	rep, err := r.Process(ctx, gathered)
	if err != nil {
		return err
	}
	if len(rep.Failed)+len(rep.Partial)+len(rep.Continued)+len(rep.Gaps) > 0 {
		return errors.New("could not complete the first run; nothing was saved")
	}
	a.printPairedSummary(rep)
	if !keychain.NewSignalPrompts(in, a.stderr).Confirm(ctx, "Send these to Signal?") {
		if err := ctx.Err(); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Not confirmed. Nothing changed.")
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := a.confirmPairedPublication(ctx, p, cfg, names, body, creds, personal(e.sources), rep); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Accepted %s.\n", strings.Join(names, ", "))
	return a.restartPairedCollector(ctx, p.dir, in, manageService)
}

// Serialize publication, but release the collector setup lock before prompting to restart.
func (a *app) confirmPairedPublication(ctx context.Context, p *pairedEnrollment, cfg *config.Config, names []string, body []byte, creds []pairedCredential, stems map[string]string, rep *runner.Report) error {
	lock, err := localstate.LockCollectorSetup(p.dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := a.revalidatePairedPublication(ctx, p, cfg, names, stems, rep.Items); err != nil {
		return err
	}
	return a.publishPairedCollector(p, cfg, names, body, creds)
}

// Caller holds the collector setup lock across revalidation and publication.
func (a *app) revalidatePairedPublication(ctx context.Context, p *pairedEnrollment, cfg *config.Config, names []string, stems map[string]string, items []runner.Planned) error {
	_, current, err := a.loadPairedEnrollment(p.dir)
	if err != nil {
		return err
	}
	if current.prep != p.prep || !bytes.Equal(current.original, p.original) ||
		(current.rules == nil) != (p.rules == nil) || !bytes.Equal(current.rules, p.rules) {
		return errors.New("collector configuration or rules changed during review; run the review again")
	}
	grant, err := a.pairedRelay(ctx, p, cfg)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := requirePairedIdentity(grant, cfg.Person.Identities[name]); err != nil {
			return err
		}
	}
	if err := a.checkPairedRestrictions(ctx, cfg, stems, items); err != nil {
		return err
	}
	return ctx.Err()
}

func (a *app) printPairedSummary(rep *runner.Report) {
	counts := map[string]int{}
	for _, item := range rep.Items {
		if item.Tier != rules.Send || item.Err != nil || item.Skipped != "" {
			continue
		}
		label := item.Rule
		if repo := item.Item.Fields["repo"]; repo != "" {
			label += " on " + repo
		}
		counts[label]++
	}
	var labels []string
	for label := range counts {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	fmt.Fprintln(a.stdout, "First run (dry run):")
	if len(labels) == 0 {
		fmt.Fprintln(a.stdout, "  No items would be sent.")
	}
	for _, label := range labels {
		fmt.Fprintf(a.stdout, "  %q: %d\n", label, counts[label])
	}
	fmt.Fprintln(a.stdout, "Item content has not left this Mac. When Beacon starts with this configuration, matching items will go to Signal.")
}

func (a *app) checkPairedRestrictions(ctx context.Context, cfg *config.Config, stems map[string]string, items []runner.Planned) error {
	if len(stems) == 0 {
		return nil
	}
	store, err := a.collectorStore(cfg, false)
	if err != nil {
		return err
	}
	secret, err := store.Get(cfg.KeychainAccount())
	if err != nil {
		return err
	}
	defer secret.Clear()
	u, _ := config.SignalURL(cfg.Signal.URL)
	hosts := []string{egress.Address(u)}
	transport := a.transport
	if transport == nil {
		transport = egress.Transport
	}
	client := signal.New(u, egress.Guard(hosts, transport(hosts)), secret)
	prefixes, err := client.Restrictions(ctx)
	if err != nil {
		return errors.New("could not verify Signal's private prefixes; nothing was saved")
	}
	var missing []string
	for _, stem := range stems {
		if !slices.Contains(prefixes, stem+"*") {
			missing = append(missing, stem+"*")
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		for _, prefix := range missing {
			fmt.Fprintf(a.stderr, "Ask a Signal admin to run: signal admin restrict '%s'\n", prefix)
		}
		return errors.New("the Signal private prefixes are not restricted; nothing was saved")
	}
	restricted := personalstate.NewRestrictions(prefixes)
	for _, item := range items {
		if stem := stems[item.Item.Source]; stem != "" && item.Tier == rules.Send && restricted.RestrictingStem(item.Item.Subject) != stem {
			return errors.New("a narrower Signal restriction overrides the private prefix; ask a Signal admin to review it; nothing was saved")
		}
	}
	return nil
}

func (a *app) publishPairedCollector(p *pairedEnrollment, cfg *config.Config, names []string, body []byte, creds []pairedCredential) error {
	if cfg.Seal.Owner.Empty() && slices.ContainsFunc(cfg.Sources, func(s config.Source) bool { return s.EmailText }) {
		return localstate.ErrPairedEmailTextPrivateList
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	if err := approval.PrivateDir(filepath.Dir(cfg.Path)); err != nil {
		return err
	}
	if err := approval.PrivateDir(cfg.StatePath()); err != nil {
		return err
	}
	for _, c := range creds {
		if err := store.Set(c.slot, c.secret); err != nil {
			return err
		}
	}
	st, err := cursor.Open(cfg.StatePath())
	if err != nil {
		return err
	}
	if err := st.MarkFirst(names); err != nil {
		return err
	}
	if err := st.Accept(names); err != nil {
		return err
	}
	cfg.Mode = config.Send
	return localstate.WritePairedCollector(p.dir, p.prep, cfg, body)
}

func (a *app) reviewPairedSource(ctx context.Context, args []string) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	fs, path := a.flags("source review")
	manageService := pairedManageFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: beacon source review [--config PATH] [--manage-service] NAME")
	}
	cfg, p, err := a.loadEditableCollectorConfig(*path, "review")
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("source review is for paired collectors; use beacon run --first and beacon accept-first for an ordinary collector")
	}
	name := fs.Arg(0)
	if !slices.ContainsFunc(cfg.Sources, func(s config.Source) bool { return s.SourceName() == name }) {
		return fmt.Errorf("no paired source is named %q", name)
	}
	return a.previewPaired(ctx, p, cfg, []string{name}, p.rules, nil, bufio.NewReader(a.stdin), *manageService)
}
