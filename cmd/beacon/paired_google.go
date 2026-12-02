package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/source"
)

const pairedGmailRules = `rules:
  - {name: starter-gmail-colleague, match: {source: gmail, type: received, addressed: true, fields: {from: {glob: '*@%s'}, bulk: "false"}}, tier: send, seal: owner+agents, fields: [subject, from, link%s], ask: me}
  - {name: starter-gmail-reply, match: {source: gmail, type: sent, fields: {to: {regex: '(.*, )?[^,]*@%s(, .*)?'}}}, tier: send, seal: owner+agents}
`

const pairedCalendarRules = `  - {name: starter-calendar-invite, match: {source: calendar, type: response_needed}, tier: send, seal: owner+agents, fields: [title, start, organizer, link], ask: me}
  - {name: starter-calendar-answered, match: {source: calendar, type: responded}, tier: send, seal: owner+agents}
`

func pairedGoogleStarter(email string, calendar, emailText bool) []byte {
	_, domain, _ := strings.Cut(email, "@") // already validated by config validation
	var field string
	if emailText {
		field = ", body"
	}
	body := fmt.Sprintf(pairedGmailRules, domain, field, regexp.QuoteMeta(domain))
	if calendar {
		body += pairedCalendarRules
	}
	return []byte(body)
}

// A shared consumer domain is not evidence that two accounts belong to the same company.
func publicMailDomain(email string) bool {
	_, domain, _ := strings.Cut(strings.ToLower(email), "@")
	provider, suffix, _ := strings.Cut(domain, ".")
	switch domain {
	case "gmail.com", "googlemail.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "protonmail.ch", "pm.me",
		"aol.com", "aim.com", "mail.com", "email.com", "gmx.com", "gmx.net", "gmx.de", "fastmail.com", "fastmail.fm", "hey.com",
		"msn.com", "yandex.com", "yandex.ru", "ya.ru", "mail.ru", "qq.com", "163.com", "126.com", "tuta.com", "tutanota.com",
		"tuta.io", "tutamail.com", "yahoo.co.jp", "ymail.com", "rocketmail.com", "comcast.net", "verizon.net", "att.net",
		"zoho.com", "zohomail.com", "mailbox.org", "web.de", "t-online.de", "inbox.com", "inbox.ru", "list.ru", "bk.ru":
		return true
	}
	switch provider {
	case "hotmail", "outlook", "live", "yahoo":
		return suffix == "com" || len(suffix) == 2 ||
			(strings.HasPrefix(suffix, "co.") || strings.HasPrefix(suffix, "com.")) && len(suffix[strings.LastIndex(suffix, ".")+1:]) == 2
	}
	return false
}

// Keep every existing rule byte for byte. Append only to a known, unchanged block starter;
// a user-authored YAML file may deliberately exclude the new provider and is never replaced.
func (a *app) pairedRules(existing, starter []byte, otherStarters ...[]byte) []byte {
	switch {
	case existing == nil:
		return starter
	}
	for _, other := range otherStarters {
		if len(other) != 0 && bytes.Equal(existing, other) {
			return joinPairedStarters(existing, starter)
		}
	}
	if !bytes.Equal(existing, starter) {
		fmt.Fprintln(a.stderr, "Existing rules were kept. Review uses those rules without adding defaults.")
	}
	return existing
}

func pairedGoogleAccount(grant []string, requested string) (string, error) {
	if requested == "" {
		var emails []string
		for _, id := range grant {
			if email, ok := strings.CutPrefix(id, "email:"); ok {
				emails = append(emails, email)
			}
		}
		if len(emails) == 0 {
			return "", errors.New("the collector key has no email identity; ask a Signal admin to attach the identity, then pair again")
		}
		if len(emails) != 1 {
			return "", errors.New("the collector key has several email identities; pass --account EMAIL")
		}
		requested = emails[0]
	}
	return requested, requirePairedIdentity(grant, "email:"+requested)
}

const emailTextPrompt = "Also send each email's text, sealed, so your assistant can read and act on it?"
const emailTextNotice = "This sends plain-text mail that matches the starter colleague rule, sealed for you and your agents. Your assistant may pass that text to its model provider."

var errPairedEmailTextPrivateList = errors.New("paired Gmail email text requires a private list; run beacon source add google --email-text --reconsent")

type pairedGoogleOptions struct {
	calendar, open, manageService, emailText, noEmailText bool
}

func (a *app) addPairedGoogle(ctx context.Context, p *pairedEnrollment, cfg *config.Config, email, clientFile string, opts pairedGoogleOptions) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	if clientFile == "" {
		return errors.New("pass --client-file with the company's Google Desktop OAuth client JSON")
	}
	for _, s := range cfg.Sources {
		if s.IsGoogle() {
			return fmt.Errorf("this Google account is already enrolled; use beacon source add google --email-text --reconsent to enable email text or beacon source review %s to review it", s.SourceName())
		}
	}
	terminal := a.pairHasTerminal()
	if opts.emailText && !terminal {
		return errors.New("enable email text in a terminal; nothing was saved")
	}
	grant, err := a.pairedRelay(ctx, p, cfg)
	if err != nil {
		return err
	}
	email, err = pairedGoogleAccount(grant, email)
	if err != nil {
		return err
	}
	if publicMailDomain(email) {
		return errors.New("the Gmail colleague rule cannot use a public email domain; choose a company account attached to your Signal person. Nothing was saved")
	}
	in := bufio.NewReader(a.stdin)
	emailText := opts.emailText
	if terminal && !opts.emailText && !opts.noEmailText {
		fmt.Fprintln(a.stderr, emailTextNotice)
		emailText = keychain.NewSignalPrompts(in, a.stderr).Confirm(ctx, emailTextPrompt)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(cfg.Sources) == 0 || emailText {
		if err := a.pairedPrivacy(cfg, in); err != nil {
			return err
		}
	}
	names := []string{"gmail"}
	if opts.calendar {
		names = append(names, "calendar")
	}
	for _, name := range names {
		if err := addPairedSource(cfg, config.Source{Kind: name, Account: email, EmailText: name == "gmail" && emailText}, "email:"+email); err != nil {
			return err
		}
	}
	body := a.pairedRules(p.rules, pairedGoogleStarter(email, opts.calendar, emailText), []byte(pairedGitHubRules), []byte(pairedGitHubBaseRules))
	if emailText {
		if body, err = pairedEmailTextRules(body, email, opts.calendar); err != nil {
			return err
		}
		if opts.emailText {
			fmt.Fprintln(a.stderr, emailTextNotice)
		}
	}
	client, err := keychain.ReadOAuthClientFile(clientFile)
	if err != nil {
		return err
	}
	defer client.Clear()
	refresh, err := a.pairedGoogleConsent(ctx, cfg, email, google.Scopes(names, emailText), client, opts.open)
	if err != nil {
		return err
	}
	defer refresh.Clear()
	return a.previewPaired(ctx, p, cfg, names, body, []pairedCredential{
		{keychain.GoogleClientAccount(email), client}, {keychain.GoogleRefreshAccount(email), refresh},
	}, in, opts.manageService)
}

func (a *app) pairedGoogleConsent(ctx context.Context, cfg *config.Config, email string, scopes []string, client keychain.Secret, open bool) (keychain.Secret, error) {
	srcs, err := a.buildSources(cfg)
	if err != nil {
		return keychain.Secret{}, err
	}
	u, _ := config.SignalURL(cfg.Signal.URL)
	hosts := egress.Addresses(egress.List(u, srcs))
	transport := a.transport
	if transport == nil {
		transport = egress.Transport
	}
	flow := google.Flow{
		AuthURL: a.google.authURL, TokenURL: a.google.tokenURL,
		HTTP:   limited.HTTPClient(egress.Guard(hosts, transport(hosts))),
		Scopes: scopes, Out: a.stderr, LoginHint: email,
	}
	defer flow.HTTP.CloseIdleConnections()
	if open {
		flow.Open = a.google.open
		if flow.Open == nil {
			flow.Open = openBrowser
		}
	}
	token, err := flow.Run(ctx, client)
	if err != nil {
		return keychain.Secret{}, err
	}
	token.Access.Clear()
	for _, scope := range token.Scopes {
		if !slices.Contains(flow.Scopes, scope) {
			token.Refresh.Clear()
			return keychain.Secret{}, errors.New("the Google grant exceeds the requested read-only scopes; revoke the grant and try again. Nothing was saved")
		}
	}
	return token.Refresh, nil
}

// Change only the known starter rule. Do not reinterpret or overwrite a policy the person edited.
func pairedEmailTextRules(body []byte, email string, calendar bool) ([]byte, error) {
	headers, text := pairedGoogleStarter(email, calendar, false), pairedGoogleStarter(email, calendar, true)
	if bytes.Equal(body, headers) || bytes.Equal(body, text) {
		return text, nil
	}
	for _, github := range []string{pairedGitHubRules, pairedGitHubBaseRules} {
		gh := []byte(github)
		for _, gmail := range [][]byte{headers, text} {
			if bytes.Equal(body, joinPairedStarters(gh, gmail)) {
				return joinPairedStarters(gh, text), nil
			}
			if bytes.Equal(body, joinPairedStarters(gmail, gh)) {
				return joinPairedStarters(text, gh), nil
			}
		}
	}
	return nil, errors.New("email-text setup needs the unchanged paired starter rules; existing rules were kept and nothing was saved")
}

func joinPairedStarters(first, second []byte) []byte {
	return append(bytes.Clone(first), bytes.TrimPrefix(second, []byte("rules:\n"))...)
}

func (a *app) reconsentPairedGoogle(ctx context.Context, p *pairedEnrollment, cfg *config.Config, email string, open, manageService bool) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	if !a.pairHasTerminal() {
		return errors.New("run email-text reconsent in a terminal; nothing was saved")
	}
	gmail := slices.IndexFunc(cfg.Sources, func(s config.Source) bool { return s.Kind == "gmail" && s.SourceName() == "gmail" })
	if gmail < 0 || cfg.Mode != config.Send {
		return errors.New("enroll paired Gmail before requesting reconsent; nothing was saved")
	}
	account := cfg.Sources[gmail].Account
	if email != "" && email != account {
		return errors.New("--account must match the enrolled Gmail account; nothing was saved")
	}
	var names, kinds []string
	for _, s := range cfg.Sources {
		if s.IsGoogle() && s.Account == account {
			names = append(names, s.SourceName())
			kinds = append(kinds, s.Kind)
		}
	}
	body, err := pairedEmailTextRules(p.rules, account, slices.Contains(kinds, "calendar"))
	if err != nil {
		return err
	}
	grant, err := a.pairedRelay(ctx, p, cfg)
	if err != nil {
		return err
	}
	if err := requirePairedIdentity(grant, "email:"+account); err != nil {
		return err
	}
	in := bufio.NewReader(a.stdin)
	seedPrivateList := cfg.Seal.Owner.Empty()
	if err := a.pairedPrivacy(cfg, in); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := a.collectorStore(cfg, false)
	if err != nil {
		return err
	}
	clientSlot, refreshSlot := keychain.GoogleClientAccount(account), keychain.GoogleRefreshAccount(account)
	client, err := store.Get(clientSlot)
	if err != nil {
		return err
	}
	defer client.Clear()
	fmt.Fprintln(a.stderr, emailTextNotice)
	scopes := google.Scopes(kinds, true)
	refresh, err := a.pairedGoogleConsent(ctx, cfg, account, scopes, client, open)
	if err != nil {
		return err
	}
	defer refresh.Clear()
	creds := []pairedCredential{{clientSlot, client}, {refreshSlot, refresh}}
	if err := a.checkPairedGoogleProfile(ctx, cfg, creds, scopes); err != nil {
		return err
	}
	if !keychain.NewSignalPrompts(in, a.stderr).Confirm(ctx, "Save this grant and enable sealed email text in starter-gmail-colleague?") {
		if err := ctx.Err(); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Not confirmed. No local changes were made. Revoking Beacon access in your Google Account also revokes the earlier headers-only grant for this client.")
		return nil
	}
	if err := a.publishPairedEmailText(ctx, p, cfg, gmail, names, body, creds[1], seedPrivateList); err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, "Accepted sealed email text for matching new Gmail events. Cursors and previously sent events were not changed.")
	return a.restartPairedCollector(ctx, p.dir, in, manageService)
}

func (a *app) checkPairedGoogleProfile(ctx context.Context, cfg *config.Config, creds []pairedCredential, scopes []string) error {
	srcs, err := a.buildSourcesWith(cfg, a.pairedCredentialLookup(cfg, creds))
	if err != nil {
		return err
	}
	for _, s := range srcs {
		g, ok := s.(*google.Gmail)
		if !ok || g.Name() != "gmail" {
			continue
		}
		hosts := g.Hosts()
		transport := a.transport
		if transport == nil {
			transport = egress.Transport
		}
		http := limited.HTTPClient(egress.Guard(hosts, transport(hosts)))
		defer http.CloseIdleConnections()
		g.SetHTTP(http)
		if err := g.CheckProfile(ctx, scopes); errors.Is(err, source.ErrIdentity) {
			return errors.New("gmail: the provider verified a different account; nothing was saved")
		} else if err != nil {
			return fmt.Errorf("gmail: %s; could not verify the new grant against the enrolled profile; nothing was saved", runner.Classify(err))
		}
		return nil
	}
	return errors.New("the paired Gmail source could not be verified; nothing was saved")
}

func (a *app) publishPairedEmailText(ctx context.Context, p *pairedEnrollment, cfg *config.Config, gmail int, names []string, body []byte, refresh pairedCredential, seedPrivateList bool) error {
	if cfg.Seal.Owner.Empty() {
		return errPairedEmailTextPrivateList
	}
	lock, err := localstate.LockCollectorSetup(p.dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := a.revalidatePairedPublication(ctx, p, cfg, names, map[string]string{"gmail": "gmail:"}, nil); err != nil {
		return err
	}
	store, err := a.collectorStore(cfg, false)
	if err != nil {
		return err
	}
	if err := store.Set(refresh.slot, refresh.secret); err != nil {
		return err
	}
	// TODO(PR A): Submit the rules proposal for approval instead of publishing the edit directly.
	// This fallback is reachable only after typed terminal consent. Publish the private list and opt-in
	// together before the rule, so a failed rule write cannot activate email text without the list.
	if seedPrivateList || !cfg.Sources[gmail].EmailText {
		cfg.Sources[gmail].EmailText = true
		if err := localstate.WritePairedCollector(p.dir, p.prep, cfg); err != nil {
			return fmt.Errorf("saved the new Google grant, but could not confirm the collector config; rerun reconsent: %w", err)
		}
	}
	if !bytes.Equal(body, p.rules) {
		if err := approval.WritePrivate(cfg.RulesPath(), body); err != nil {
			return fmt.Errorf("saved the new Google grant, but could not confirm the starter rule edit; rerun reconsent: %w", err)
		}
	}
	return nil
}
