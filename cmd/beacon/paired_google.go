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

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
)

const pairedGmailRules = `rules:
  - {name: starter-gmail-colleague, match: {source: gmail, type: received, addressed: true, fields: {from: {glob: '*@%s'}, bulk: "false"}}, tier: send, seal: owner+agents, fields: [subject, from, link], ask: me}
  - {name: starter-gmail-reply, match: {source: gmail, type: sent, fields: {to: {regex: '(.*, )?[^,]*@%s(, .*)?'}}}, tier: send, seal: owner+agents}
`

const pairedCalendarRules = `  - {name: starter-calendar-invite, match: {source: calendar, type: response_needed}, tier: send, seal: owner+agents, fields: [title, start, organizer, link], ask: me}
  - {name: starter-calendar-answered, match: {source: calendar, type: responded}, tier: send, seal: owner+agents}
`

func pairedGoogleStarter(email string, calendar bool) []byte {
	_, domain, _ := strings.Cut(email, "@") // already validated by config validation
	body := fmt.Sprintf(pairedGmailRules, domain, regexp.QuoteMeta(domain))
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
			return append(bytes.Clone(existing), bytes.TrimPrefix(starter, []byte("rules:\n"))...)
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

func (a *app) addPairedGoogle(ctx context.Context, p *pairedEnrollment, cfg *config.Config, email, clientFile string, calendar, open, manageService bool) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	if clientFile == "" {
		return errors.New("pass --client-file with the company's Google Desktop OAuth client JSON")
	}
	for _, s := range cfg.Sources {
		if s.IsGoogle() {
			return fmt.Errorf("this Google account is already enrolled; use beacon source review %s", s.SourceName())
		}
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
	names := []string{"gmail"}
	if calendar {
		names = append(names, "calendar")
	}
	for _, name := range names {
		if err := addPairedSource(cfg, config.Source{Kind: name, Account: email}, "email:"+email); err != nil {
			return err
		}
	}
	body := a.pairedRules(p.rules, pairedGoogleStarter(email, calendar), []byte(pairedGitHubRules), []byte(pairedGitHubBaseRules))
	client, err := keychain.ReadOAuthClientFile(clientFile)
	if err != nil {
		return err
	}
	defer client.Clear()
	srcs, err := a.buildSources(cfg)
	if err != nil {
		return err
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
		Scopes: google.Scopes(names, false), Out: a.stderr, LoginHint: email,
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
		return err
	}
	defer token.Access.Clear()
	defer token.Refresh.Clear()
	for _, scope := range token.Scopes {
		if !slices.Contains(flow.Scopes, scope) {
			return errors.New("the Google grant exceeds the requested read-only scopes; revoke the grant and try again. Nothing was saved")
		}
	}
	return a.previewPaired(ctx, p, cfg, names, body, []pairedCredential{
		{keychain.GoogleClientAccount(email), client}, {keychain.GoogleRefreshAccount(email), token.Refresh},
	}, bufio.NewReader(a.stdin), manageService)
}
