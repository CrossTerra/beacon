package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cursor"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/google/googletest"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/project"
	"github.com/CrossTerra/beacon/internal/rules"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/source"
)

func setupPairedGoogleTest(t *testing.T, approvedEmail string, calendar bool) (*app, *strings.Builder, string, *googletest.Server, []string, func([]string), string) {
	t.Helper()
	dir, pair, signal := pairedPilot(t, "email:"+approvedEmail, "github:user:fixture")
	googleAPI := googletest.New(t)
	// The stock t1 fixture already has a reply; open state needs an unanswered conversation.
	googleAPI.Routes["/gmail/v1/users/me/threads/t1"] = func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.Replace(googletest.ThreadT1, `"labelIds":["SENT"]`, `"labelIds":["DRAFT"]`, 1))
	}
	kinds := []string{"gmail"}
	if calendar {
		kinds = append(kinds, "calendar")
	}
	googleAPI.Scope = strings.Join(google.Scopes(kinds, false), " ")
	clientFile := filepath.Join(t.TempDir(), "client.json")
	must(t, os.WriteFile(clientFile, []byte(googletest.ClientFile), 0o600))
	a, _, _ := previewCLI()
	var transcript strings.Builder
	a.stdout, a.stderr = &transcript, &transcript
	a.euid = func() int { return 501 }
	a.now = func() time.Time { return time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC) }
	a.transport = pilotTransport(t, pair, signal.URL, "")
	a.setupServiceCommand = stoppingSetupService
	a.google = pairedGoogleFixtureEndpoints(t, googleAPI, approvedEmail, googleAPI.Scope)
	a.stdin = strings.NewReader("y\n")
	args := []string{"source", "add", "google", "--client-file", clientFile, "--open"}
	if !calendar {
		args = append(args, "--gmail")
	}
	return a, &transcript, dir, googleAPI, args, func(p []string) { signal.Restrict(p...) }, signal.URL
}

func pairedGoogleFixtureEndpoints(t *testing.T, googleAPI *googletest.Server, email, scopes string) googleEndpoints {
	t.Helper()
	return googleEndpoints{tokenURL: googleAPI.URL + "/token", gmailBase: googleAPI.URL, apiBase: googleAPI.URL, open: func(consent string) error {
		u, err := url.Parse(consent)
		if err != nil {
			return err
		}
		q := u.Query()
		if q.Get("login_hint") != email || q.Get("scope") != scopes || q.Get("prompt") != "consent" || q.Get("code_challenge_method") != "S256" {
			t.Error("wrong default account or requested grant")
		}
		googleAPI.Challenge = q.Get("code_challenge")
		callback := fmt.Sprintf("%s?code=%s&state=%s", q.Get("redirect_uri"), url.QueryEscape(googleAPI.Code), url.QueryEscape(q.Get("state")))
		resp, err := http.Get(callback)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Error("callback was refused")
		}
		return nil
	}}
}

func TestPairedGoogleCollector(t *testing.T) {
	a, out, dir, googleAPI, args, restrict, signalURL := setupPairedGoogleTest(t, googletest.Email, true)
	restrict([]string{"gmail:*", "calendar:*"})
	// Observe the fake's POST without involving the fixture's normal Signal transport.
	var posted [][]byte
	transport := a.transport
	a.transport = func(hosts []string) http.RoundTripper {
		rt := transport(hosts)
		return grantTransport(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodPost && r.URL.Host == "signal.fixture.test" && r.URL.Path == "/api/events" {
				copy, err := r.GetBody()
				if err != nil {
					return nil, err
				}
				var body bytes.Buffer
				_, err = body.ReadFrom(copy)
				copy.Close()
				if err != nil {
					return nil, err
				}
				posted = append(posted, body.Bytes())
			}
			return rt.RoundTrip(r)
		})
	}
	if code := a.main(t.Context(), args); code != 0 {
		t.Fatalf("source add: %s", out)
	}
	if len(posted) != 0 || !strings.Contains(out.String(), "starter-gmail-colleague") || !strings.Contains(out.String(), "Send these to Signal? [y/N]") {
		t.Fatal("expected an in-memory preview of the selected sources")
	}
	for _, secret := range []string{googletest.ClientSecret, googletest.Refresh, googletest.Access, googleAPI.Code} {
		if strings.Contains(out.String(), secret) {
			t.Fatal("a fixture credential was printed")
		}
	}
	var sanitized []string
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.Contains(line, "accounts.google.com") {
			line = "  [Google consent URL]"
		} else if strings.HasPrefix(line, "Waiting for the redirect to ") {
			line = "Waiting for the redirect to [loopback]"
		}
		sanitized = append(sanitized, line)
	}
	t.Logf("Google transcript:\n%s", strings.Join(sanitized, "\n"))
	cfg, err := a.loadConfig("")
	must(t, err)
	st, err := cursor.Read(cfg.StatePath())
	must(t, err)
	if !st.Accepted("gmail") || !st.Accepted("calendar") || cfg.Person.Identities["gmail"] != "email:"+googletest.Email {
		t.Fatal("not accepted by source")
	}
	out.Reset()
	if a.main(t.Context(), []string{"rules", "check"}) != 0 || !strings.Contains(out.String(), "4 rules, 0 warnings, no errors") {
		t.Fatalf("rules check: %s", out)
	}
	prep, err := localstate.LoadSignalPreparation(dir)
	must(t, err)
	restrictions := collectorRestrictions(cfg)
	if prep == nil || restrictions.Person != prep.Person || restrictions.Origin != prep.Origin || restrictions.Handle != prep.Handle {
		t.Fatal("collector confirmations are not bound to the pairing")
	}
	must(t, restrictions.SetConfirmed("gmail:", true))
	must(t, restrictions.SetConfirmed("calendar:", true))
	if a.main(t.Context(), []string{"run", "--once", "--summary"}) != 0 {
		t.Fatalf("send: %s (%s)", out, signalURL)
	}
	found := false
	for _, b := range posted {
		var event struct {
			Type       string
			To         []string
			By, Sealed json.RawMessage
		}
		must(t, json.Unmarshal(b, &event))
		if event.Type != "gmail.received" {
			continue
		}
		found = true
		if !reflect.DeepEqual(event.To, []string{"@fixture"}) || event.By != nil || !bytes.Contains(event.Sealed, []byte(`"subject"`)) ||
			!bytes.Contains(event.Sealed, []byte(`"owner+agents"`)) || bytes.Contains(b, []byte(`"body"`)) {
			t.Fatalf("bad sealed ask: %s", b)
		}
	}
	if !found {
		t.Fatal("no Gmail ask sent")
	}
	for _, req := range googleAPI.Requests() {
		if req.URL.Query().Get("format") == "full" {
			t.Fatal("Gmail body requested by paired collector")
		}
	}
}

func TestPairedGoogleRefusalsWriteNothing(t *testing.T) {
	for _, tc := range []struct{ name, email, want string }{
		{"unrestricted", googletest.Email, "signal admin restrict 'gmail:*'"},
		{"different profile", "someone@example.com", "the provider verified a different account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, dir, _, args, _, _ := setupPairedGoogleTest(t, tc.email, false)
			before := fixtureTree(t, dir)
			if a.main(t.Context(), args) == 0 || !strings.Contains(out.String(), tc.want) || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
				t.Fatalf("unexpected refusal or write: %s", out)
			}
		})
	}
}

func TestPairedGoogleRefusesPublicDomainBeforeOAuth(t *testing.T) {
	a, out, dir, googleAPI, args, _, _ := setupPairedGoogleTest(t, "fixture@gmail.com", false)
	before := fixtureTree(t, dir)
	if a.main(t.Context(), args) == 0 || !strings.Contains(out.String(), "the Gmail colleague rule cannot use a public email domain") ||
		len(googleAPI.Requests()) != 0 || !reflect.DeepEqual(before, fixtureTree(t, dir)) {
		t.Fatal("public-domain enrollment was not refused before OAuth")
	}
	for _, domain := range []string{"gmail.com", "OUTLOOK.com", "hotmail.com", "yahoo.co.uk", "icloud.com", "proton.me", "protonmail.com", "fastmail.fm"} {
		if !publicMailDomain("fixture@" + domain) {
			t.Errorf("allowed public domain %q", domain)
		}
	}
	if publicMailDomain("fixture@office.example.com") {
		t.Fatal("blocked a company domain")
	}
}

func TestPairedGmailStarterNearMisses(t *testing.T) {
	file, err := rules.Parse(pairedGoogleStarter("person@example.com", true, true))
	must(t, err)
	for _, tc := range []struct{ from, bulk string }{{"a@example.com", "true"}, {"a@other.com", "false"}, {"a@exampleXcom", "false"}} {
		it := source.Item{Source: "gmail", Type: "received", Addressed: true, Fields: map[string]string{"from": tc.from, "bulk": tc.bulk}}
		if file.Decide(it).Tier != rules.Never {
			t.Fatalf("Gmail near miss matched: %+v", tc)
		}
	}
	it := source.Item{Source: "gmail", Type: "sent", Fields: map[string]string{"to": "a@outside.com, b@exampleXcom"}}
	if file.Decide(it).Tier != rules.Never {
		t.Fatal("Gmail reply regular expression did not escape the domain")
	}
}

func TestPairedStarterPreservesExistingRules(t *testing.T) {
	a, _, _ := previewCLI()
	gh := []byte(pairedGitHubRules)
	g := pairedGoogleStarter("person@example.com", true, false)
	text := pairedGoogleStarter("person@example.com", true, true)
	for _, tc := range []struct{ old, new []byte }{{gh, g}, {g, gh}, {gh, text}, {text, gh}} {
		merged := a.pairedRules(tc.old, tc.new, tc.old)
		file, err := rules.Parse(merged)
		must(t, err)
		if !bytes.HasPrefix(merged, tc.old) || len(file.Rules) != 9 {
			t.Fatal("existing starter entries changed or defaults missing")
		}
	}
	custom := append([]byte("# my rules\n"), gh...)
	if !bytes.Equal(a.pairedRules(custom, g, gh), custom) {
		t.Fatal("custom rules changed")
	}
}

func TestPairedGoogleEmailTextChoice(t *testing.T) {
	for _, tc := range []struct {
		name, flag, input string
		text, prompt      bool
	}{
		{"decline by default", "", "\n", false, true},
		{"accept", "", "y\n", true, true},
		{"explicit headers", "--no-email-text", "", false, false},
		{"explicit text", "--email-text", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, _, api, args, restrict, _ := setupPairedGoogleTest(t, googletest.Email, false)
			a.pairTerminal = func() bool { return true }
			a.stdin = strings.NewReader(tc.input + "Bank.EXAMPLE, counsel.example, bank.example\ny\n")
			if tc.flag != "" {
				args = append(args, tc.flag)
			}
			wantScope := google.ScopeGmailMetadata
			if tc.text {
				wantScope = google.ScopeGmailReadonly
			}
			api.Scope = wantScope
			a.google = pairedGoogleFixtureEndpoints(t, api, googletest.Email, wantScope)
			restrict([]string{"gmail:*"})
			if a.main(t.Context(), args) != 0 || strings.Contains(out.String(), emailTextPrompt+" [y/N]") != tc.prompt {
				t.Fatalf("email text choice not honored: %s", out)
			}
			e, err := a.load("")
			must(t, err)
			if e.cfg.Sources[0].EmailText != tc.text || e.rules.ListsSealed("gmail", "body") != tc.text || e.rules.Rules[0].Seal != string(seal.Agents) ||
				slices.Contains(e.rules.Rules[0].Plain, "body") || slices.Contains(e.rules.Rules[1].Fields, "body") {
				t.Fatal("wrong starter projection or consent flag")
			}
			domains := e.cfg.Seal.Owner.Senders
			if !slices.Equal(domains[len(domains)-2:], []string{"bank.example", "counsel.example"}) || strings.Contains(out.String(), "bank.example") {
				t.Fatal("private domain was not added once, or was echoed by Beacon")
			}
			if got := api.Query("/gmail/v1/users/me/messages/m1").Get("format"); (got == "full") != tc.text {
				t.Fatalf("preview requested the wrong body format: %s", got)
			}
			if !tc.text {
				withBody, err := rules.Parse(pairedGoogleStarter(googletest.Email, false, true))
				must(t, err)
				if _, err := a.collectorEnv(e.cfg, withBody, nil); err == nil {
					t.Fatal("headers-only collector accepted a body rule without opt-in")
				}
			}
		})
	}
}

func TestDefaultPairedOwnerListRaisesEmail(t *testing.T) {
	list := defaultPairedOwnerList()
	must(t, list.Validate())
	rf, err := rules.Parse(pairedGoogleStarter("person@example.com", false, true))
	must(t, err)
	auth, err := google.NewAuth(google.AuthOptions{})
	must(t, err)
	gmail, err := google.NewGmail(google.Options{Person: "fixture", Account: "person@example.com", Auth: auth})
	must(t, err)
	for _, tc := range []struct {
		text, sender, label string
		want                seal.Level
	}{
		{"Normal mail", "", "", seal.Agents},
		{"The PAY   STUB arrived", "", "", seal.Owner},
		{"pip install", "", "", seal.Agents},
		{"PIP review", "", "", seal.Owner},
		{"Normal mail", "test@billing.adp.com", "", seal.Owner},
		{"Normal mail", "test@notadp.com", "", seal.Agents},
		{"Normal mail", "", "confidential", seal.Owner},
	} {
		it := source.Item{
			Source: "gmail", Type: "received", Subject: "gmail:fixture:thread:abc", Key: "gmail:abc:def",
			OccurredAt: time.Now(), Addressed: true, Fields: map[string]string{"from": "sender@example.com", "bulk": "false", "body": tc.text},
			Local: &source.Local{Text: map[string]string{"body": tc.text}, Labels: []string{tc.label}, Addresses: map[string][]string{"participants": {tc.sender}}},
		}
		r := runner.Runner{Rules: rf, Person: project.Person{Handle: "@fixture"}, Log: logs.Discard(), SealOwner: &list}
		rep, err := r.Process(t.Context(), []runner.Gathered{{Source: gmail, Got: source.Collected{Items: []source.Item{it}}}})
		must(t, err)
		if len(rep.Items) != 1 || rep.Items[0].Level != tc.want || rep.Items[0].Err != nil {
			t.Fatalf("wrong level for %+v: %+v", tc, rep.Items)
		}
		var b project.Body
		must(t, json.Unmarshal(rep.Items[0].Body, &b))
		if b.Body != "" || b.Sealed == nil || b.Sealed.Body != tc.text {
			t.Fatal("only the sealed projection should include the body")
		}
	}
}

func TestPairedGoogleEmailTextAfterLegacyGitHub(t *testing.T) {
	a, out, dir, api, args, restrict, _ := setupPairedGoogleTest(t, googletest.Email, false)
	cfg, p, err := a.loadPairedEnrollment(dir)
	must(t, err)
	must(t, addPairedSource(cfg, config.Source{Kind: "github", Repos: []string{"fixture/repo"}}, "github:user:fixture"))
	// Reproduce a pre-DEC-63 GitHub enrollment: no private list, with the normal starter rules.
	lock, err := localstate.LockCollectorSetup(p.dir)
	must(t, err)
	must(t, a.publishPairedCollector(p, cfg, []string{"github"}, []byte(pairedGitHubRules), nil))
	must(t, lock.Close())
	restrict([]string{"gmail:*"})
	api.Scope = google.ScopeGmailReadonly
	a.google = pairedGoogleFixtureEndpoints(t, api, googletest.Email, api.Scope)
	a.pairTerminal = func() bool { return true }
	a.stdin = strings.NewReader("bank.example\ny\n")
	if a.main(t.Context(), append(args, "--email-text")) != 0 || strings.Count(out.String(), privateDomainsPrompt) != 1 {
		t.Fatalf("Google email-text enrollment did not initialize privacy: %s", out)
	}
	e, err := a.load("")
	must(t, err)
	if len(e.cfg.Sources) != 2 || !e.cfg.Sources[1].EmailText || !e.rules.ListsSealed("gmail", "body") ||
		!slices.Contains(e.cfg.Seal.Owner.Labels, "Confidential") || !slices.Contains(e.cfg.Seal.Owner.Senders, "bank.example") {
		t.Fatal("email text and the private list were not activated together")
	}
	// Fail closed if opening a config saved by the prior version with email text on and no private list.
	e.cfg.Seal.Owner = seal.OwnerList{}
	if _, err := a.collectorEnv(e.cfg, e.rules, nil); err != localstate.ErrPairedEmailTextPrivateList {
		t.Fatalf("body rules with an empty private list did not fail closed: %v", err)
	}
}

func TestPairedPrivacyRejectsInvalidDomains(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"ok.example,user@bank.example\n", "not email addresses"},
		{"bank..example\n", "valid private sender domains"},
		{"-bank.example\n", "valid private sender domains"},
		{"bank.example:443\n", "valid private sender domains"},
		{"192.0.2.1\n", "valid private sender domains"},
	} {
		a, _, _ := previewCLI()
		a.pairTerminal = func() bool { return true }
		cfg := &config.Config{}
		err := a.pairedPrivacy(cfg, bufio.NewReader(strings.NewReader(tc.input)))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !cfg.Seal.Owner.Empty() {
			t.Errorf("invalid private domain was not refused without updating the config: %v", err)
		}
	}
}

func TestPairedGoogleReconsent(t *testing.T) {
	for _, tc := range []struct{ name, input, wantError string }{
		{"accepted legacy Gmail", "law.example\ny\n", ""},
		{"accepted pinned Gmail with existing list", "y\n", ""},
		{"blocked rules staging", "law.example\ny\n", "could not confirm the collector config and rules"},
		{"declined", "law.example\nn\n", ""},
		{"wrong profile", "y\n", "provider verified a different account"},
		{"extra Drive scope at consent", "y\n", "grant exceeds the requested read-only scopes"},
		{"missing wanted scope at consent", "y\n", "these scopes were not granted"},
		{"extra Gmail scope at refresh", "y\n", "could not verify the new grant"},
		{"missing wanted scope at refresh", "y\n", "could not verify the new grant"},
		{"unrestricted", "y\n", "private prefixes are not restricted"},
		{"custom rules", "y\n", "unchanged paired starter rules"},
		{"no terminal", "y\n", "reconsent in a terminal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, out, dir, _, initial, restrict, _ := setupPairedGoogleTest(t, googletest.Email, true)
			restrict([]string{"gmail:*", "calendar:*"})
			if a.main(t.Context(), append(initial, "--no-email-text")) != 0 {
				t.Fatalf("could not enroll headers-only Gmail: %s", out)
			}
			cfg, err := a.loadConfig("")
			must(t, err)
			switch tc.name {
			case "accepted legacy Gmail", "blocked rules staging", "declined":
				cfg.Seal.Owner = seal.OwnerList{} // a paired Gmail config from before private lists were seeded
			case "accepted pinned Gmail with existing list":
				cfg.Seal.Owner = seal.OwnerList{Senders: []string{"existing.example"}}
			}
			pairedDir, _ := localstate.PairedCollectorDir(cfg.Path)
			prep, err := localstate.LoadSignalPreparation(pairedDir)
			must(t, err)
			oldRules, err := localstate.ReadPairedCollectorRules(pairedDir)
			must(t, err)
			if tc.name == "accepted legacy Gmail" {
				cfg.RulesSHA256 = ""
				writeSealFixture(t, pairedDir, *prep, *cfg)
			} else if tc.name == "accepted pinned Gmail with existing list" || cfg.Seal.Owner.Empty() {
				writeRulesFixture(t, pairedDir, *prep, cfg, string(oldRules))
			}
			if tc.name == "accepted pinned Gmail with existing list" && cfg.RulesSHA256 != fmt.Sprintf("%x", sha256.Sum256(oldRules)) {
				t.Fatal("headers-only enrollment did not publish a rules pin")
			}
			st, err := cursor.Open(cfg.StatePath())
			must(t, err)
			marker := []byte(`{"history_id":"777"}`)
			must(t, st.Commit("gmail", marker))
			collectorState := fixtureTree(t, cfg.StatePath())
			if tc.name == "custom rules" {
				writeRulesFixture(t, pairedDir, *prep, cfg, "# my policy\n"+string(oldRules))
			}
			if tc.name == "unrestricted" {
				restrict([]string{"calendar:*"})
			}
			before := fixtureTree(t, dir)
			newAPI := googletest.New(t)
			const newRefresh = "fixture-rotated-refresh"
			scopes := google.ScopeCalendarEvents + " " + google.ScopeGmailReadonly
			newAPI.Routes["/token"] = func(w http.ResponseWriter, r *http.Request) {
				if err := r.ParseForm(); err != nil || r.PostForm.Get("client_id") != googletest.ClientID || r.PostForm.Get("client_secret") != googletest.ClientSecret {
					http.Error(w, "wrong OAuth client", http.StatusBadRequest)
					return
				}
				granted, issuedRefresh := scopes, ""
				switch r.PostForm.Get("grant_type") {
				case "authorization_code":
					issuedRefresh = newRefresh
					switch tc.name {
					case "accepted pinned Gmail with existing list":
						granted += " openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
					case "extra Drive scope at consent":
						granted += " openid " + google.ScopeDriveReadonly
					case "missing wanted scope at consent":
						granted = google.ScopeGmailReadonly + " openid"
					}
				case "refresh_token":
					if r.PostForm.Get("refresh_token") != newRefresh {
						t.Error("profile check did not use the newly issued refresh token")
					}
					switch tc.name {
					case "accepted pinned Gmail with existing list":
						granted += " openid email profile https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile"
					case "extra Gmail scope at refresh":
						granted += " email " + google.ScopeGmailMetadata
					case "missing wanted scope at refresh":
						granted = google.ScopeCalendarEvents + " profile"
					}
				default:
					t.Error("unexpected grant type")
				}
				fmt.Fprintf(w, `{"access_token":%q,"refresh_token":%q,"scope":%q,"token_type":"Bearer","expires_in":3600}`, googletest.Access, issuedRefresh, granted)
			}
			if tc.name == "wrong profile" {
				newAPI.Routes["/gmail/v1/users/me/profile"] = func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `{"emailAddress":"other@example.com","historyId":"300"}`)
				}
			}
			a.google = pairedGoogleFixtureEndpoints(t, newAPI, googletest.Email, scopes)
			transport := a.transport
			if tc.name == "blocked rules staging" {
				// Refuse staging before the opt-in and new pin can commit.
				a.transport = func(hosts []string) http.RoundTripper {
					rt := transport(hosts)
					return grantTransport(func(r *http.Request) (*http.Response, error) {
						if r.URL.Host == "signal.fixture.test" && r.URL.Path == "/api/restrictions" {
							if err := os.Chmod(cfg.RulesPath(), 0o400); err != nil {
								return nil, err
							}
						}
						return rt.RoundTrip(r)
					})
				}
			}
			a.pairTerminal = func() bool { return tc.name != "no terminal" }
			a.stdin = strings.NewReader(tc.input)
			out.Reset()
			code := a.main(t.Context(), []string{"source", "add", "google", "--email-text", "--reconsent", "--open"})
			if (code != 0) != (tc.wantError != "") || !strings.Contains(out.String(), tc.wantError) || strings.Contains(out.String(), newRefresh) {
				t.Fatalf("unexpected reconsent result: %s", out)
			}
			switch tc.name {
			case "accepted legacy Gmail", "declined":
				preview, _, found := strings.Cut(out.String(), "Save this grant and enable sealed email text")
				if !found || !strings.Contains(preview, "Default private list to be saved") ||
					!strings.Contains(preview, "PIP (case-sensitive)") || !strings.Contains(preview, "Sender domains: rippling.com") ||
					!strings.Contains(preview, "Labels: Confidential") || strings.Contains(preview, "law.example") {
					t.Fatal("reconsent should show the default words, domains and labels before asking to save them without echoing optional domains")
				}
			case "accepted pinned Gmail with existing list":
				if strings.Contains(out.String(), "Default private list to be saved") || strings.Contains(out.String(), "existing.example") {
					t.Fatal("reconsent should preserve an existing private list without printing it")
				}
			}
			var paths []string
			for _, req := range newAPI.Requests() {
				paths = append(paths, req.URL.Path)
			}
			switch tc.name {
			case "custom rules", "no terminal":
				if len(paths) != 0 {
					t.Fatal("refusal started OAuth")
				}
			case "extra Drive scope at consent", "missing wanted scope at consent":
				if !slices.Equal(paths, []string{"/token"}) {
					t.Fatalf("unexpected requests after consent scope refusal: %v", paths)
				}
			case "extra Gmail scope at refresh", "missing wanted scope at refresh":
				if !slices.Equal(paths, []string{"/token", "/token"}) {
					t.Fatalf("unexpected requests after scope refusal: %v", paths)
				}
			default:
				if !slices.Equal(paths, []string{"/token", "/token", "/gmail/v1/users/me/profile"}) {
					t.Fatalf("reconsent must get a fresh grant and check only the profile: %v", paths)
				}
			}
			if !strings.HasPrefix(tc.name, "accepted") && tc.name != "blocked rules staging" {
				if !reflect.DeepEqual(before, fixtureTree(t, dir)) {
					t.Fatal("declined/refused reconsent changed local state")
				}
				return
			}
			if tc.name == "blocked rules staging" {
				must(t, os.Chmod(cfg.RulesPath(), 0o600))
				e, err := a.load("")
				must(t, err)
				if e.cfg.Sources[0].EmailText || !e.cfg.Seal.Owner.Empty() || e.rules.Lists("gmail", "body") ||
					e.cfg.RulesSHA256 != cfg.RulesSHA256 ||
					!reflect.DeepEqual(collectorState, fixtureTree(t, cfg.StatePath())) {
					t.Fatal("blocked staging changed the previously committed policy or cursor state")
				}
				a.transport = transport
				a.stdin = strings.NewReader(tc.input)
				out.Reset()
				if a.main(t.Context(), []string{"source", "add", "google", "--email-text", "--reconsent", "--open"}) != 0 {
					t.Fatalf("retry did not finish: %s", out)
				}
			}
			e, err := a.load("")
			must(t, err)
			_, pinned, err := localstate.LoadPairedCollector(pairedDir, *prep)
			must(t, err)
			if string(pinned) != string(pairedGoogleStarter(googletest.Email, true, true)) ||
				e.cfg.RulesSHA256 != fmt.Sprintf("%x", sha256.Sum256(pinned)) || e.cfg.RulesSHA256 == cfg.RulesSHA256 {
				t.Fatal("reconsent did not pin the exact replacement starter policy")
			}
			store, err := a.collectorStore(e.cfg, false)
			must(t, err)
			refresh, err := store.Get(keychain.GoogleRefreshAccount(googletest.Email))
			requirePairingKey(t, refresh, err, newRefresh)
			if !e.cfg.Sources[0].EmailText || !e.rules.ListsSealed("gmail", "body") || !reflect.DeepEqual(collectorState, fixtureTree(t, cfg.StatePath())) {
				t.Fatal("reconsent did not activate just the email-text change")
			}
			if tc.name == "accepted pinned Gmail with existing list" {
				if !reflect.DeepEqual(e.cfg.Seal.Owner, cfg.Seal.Owner) || strings.Contains(out.String(), privateDomainsPrompt) {
					t.Fatal("reconsent did not preserve the existing private list verbatim")
				}
			} else if !slices.Contains(e.cfg.Seal.Owner.Labels, "Confidential") || !slices.Contains(e.cfg.Seal.Owner.Senders, "law.example") {
				t.Fatal("legacy reconsent did not seed the private list and save the optional domain")
			}
		})
	}
}
