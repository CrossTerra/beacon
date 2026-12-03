package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/google"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	googleSendScope        = "https://www.googleapis.com/auth/gmail.send"
	calendarEvents         = "calendar.events"
	calendarOwned          = "calendar.events.owned"
	googleTokenInfoTimeout = 3 * time.Second // leave time for the Calendar proof if tokeninfo stalls
	googleProfile          = google.GmailBase + "/gmail/v1/users/me/profile?fields=emailAddress"
	googlePrimaryEvents    = google.APIBase + "/calendar/v3/calendars/primary/events"
	googleUnauthorized     = "google_actions_unauthorized"
	googleScopeMismatch    = "google_actions_scope_mismatch"
	googleSameClient       = "google_actions_same_client"
	googleAccountMismatch  = "google_actions_account_mismatch"
	googleReadMissing      = "google_actions_read_missing"
	googleReadInvalid      = "google_actions_read_invalid"
)

type GoogleSettings struct {
	Account       string `json:"account"`
	CalendarScope string `json:"calendar_scope,omitempty"`
}

func (s GoogleSettings) valid() bool {
	a, err := mail.ParseAddress(s.Account)
	return err == nil && a.Name == "" && a.Address == s.Account && len(s.Account) <= 254 &&
		s.Account == strings.ToLower(s.Account) && !strings.ContainsAny(s.Account, "\x00\r\n") &&
		(s.CalendarScope == "" || s.CalendarScope == calendarOwned || s.CalendarScope == calendarEvents)
}

func (s GoogleSettings) scope() string {
	if s.CalendarScope == "" {
		return calendarOwned
	}
	return s.CalendarScope
}

func googleActionHosts() []egress.Host {
	return []egress.Host{
		{Address: "oauth2.googleapis.com:443", Purpose: "Google actions: exchange and refresh separate grants; compare token identities; revoke the action project"},
		{Address: "gmail.googleapis.com:443", Purpose: "Google actions: verify the read grant's Gmail profile"},
		{Address: "www.googleapis.com:443", Purpose: "Google actions: verify the write grant's primary Calendar account if token identities are unavailable"},
	}
}

type GoogleActions struct {
	settings GoogleSettings
	dir      string
	http     *http.Client
	mu       sync.Mutex // serializes local grant publication and Disconnect
}

func newGoogleActions(s GoogleSettings, dir string, transport func([]string) http.RoundTripper) *GoogleActions {
	return &GoogleActions{settings: s, dir: dir, http: providerHTTP(egress.Addresses(googleActionHosts()), transport)}
}

func (g *GoogleActions) Account() string       { return g.settings.Account }
func (g *GoogleActions) CalendarScope() string { return g.settings.scope() }

func googleReadScopes() []string {
	return []string{google.ScopeGmailMetadata, google.ScopeCalendarEvents}
}

func (g *GoogleActions) writeScopes() []string {
	return []string{googleSendScope, google.APIBase + "/auth/" + g.CalendarScope()}
}

// Google revocation invalidates all grants in the Cloud project, not just one client.
// Require Google-issued project-number-prefixed Desktop client IDs and distinct prefixes.
var googleClientID = regexp.MustCompile(`^([0-9]+)-[a-zA-Z0-9_-]+\.apps\.googleusercontent\.com$`)

func (g *GoogleActions) separateClient(client, revoking keychain.Secret) (string, error) {
	id, err := client.OAuthClientID()
	if err != nil {
		return "", refusal(googleUnauthorized)
	}
	collectorID, err := keychain.GoogleCollectorClientID(g.dir, g.Account(), revoking)
	if errors.Is(err, keychain.ErrNotFound) {
		return "", refusal(googleAccountMismatch)
	}
	if err != nil {
		return "", refusal("credential_unavailable")
	}
	if id == collectorID {
		return "", refusal(googleSameClient)
	}
	project, existing := googleClientID.FindStringSubmatch(id), googleClientID.FindStringSubmatch(collectorID)
	if len(project) != 2 || len(existing) != 2 || project[1] == existing[1] {
		return "", refusal(googleSameClient)
	}
	return id, nil
}

// GoogleGrants owns the two pending refresh grants and the action OAuth client. The caller binds
// them to a single browser and expires them; Close erases the owned buffers.
type GoogleGrants struct {
	g                   *GoogleActions
	client, read, write keychain.Secret
}

func (p *GoogleGrants) Close() {
	p.client.Clear()
	p.read.Clear()
	p.write.Clear()
}

// Connect takes ownership of client. Each consent has its own PKCE, loopback listener and state.
// Refresh and independently verify both grants before handing either to the settings assertion.
func (g *GoogleActions) Connect(ctx context.Context, client keychain.Secret, consent func(write bool, link string) error) (*GoogleGrants, error) {
	p := &GoogleGrants{g: g, client: client}
	good := false
	defer func() {
		if !good {
			p.Close()
		}
	}()
	id, err := g.separateClient(client, keychain.Secret{})
	if err != nil {
		return nil, err
	}
	if err := g.readSlotAbsent(); err != nil {
		return nil, err
	}
	var readSubject string
	for _, write := range []bool{false, true} {
		scopes := googleReadScopes()
		if write {
			scopes = g.writeScopes()
		}
		f := google.Flow{HTTP: g.http, LoginHint: g.Account(), Scopes: scopes, ExactScopes: true,
			Open: func(link string) error { return consent(write, link) }}
		tok, err := f.Run(ctx, client)
		tok.Access.Clear()
		if err != nil {
			return nil, googleGrantError(err)
		}
		if write {
			p.write = tok.Refresh
			if p.read.Same(p.write) {
				return nil, refusal(googleScopeMismatch)
			}
		} else {
			p.read = tok.Refresh
		}
		if err := g.withAccess(ctx, client, tok.Refresh, scopes, func(ctx context.Context, access keychain.Secret) error {
			if !write {
				if err := g.verifyGmail(ctx, access); err != nil {
					return err
				}
				readSubject = g.tokenSubject(ctx, access, id, scopes)
				return nil
			}
			writeSubject := g.tokenSubject(ctx, access, id, scopes)
			if readSubject == "" || writeSubject == "" {
				return g.verifyCalendar(ctx, access)
			}
			if readSubject != writeSubject {
				return refusal(googleAccountMismatch)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	// Some providers change the first grant when issuing the second. Recheck the exact
	// unattended grant after both consents, before anything is published locally.
	if err := g.withAccess(ctx, client, p.read, googleReadScopes(), g.verifyGmail); err != nil {
		return nil, err
	}
	good = true
	return p, nil
}

func (g *GoogleActions) readSlotAbsent() error {
	slot, err := keychain.ReadGoogleActions(g.dir, g.Account())
	defer slot.Clear()
	if err == nil {
		return refusal("google_actions_already_connected")
	}
	if errors.Is(err, vault.ErrGoogleActionAccount) {
		return refusal(googleAccountMismatch)
	}
	if !errors.Is(err, keychain.ErrNotFound) {
		return refusal("credential_unavailable")
	}
	return nil
}

func googleGrantError(err error) error {
	var missing *google.ErrNotGranted
	if errors.As(err, &missing) || errors.Is(err, google.ErrUnexpectedScopes) {
		return refusal(googleScopeMismatch)
	}
	return refusal(googleUnauthorized)
}

func (g *GoogleActions) withAccess(ctx context.Context, client, refresh keychain.Secret, scopes []string, check func(context.Context, keychain.Secret) error) error {
	if !keychain.ActionToken(refresh) {
		return refusal(googleUnauthorized)
	}
	ctx, cancel := context.WithTimeout(ctx, readDeadline)
	defer cancel()
	req, err := keychain.RefreshRequest(ctx, google.TokenURL, client, refresh)
	if err != nil {
		return googleGrantError(err)
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return refusal(googleUnauthorized)
	}
	defer resp.Body.Close()
	tok, err := keychain.ReadToken(resp)
	defer tok.Access.Clear()
	defer tok.Refresh.Clear()
	if err != nil || !keychain.ActionToken(tok.Access) {
		return refusal(googleUnauthorized)
	}
	if !tok.Refresh.Empty() && !tok.Refresh.Same(refresh) {
		return refusal(googleUnauthorized) // no supported refresh-token rotation
	}
	if err := google.CheckExactScopes(tok.Scopes, scopes); err != nil {
		return googleGrantError(err)
	}
	return check(ctx, tok.Access)
}

func (g *GoogleActions) verifyGmail(ctx context.Context, access keychain.Secret) error {
	var profile struct {
		Email string `json:"emailAddress"`
	}
	if err := g.identityGet(ctx, googleProfile, access, &profile); err != nil {
		return err
	}
	if !strings.EqualFold(profile.Email, g.Account()) {
		return refusal(googleAccountMismatch)
	}
	return nil
}

// tokenSubject returns a usable Google account ID, or empty so setup can use
// the independent Calendar proof. Exact scopes are already required at exchange
// and refresh; never use tokeninfo's subject if this reply doesn't match the grant.
func (g *GoogleActions) tokenSubject(ctx context.Context, access keychain.Secret, clientID string, scopes []string) string {
	ctx, cancel := context.WithTimeout(ctx, googleTokenInfoTimeout)
	defer cancel()
	req, err := keychain.GoogleTokenInfoRequest(ctx, access)
	if err != nil {
		return ""
	}
	var info struct {
		Audience  string `json:"aud"`
		Presenter string `json:"azp"`
		Subject   string `json:"sub"`
		Scope     string `json:"scope"`
	}
	if g.readIdentity(req, &info) != nil || info.Audience != clientID || info.Presenter != "" && info.Presenter != clientID ||
		len(info.Subject) > 255 || strings.IndexFunc(info.Subject, func(r rune) bool { return r <= ' ' || r >= 0x7f }) != -1 ||
		google.CheckExactScopes(strings.Fields(info.Scope), scopes) != nil {
		return ""
	}
	return info.Subject
}

// If tokeninfo cannot identify both grants, only a self marker on a copy in the primary calendar can
// prove its account. Never trust an unmarked address, the title or login hint.
func (g *GoogleActions) verifyCalendar(ctx context.Context, access keychain.Secret) error {
	type party struct {
		Email string
		Self  bool
	}
	q := url.Values{"fields": {"items(organizer(email,self),attendees(email,self)),nextPageToken"}, "maxResults": {"50"}, "maxAttendees": {"1"}}
	for range 3 {
		var page struct {
			Items []struct {
				Organizer party
				Attendees []party
			}
			NextPageToken string
		}
		if err := g.identityGet(ctx, googlePrimaryEvents+"?"+q.Encode(), access, &page); err != nil {
			return err
		}
		found := false
		for _, item := range page.Items {
			for _, p := range append(item.Attendees, item.Organizer) {
				if p.Self {
					if !strings.EqualFold(p.Email, g.Account()) {
						return refusal(googleAccountMismatch)
					}
					found = true
				}
			}
		}
		if found {
			return nil
		}
		if page.NextPageToken == "" || len(page.NextPageToken) > 1024 {
			break
		}
		q.Set("pageToken", page.NextPageToken)
	}
	return refusal(googleAccountMismatch)
}

func (g *GoogleActions) identityGet(ctx context.Context, endpoint string, access keychain.Secret, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return refusal(googleUnauthorized)
	}
	access.Authorize(req.Header)
	return g.readIdentity(req, out)
}

// Never expose transport errors or response bodies; they can echo credentials.
func (g *GoogleActions) readIdentity(req *http.Request, out any) error {
	resp, err := g.http.Do(req)
	if err != nil {
		return refusal(googleUnauthorized)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return refusal(googleUnauthorized)
	}
	const limit = 64 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	defer clear(b)
	if err != nil || len(b) > limit || json.Unmarshal(b, out) != nil {
		return refusal(googleUnauthorized)
	}
	return nil
}

func (g *GoogleActions) writeBinding(clientID string, read keychain.Secret) vault.Binding {
	return vault.Binding{Service: "google", Origin: vault.GoogleOAuthOrigin, Account: g.Account(),
		Workspace: fmt.Sprintf("%s/%s/%x", clientID, g.CalendarScope(), keychain.ActionTokenFingerprint(read))}
}

// Save requires the data key from the settings assertion, not a window. The sealed slot
// is unusable without the matching read generation; publish that generation last.
func (p *GoogleGrants) Save(ctx context.Context, key []byte) error {
	g := p.g
	g.mu.Lock()
	defer g.mu.Unlock()
	id, err := g.separateClient(p.client, keychain.Secret{})
	if err != nil {
		return err
	}
	if err := g.readSlotAbsent(); err != nil {
		return err
	}
	if same, err := keychain.InUnattended(g.dir, p.write); err != nil || same || p.read.Same(p.write) {
		return refusal("credential_unavailable")
	}
	slot, err := keychain.GoogleActionsRead(p.client, p.read)
	defer slot.Clear()
	if err != nil || ctx.Err() != nil || keychain.StoreActionWrite(g.dir, g.writeBinding(id, p.read), p.write, key) != nil {
		return refusal("credential_unavailable")
	}
	if ctx.Err() != nil || keychain.StoreGoogleActionsRead(g.dir, g.Account(), slot) != nil {
		// Do not remove a possibly committed ciphertext on an ambiguous vault write.
		return refusal("credential_unavailable")
	}
	return nil
}

// CheckRead is the doctor probe. It never opens the write slot and never attempts a provider write.
func (g *GoogleActions) CheckRead(ctx context.Context) error {
	slot, err := keychain.ReadGoogleActions(g.dir, g.Account())
	defer slot.Clear()
	if errors.Is(err, vault.ErrGoogleActionAccount) {
		return refusal(googleAccountMismatch)
	}
	if errors.Is(err, keychain.ErrNotFound) {
		return refusal(googleReadMissing)
	}
	if err != nil {
		return err
	}
	client, read, err := slot.OpenGoogleActionsRead()
	defer client.Clear()
	defer read.Clear()
	if err != nil {
		return refusal(googleReadInvalid)
	}
	if _, err := g.separateClient(client, keychain.Secret{}); err != nil {
		return err
	}
	return g.withAccess(ctx, client, read, googleReadScopes(), g.verifyGmail)
}

// Disconnect uses only the read refresh token. Google invalidates the action project's grants;
// a remote failure does not leave a locally usable grant. Never revoke a possible collector client.
func (g *GoogleActions) Disconnect(ctx context.Context) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	slot, err := keychain.ReadGoogleActions(g.dir, g.Account())
	defer slot.Clear()
	if errors.Is(err, vault.ErrGoogleActionAccount) {
		return refusal(googleAccountMismatch)
	}
	var remote error
	if err == nil {
		client, read, err := slot.OpenGoogleActionsRead()
		defer client.Clear()
		defer read.Clear()
		remote = err
		if remote == nil {
			_, remote = g.separateClient(client, read)
		}
		if remote == nil {
			remote = g.revoke(ctx, read)
		}
		if err := keychain.DeleteGoogleActionsRead(g.dir, g.Account(), slot); err != nil && !errors.Is(err, keychain.ErrNotFound) {
			return refusal("credential_unavailable")
		}
	} else if !errors.Is(err, keychain.ErrNotFound) {
		return refusal("credential_unavailable")
	}
	if err := vault.RemoveGoogleWrite(g.dir); err != nil {
		return refusal("credential_unavailable")
	}
	if remote != nil {
		return approval.Refusal{Code: "google_actions_revoke_unconfirmed", Detail: "Local action slots were removed. Check the action project's access in your Google Account to confirm revocation."}
	}
	return nil
}

func (g *GoogleActions) revoke(ctx context.Context, read keychain.Secret) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := keychain.RevokeGoogleRequest(ctx, read)
	if err != nil {
		return err
	}
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	return errors.New("revocation not confirmed")
}
