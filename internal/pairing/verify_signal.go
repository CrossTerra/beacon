package pairing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/signalpeer"
	"github.com/CrossTerra/beacon/internal/statefile"
)

// SignalCheckTarget comes from the operator and local configuration, never from a credential.
type SignalCheckTarget struct {
	Origin, PersonID, Handle, ApprovalActor, CollectorActor string
	RelayIdentities                                         []string // configured own-activity identities the collector must be allowed to relay
}

// PinPerson adds an independent selector. An ID and a handle can coexist; Signal must confirm both.
func (t *SignalCheckTarget) PinPerson(selector string) error {
	var field *string
	if handle, ok := strings.CutPrefix(selector, "@"); ok && signalpeer.ValidHandle(handle) {
		field, selector = &t.Handle, handle
	} else if statefile.ValidID(selector, "act") {
		field = &t.PersonID
	} else {
		return errors.New("specify the intended Signal person as @handle or an act_ actor ID")
	}
	if *field != "" && *field != selector {
		return errors.New("the intended Signal person conflicts with an existing pin")
	}
	*field = selector
	return nil
}

const (
	verifyMePath    = "/api/me"
	verifyActorPath = "/api/actors/"
	verifyKeysPath  = "/api/api-keys?limit=100"
)

var signalIdentityRoutes = [...]string{"GET " + verifyMePath, "GET " + verifyActorPath + "{id}"}

func signalVerificationRoutes() []string {
	return append(slices.Clone(signalIdentityRoutes[:]), "GET "+verifyKeysPath)
}

// SignalVerificationEgress is for the v1 manual verification flow, which always requires TLS.
func SignalVerificationEgress(origin string) (egress.Host, error) {
	host, err := signalpeer.OriginHost(origin)
	if err != nil || !strings.HasPrefix(origin, "https://") {
		return egress.Host{}, errors.New("specify a trusted Signal HTTPS origin with no path, query, or credentials")
	}
	return host.WithRoutes("Signal onboarding verification", signalVerificationRoutes()), nil
}

// VerifySignalPair uses only documented reads at the independently pinned origin. It does not open
// local credentials or save anything, and does not use the collector key to test a write.
func VerifySignalPair(ctx context.Context, t SignalCheckTarget, app, collector keychain.Secret, transport func([]string) http.RoundTripper) error {
	_, err := CheckSignalPair(ctx, t, app, collector, transport)
	return err
}

// VerifiedSignal contains only the verified nonsecret identity bindings.
type VerifiedSignal struct {
	Person, Handle, ApprovalActor, CollectorActor string
}

func CheckSignalPair(ctx context.Context, t SignalCheckTarget, app, collector keychain.Secret, transport func([]string) http.RoundTripper) (VerifiedSignal, error) {
	host, err := SignalVerificationEgress(t.Origin)
	if err != nil {
		return VerifiedSignal{}, err
	}
	if t.PersonID == "" && t.Handle == "" {
		return VerifiedSignal{}, errors.New("the intended Signal person must be pinned before verification")
	}
	if !keychain.SignalAPIKey(app) || !keychain.SignalAPIKey(collector) || app.Same(collector) {
		return VerifiedSignal{}, errors.New("provide two distinct, well-formed Signal API keys; no credentials were sent")
	}
	v := newSignalCheck(t.Origin, host, transport)
	defer v.client.CloseIdleConnections()
	return v.checkPair(ctx, t, app, collector, nil, nil)
}

func (v signalCheck) checkPair(ctx context.Context, t SignalCheckTarget, app, collector keychain.Secret, issuedApp, issuedCollector *pairedRole) (VerifiedSignal, error) {
	// Legacy pairing intentionally verifies only the newly issued credentials, so the approval app confirms the person.
	if issuedApp != nil && issuedCollector == nil {
		approvalApp, err := v.role(ctx, app, t.PersonID, t.ApprovalActor, "integration", true, false, issuedApp)
		if err != nil {
			return VerifiedSignal{}, fmt.Errorf("approval app: %w", err)
		}
		person, err := v.person(ctx, app, buildinfo.App, approvalApp.Actor.WorksFor, t.Handle)
		if err != nil {
			return VerifiedSignal{}, err
		}
		return VerifiedSignal{person.ID, person.Handle, approvalApp.Actor.ID, ""}, nil
	}
	// Otherwise the collector, the key Beacon keeps using, confirms the person (DEC-130).
	relay, err := v.role(ctx, collector, t.PersonID, t.CollectorActor, "integration", false, true, issuedCollector)
	if err != nil {
		return VerifiedSignal{}, fmt.Errorf("collector: %w", err)
	}
	person, err := v.person(ctx, collector, buildinfo.Collector, relay.Actor.WorksFor, t.Handle)
	if err != nil {
		return VerifiedSignal{}, err
	}
	approvalApp, err := v.role(ctx, app, person.ID, t.ApprovalActor, "integration", true, false, issuedApp)
	if err != nil {
		return VerifiedSignal{}, fmt.Errorf("approval app: %w", err)
	}
	if relay.Actor.ID == approvalApp.Actor.ID {
		return VerifiedSignal{}, errors.New("the approval app and collector must be separate Signal integrations")
	}
	if err := v.relayGrant(ctx, collector, relay, person.Identities, t.RelayIdentities, issuedCollector); err != nil {
		return VerifiedSignal{}, err
	}
	return VerifiedSignal{person.ID, person.Handle, approvalApp.Actor.ID, relay.Actor.ID}, nil
}

// person reads the person an actor works for with that actor's key, and checks it is an active human with the
// pinned handle, if one is pinned.
func (v signalCheck) person(ctx context.Context, key keychain.Secret, role buildinfo.Role, id, handle string) (signalCheckActor, error) {
	var person signalCheckActor
	if err := v.get(ctx, key, role, verifyActorPath+id, &person); err != nil {
		return person, fmt.Errorf("intended person: %w", err)
	}
	if person.ID != id || person.Type != "human" || string(person.Deactivated) != "null" ||
		!signalpeer.ValidHandle(person.Handle) || handle != "" && person.Handle != handle {
		return person, errors.New("the paired key does not work for the intended active human")
	}
	return person, nil
}

type signalCheck struct {
	origin string
	client *http.Client
}

func newSignalCheck(origin string, host egress.Host, transport func([]string) http.RoundTripper) signalCheck {
	if transport == nil {
		transport = egress.Transport
	}
	allowed := []string{host.Address}
	return signalCheck{origin, &http.Client{Transport: egress.Guard(allowed, transport(allowed)), Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

type signalCheckActor struct {
	ID, Type, Handle string
	WorksFor         string          `json:"works_for"`
	ApprovalApp      *bool           `json:"approval_app"`
	Deactivated      json.RawMessage `json:"deactivated_at"`
	Directory        *bool
	Executes         []string
	Reconciles       []string
	Identities       []string
}

type signalCaller struct {
	Actor   signalCheckActor
	Scopes  []string
	Curator *bool
	Key     struct{ ID string }
}

// SignalIdentityMismatch means Signal did not confirm the required role, pins or actor capabilities.
type SignalIdentityMismatch string

func (e SignalIdentityMismatch) Error() string { return string(e) }

// SignalCheckHTTPError carries only the status of a refused verification read.
type SignalCheckHTTPError struct{ Status int }

func (e SignalCheckHTTPError) Error() string {
	return fmt.Sprintf("verification read refused by Signal (HTTP %d)", e.Status)
}

var ErrSignalCheckResponse = errors.New("invalid verification response from Signal")

func (v signalCheck) role(ctx context.Context, secret keychain.Secret, person, actor, actorType string, isApp, relay bool, issued *pairedRole) (signalCaller, error) {
	me, err := v.caller(ctx, secret, person, actor, actorType, isApp, relay, issued)
	if err != nil {
		return me, err
	}
	return me, v.roleDetails(ctx, secret, signalClientRole(actorType, isApp), me.Actor, isApp)
}

func signalClientRole(actorType string, isApp bool) buildinfo.Role {
	if isApp {
		return buildinfo.App
	}
	if actorType == "agent" {
		return buildinfo.Assistant
	}
	return buildinfo.Collector
}

func (v signalCheck) roleDetails(ctx context.Context, secret keychain.Secret, role buildinfo.Role, m signalCheckActor, isApp bool) error {
	var detail signalCheckActor
	if err := v.get(ctx, secret, role, verifyActorPath+m.ID, &detail); err != nil {
		return err
	}
	if detail.ID != m.ID || detail.Type != m.Type || detail.WorksFor != m.WorksFor || string(detail.Deactivated) != "null" ||
		!approvalAppFlag(detail.ApprovalApp, isApp) || detail.Directory == nil || *detail.Directory ||
		detail.Executes == nil || len(detail.Executes) != 0 || detail.Reconciles == nil || len(detail.Reconciles) != 0 {
		return SignalIdentityMismatch("the Signal actor details did not confirm an active actor without other capabilities")
	}
	return nil
}

func (v signalCheck) caller(ctx context.Context, secret keychain.Secret, person, actor, actorType string, isApp, relay bool, issued *pairedRole) (signalCaller, error) {
	var me signalCaller
	if err := v.get(ctx, secret, signalClientRole(actorType, isApp), verifyMePath, &me); err != nil {
		return me, err
	}
	want := []string{"read", "write"}
	if relay {
		want = append(want, "relay")
	}
	m := me.Actor
	if m.Type != actorType || !statefile.ValidID(m.ID, "act") || !statefile.ValidID(m.WorksFor, "act") || m.ID == m.WorksFor ||
		!approvalAppFlag(m.ApprovalApp, isApp) || me.Curator == nil || *me.Curator || !exactScopes(me.Scopes, want) {
		return me, SignalIdentityMismatch("the Signal response did not confirm the required actor role and exact scopes")
	}
	if person != "" && person != m.WorksFor || actor != "" && actor != m.ID {
		return me, SignalIdentityMismatch("the actor does not match the intended person or existing actor pin")
	}
	if issued != nil && (m.ID != issued.Actor.ID || m.Handle != issued.Actor.Handle || me.Key.ID != issued.Key.ID) {
		return me, errors.New("the issued key does not match its Signal actor or key ID")
	}
	return me, nil
}

// approvalAppFlag checks an actor's approval_app field. The approval app must say true. Any other role may say
// false or leave it out, as Signal does once it no longer has approval apps (DEC-130).
func approvalAppFlag(flag *bool, isApp bool) bool {
	if isApp {
		return flag != nil && *flag
	}
	return flag == nil || !*flag
}

func exactScopes(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, scope := range want {
		if !slices.Contains(got, scope) {
			return false
		}
	}
	return true
}

// CollectorRelay independently reads the active paired key's exact relay identities.
// It neither uses the approval app key nor attempts a write.
func CollectorRelay(ctx context.Context, t SignalCheckTarget, key keychain.Secret, transport func([]string) http.RoundTripper) ([]string, error) {
	host, err := signalpeer.OriginHost(t.Origin)
	if err != nil || !statefile.ValidID(t.PersonID, "act") || !statefile.ValidID(t.CollectorActor, "act") || !keychain.SignalAPIKey(key) {
		return nil, errors.New("invalid paired collector binding")
	}
	v := newSignalCheck(t.Origin, host, transport)
	defer v.client.CloseIdleConnections()
	me, err := v.caller(ctx, key, t.PersonID, t.CollectorActor, "integration", false, true, nil)
	if err != nil {
		return nil, err
	}
	grant, err := v.readRelayGrant(ctx, key, me)
	if err != nil {
		return nil, err
	}
	if !narrowRelay(grant, grant) {
		return nil, errors.New("the paired collector relay must name only exact supported identities; pair again")
	}
	return grant, nil
}

func (v signalCheck) relayGrant(ctx context.Context, key keychain.Secret, me signalCaller, attached, required []string, issued *pairedRole) error {
	grant, err := v.readRelayGrant(ctx, key, me)
	if err != nil {
		return err
	}
	if !narrowRelay(grant, attached) {
		return errors.New("the collector relay must name only exact supported identities attached to the intended person; no wildcards")
	}
	if issued != nil && !exactScopes(issued.Key.IdentityPrefixes, grant) {
		return errors.New("the issued collector grant does not match the verified grant")
	}
	for _, identity := range required {
		// Signal lowercases email addresses before matching. Provider account addresses
		// are ASCII; do not guess at JavaScript's Unicode case conversion otherwise.
		if strings.HasPrefix(identity, "email:") && !strings.ContainsFunc(identity, func(r rune) bool { return r > unicode.MaxASCII }) {
			identity = strings.ToLower(identity)
		}
		if !slices.Contains(grant, identity) {
			return errors.New("the collector relay grant does not cover all configured own-activity identities")
		}
	}
	return nil
}

func (v signalCheck) readRelayGrant(ctx context.Context, key keychain.Secret, me signalCaller) ([]string, error) {
	if !statefile.ValidID(me.Key.ID, "key") {
		return nil, errors.New("the Signal response did not identify the collector key for grant verification")
	}
	var page struct {
		Data []struct {
			ID               string
			ActorID          string `json:"actor_id"`
			Scopes           []string
			IdentityPrefixes []string        `json:"identity_prefixes"`
			Revoked          json.RawMessage `json:"revoked_at"`
			SignedIn         *bool           `json:"signed_in"`
		}
	}
	if err := v.get(ctx, key, buildinfo.Collector, verifyKeysPath, &page); err != nil {
		return nil, fmt.Errorf("collector grant: %w", err)
	}
	var grant []string
	found := false
	for _, k := range page.Data {
		if k.ID != me.Key.ID {
			continue
		}
		if found || k.ActorID != me.Actor.ID || !exactScopes(k.Scopes, me.Scopes) || string(k.Revoked) != "null" || k.SignedIn == nil || *k.SignedIn {
			return nil, errors.New("the Signal key list did not confirm the collector key's specific active grant")
		}
		grant = k.IdentityPrefixes
		found = true
	}
	if !found {
		return nil, errors.New("the collector key's grant was not found in the first 100 Signal keys for its actor")
	}
	return grant, nil
}

func narrowRelay(grant, identities []string) bool {
	if len(grant) == 0 || len(grant) > 20 {
		return false
	}
	for i, identity := range grant {
		if len(identity) > 200 || strings.ContainsRune(identity, '*') || strings.ContainsFunc(identity, unicode.IsSpace) ||
			strings.ContainsFunc(identity, unicode.IsControl) || !slices.Contains(identities, identity) || slices.Contains(grant[:i], identity) {
			return false
		}
		supported := false
		for _, stem := range []string{"github:user:", "jira:account:", "slack:user:", "email:"} {
			if name, ok := strings.CutPrefix(identity, stem); ok && name != "" {
				supported = true
				break
			}
		}
		if !supported {
			return false
		}
	}
	return true
}

func (v signalCheck) get(ctx context.Context, secret keychain.Secret, role buildinfo.Role, path string, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, v.origin+path, nil)
	if err != nil {
		return errors.New("invalid Signal verification request")
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", buildinfo.UserAgent(role))
	secret.Authorize(r.Header)
	res, err := v.client.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("could not reach the pinned Signal origin")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return SignalCheckHTTPError{Status: res.StatusCode}
	}
	const limit = 1 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(b)
	if err != nil {
		return errors.New("invalid verification response from Signal")
	}
	if len(b) > limit || json.Unmarshal(b, out) != nil {
		return ErrSignalCheckResponse
	}
	return nil
}
