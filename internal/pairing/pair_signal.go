// Package pairing exchanges a Signal pairing code for keys and checks what Signal says about them.
package pairing

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/signalpeer"
	"github.com/CrossTerra/beacon/internal/statefile"
)

const signalPairPath = "/api/beacon/pair"

var (
	// A request handed to the transport may have reached Signal even without a usable reply.
	ErrPairingOutcomeUnknown = errors.New("unexpected answer from Signal pairing or lost response; the outcome is unknown")
	// HTTP 200 tells us the exchange succeeded even if its body is unreadable or fails checks.
	ErrPairingInvalidSuccess = errors.New("unexpected answer from Signal pairing: the successful response failed validation")
	// A client refusal other than a timeout did not issue or rotate keys.
	ErrPairingRefused = errors.New("the pairing exchange was refused")
)

func pairingRefused(status int) error {
	return fmt.Errorf("%w (HTTP %d); nothing changed. Get a new code from the Beacon page and try again", ErrPairingRefused, status)
}

func SignalPairingEgress(origin string) (egress.Host, error) {
	h, err := signalpeer.OriginHost(origin)
	if err != nil {
		return egress.Host{}, errors.New("pairing with Signal requires an HTTPS origin (HTTP only on a literal loopback IP), with no path, query or credentials")
	}
	routes := append([]string{"GET " + signalpeer.SignalCapabilitiesPath, "POST " + signalPairPath}, signalVerificationRoutes()...)
	return h.WithRoutes("Signal onboarding", routes), nil
}

type issuedSecret struct{ keychain.Secret }

func (s *issuedSecret) UnmarshalJSON(b []byte) error {
	var raw string
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if strings.TrimSpace(raw) != raw {
		return errors.New("invalid issued credential")
	}
	var err error
	s.Secret, err = keychain.FromString(raw)
	return err
}

type pairedRole struct {
	Actor struct{ ID, Handle string }
	Key   struct {
		ID               string
		Secret           issuedSecret
		Scopes           []string
		IdentityPrefixes []string `json:"identity_prefixes"`
	}
}

type SignalPairing struct {
	Person               struct{ ID, Handle string }
	App                  *pairedRole `json:"approval_app"`
	Collector, Assistant *pairedRole
	Capabilities         signalpeer.SignalCapabilities `json:"-"`
}

func (p *SignalPairing) Clear() {
	for _, role := range []*pairedRole{p.App, p.Collector, p.Assistant} {
		if role != nil {
			role.Key.Secret.Clear()
		}
	}
}

func (p *SignalPairing) Credentials() (app, collector, assistant keychain.Secret) {
	if p.Collector != nil {
		collector = p.Collector.Key.Secret.Secret
	}
	return p.App.Key.Secret.Secret, collector, p.Assistant.Key.Secret.Secret
}

// ExchangeSignalPairing sends one POST at the already confirmed origin. Even if its reply is
// lost, the caller must not retry this exchange or print anything from the server's error body.
func ExchangeSignalPairing(ctx context.Context, origin string, bearer keychain.Secret, keepCollector bool, transport func([]string) http.RoundTripper, check func() error) (*SignalPairing, error) {
	host, err := SignalPairingEgress(origin)
	if err != nil {
		return nil, err
	}
	if !keychain.SignalAPIKey(bearer) {
		return nil, errors.New("invalid Signal pairing bearer")
	}
	caps, err := signalpeer.ReadSignalCapabilities(ctx, origin, buildinfo.Pairing, bearer.Authorize, transport)
	const codeUnused = "the pairing code was not exchanged; it is still usable within its original ten-minute validity period"
	if err != nil {
		return nil, fmt.Errorf("%w; %s", err, codeUnused)
	}
	if !caps.Unknown() && !caps.Compatible() {
		return nil, fmt.Errorf("%s: the server does not advertise Beacon's contract format; %s", signalpeer.ContractsFormatMismatch, codeUnused)
	}
	if name := caps.PairingMissing(keepCollector); name != "" {
		return nil, fmt.Errorf("%w; ask the server operator to update Beacon pairing support; %s", signalpeer.MissingCapability(name), codeUnused)
	}
	if err := check(); err != nil {
		return nil, err
	}
	v := newSignalCheck(origin, host, transport)
	defer v.client.CloseIdleConnections()
	body := `{"roles":["collector","assistant","approval_app"]}`
	if keepCollector {
		body = `{"roles":["assistant","approval_app"]}`
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+signalPairPath, strings.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid Signal pairing request")
	}
	r.GetBody = nil // do not replay the POST, even on a transport retry or redirect
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", buildinfo.UserAgent(buildinfo.Pairing))
	bearer.Authorize(r.Header)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	res, err := v.client.Do(r)
	if err != nil {
		return nil, ErrPairingOutcomeUnknown
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return nil, errors.New("this pairing code was refused by Signal; get a new code from the Beacon page")
	}
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusConflict {
		if res.StatusCode >= 400 && res.StatusCode < 500 && res.StatusCode != http.StatusRequestTimeout {
			return nil, pairingRefused(res.StatusCode)
		}
		return nil, ErrPairingOutcomeUnknown
	}
	const limit = 32 << 10
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(b)
	if res.StatusCode == http.StatusConflict {
		var p struct{ Error struct{ Code string } }
		if err == nil && len(b) <= limit && json.Unmarshal(b, &p) == nil {
			switch p.Error.Code {
			case "legacy_collector":
				return nil, errors.New("a collector made by an administrator already exists for this account; run beacon setup --pair on the Mac with that collector, or ask an administrator")
			case "no_supported_identity":
				return nil, errors.New("no supported identity is attached to this Signal account; go to People and ask an administrator to attach one")
			case "too_many_identities":
				return nil, errors.New("this Signal account has too many supported identities (maximum 20); ask an administrator")
			case "conflict":
				return nil, errors.New("the requested Beacon actors could not be assigned; ask an administrator")
			}
		}
		return nil, pairingRefused(res.StatusCode)
	}
	if err != nil || len(b) > limit {
		return nil, ErrPairingInvalidSuccess
	}
	p := new(SignalPairing)
	fields, err := statefile.ParseObject(b)
	allowed := []string{"person", "approval_app", "assistant"}
	if !keepCollector {
		allowed = append(allowed, "collector")
	}
	// ParseObject rejects duplicate fields, including those nested inside a role object.
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	_, unexpected := statefile.UnexpectedKey(fields, allowed...)
	if err != nil || len(fields) != len(allowed) || unexpected || dec.Decode(p) != nil || !p.valid(keepCollector, bearer) {
		p.Clear()
		return nil, ErrPairingInvalidSuccess
	}
	p.Capabilities = caps
	return p, nil
}

func (p *SignalPairing) valid(keepCollector bool, bearer keychain.Secret) bool {
	if !statefile.ValidID(p.Person.ID, "act") || !signalpeer.ValidHandle(p.Person.Handle) || p.App == nil || p.Assistant == nil || keepCollector != (p.Collector == nil) {
		return false
	}
	actors := map[string]bool{p.Person.ID: true}
	keys := make(map[string]bool)
	for _, role := range []*pairedRole{p.App, p.Assistant, p.Collector} {
		if role == nil {
			continue
		}
		want := []string{"read", "write"}
		prefixes := role.Key.IdentityPrefixes
		if role == p.Collector {
			want = append(want, "relay")
			if !narrowRelay(prefixes, prefixes) {
				return false
			}
		} else if prefixes == nil || len(prefixes) != 0 {
			return false
		}
		secret := role.Key.Secret.Secret
		if !statefile.ValidID(role.Actor.ID, "act") || !signalpeer.ValidHandle(role.Actor.Handle) || actors[role.Actor.ID] ||
			!statefile.ValidID(role.Key.ID, "key") || keys[role.Key.ID] || !keychain.SignalAPIKey(secret) || secret.Same(bearer) ||
			!keychain.SignalKeyID(secret, role.Key.ID) || !exactScopes(role.Key.Scopes, want) {
			return false
		}
		actors[role.Actor.ID], keys[role.Key.ID] = true, true
	}
	return true
}

// Check verifies claimed bindings against the credentials' actual authority at Signal.
func (p *SignalPairing) Check(ctx context.Context, t SignalCheckTarget, assistantActor string, transport func([]string) http.RoundTripper) (VerifiedSignal, string, error) {
	if t.PinPerson(p.Person.ID) != nil || t.PinPerson("@"+p.Person.Handle) != nil {
		return VerifiedSignal{}, "", errors.New("the pairing code names a different Signal person")
	}
	host, err := SignalPairingEgress(t.Origin)
	if err != nil {
		return VerifiedSignal{}, "", err
	}
	v := newSignalCheck(t.Origin, host, transport)
	defer v.client.CloseIdleConnections()
	app, collector, assistant := p.Credentials()
	verified, err := v.checkPair(ctx, t, app, collector, p.App, p.Collector)
	if err != nil {
		return VerifiedSignal{}, "", err
	}
	if p.Assistant.Actor.ID == t.CollectorActor {
		return VerifiedSignal{}, "", errors.New("the assistant and existing collector must be different actors")
	}
	me, err := v.assistant(ctx, assistant, verified.Person, assistantActor, p.Assistant)
	if err != nil {
		return VerifiedSignal{}, "", fmt.Errorf("assistant: %w", err)
	}
	return verified, me.Actor.ID, nil
}

func (v signalCheck) assistant(ctx context.Context, secret keychain.Secret, person, actor string, issued *pairedRole) (signalCaller, error) {
	return v.role(ctx, secret, person, actor, "agent", false, false, issued)
}

// CheckSignalAssistant uses the same identity and actor-details check as pairing.
func CheckSignalAssistant(ctx context.Context, origin, person, actor string, secret keychain.Secret, transport func([]string) http.RoundTripper) error {
	host, err := signalpeer.OriginHost(origin)
	if err != nil {
		return err
	}
	if !statefile.ValidID(person, "act") || !statefile.ValidID(actor, "act") || actor == person || !keychain.SignalAPIKey(secret) {
		return errors.New("invalid Signal assistant binding")
	}
	v := newSignalCheck(origin, host, transport)
	defer v.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, v.client.Timeout) // one budget for both reads before the first POST
	defer cancel()
	_, err = v.assistant(ctx, secret, person, actor, nil)
	return err
}
