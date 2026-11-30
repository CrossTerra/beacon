package keychain

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

// SignalAPIKey checks the wire format only. The API must still verify the key and its authority.
func SignalAPIKey(s Secret) bool { return vault.SignalKeyFormat(s.value) }

// SignalKeyID checks that the claimed key ID matches the public prefix in its bearer.
func SignalKeyID(s Secret, id string) bool {
	return strings.HasPrefix(id, "key_") && len(id) == 30 && len(s.value) >= 31 && bytes.Equal(s.value[4:30], []byte(id[4:]))
}

// StoreSignalPair hands both secrets to the offline vault transaction without exposing their bytes.
// The caller is responsible for verifying the actor/person bindings and for any configuration changes.
func StoreSignalPair(ctx context.Context, dir string, pair vault.SignalPair, app, collector Secret) error {
	if !SignalAPIKey(app) || !SignalAPIKey(collector) || app.Same(collector) {
		return errors.New("invalid Signal credential pair")
	}
	return vault.PutSignalPair(ctx, dir, pair, app.value, collector.value)
}

// CommitSignalPair applies a pair under the already-owned offline lock without exposing secret bytes.
func CommitSignalPair(ctx context.Context, update *vault.SignalPairUpdate, pair vault.SignalPair, app, collector Secret, c vault.SignalPairCommit) (bool, error) {
	return update.Commit(ctx, pair, app.value, collector.value, c)
}

func CommitSignalPairing(ctx context.Context, u *vault.SignalPairUpdate, pair vault.SignalPair, app, collector, assistant Secret, actor string, c vault.SignalPairCommit) (bool, error) {
	return u.CommitPairing(ctx, pair, app.value, collector.value, actor, assistant.value, c)
}

func CommitLegacySignalPairing(ctx context.Context, u *vault.SignalPairUpdate, origin, person, appActor, assistantActor string, collector vault.Binding, app, assistant Secret, c vault.SignalPairCommit) error {
	return u.CommitLegacySignal(ctx, origin, person, appActor, assistantActor, collector, app.value, assistant.value, c)
}

// ReadSignalAssistant opens only the origin/person/actor-bound assistant slot, without
// falling back to any other key. A prepared installation also needs its journal attachment.
func ReadSignalAssistant(ctx context.Context, dir, origin, person, actor string) (Secret, error) {
	if _, err := approval.RecordEgress(origin); err != nil || !approval.ValidID(person, "act") || !approval.ValidID(actor, "act") || person == actor {
		return Secret{}, vault.ErrConflict
	}
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p != nil && (p.Origin != origin || p.Person != person || p.AssistantActor != "" && p.AssistantActor != actor || p.CheckInstance(dir) != nil) {
		return Secret{}, vault.ErrConflict
	}
	var pair *vault.SignalPair
	if p != nil {
		p := p.Pair()
		pair = &p
	}
	value, err := vault.ReadSignalAssistant(ctx, dir, vault.SignalAssistantBinding(origin, person, actor), pair)
	if err != nil {
		return Secret{}, err
	}
	return Secret{value: []byte(value)}, nil
}

// ReadLegacySignalAssistant resolves the assistant actor from the standalone vault binding.
func ReadLegacySignalAssistant(ctx context.Context, dir, origin, person, app string) (string, Secret, error) {
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p != nil {
		return "", Secret{}, vault.ErrConflict
	}
	actor, value, err := vault.ReadLegacySignalAssistant(ctx, dir, origin, person, app)
	if errors.Is(err, os.ErrNotExist) {
		return "", Secret{}, ErrNotFound
	}
	if err != nil {
		return "", Secret{}, err
	}
	return actor, Secret{value: []byte(value)}, nil
}

// ReadPreparedSignal opens only the requested slot after both slots and the current private
// preparation, origin and journal attachment have been checked. It never falls back to a single slot.
func ReadPreparedSignal(dir string, pair vault.SignalPair, slot vault.Binding) (Secret, error) {
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p == nil || p.Pair() != pair || p.CheckInstance(dir) != nil {
		return Secret{}, vault.ErrConflict
	}
	value, err := vault.ReadSignalPair(dir, pair, slot)
	if errors.Is(err, os.ErrNotExist) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, err
	}
	return Secret{value: []byte(value)}, nil
}

// ReadPairedSignalAttention opens only the dedicated reader slot in a vault with a matching commit.
// The caller must check the current local preparation and its attachment to the instance.
func ReadPairedSignalAttention(ctx context.Context, dir string, pair vault.SignalPair, reader string) (Secret, error) {
	value, err := vault.ReadPairedSignalAttention(ctx, dir, pair, reader)
	if err != nil {
		return Secret{}, err
	}
	if err := checkBoundValue(vault.SignalAttentionBinding(pair.Origin, pair.Person, reader), value); err != nil {
		return Secret{}, err
	}
	return Secret{value: []byte(value)}, nil
}

// ReadSignalSetup takes the /beacon setup code from hidden input. Its bytes never reach a caller.
func ReadSignalSetup(ctx context.Context, r io.Reader) (string, Secret, error) {
	code, err := ReadSecret(ctx, r)
	if err != nil {
		return "", Secret{}, err
	}
	defer code.Clear()
	return parseSignalSetup(code)
}

// ReadSignalPair prompts for the two credentials in order, refusing a code for another origin
// before reading the collector key. Real CLI input must be a terminal with echo disabled;
// a non-file reader is the fixture seam. One reader owns both lines.
func ReadSignalPair(ctx context.Context, r io.Reader, prompts io.Writer, expectedOrigin string) (Secret, Secret, error) {
	if r == nil {
		return Secret{}, Secret{}, errors.New("enter Signal credentials in a terminal")
	}
	if f, ok := r.(*os.File); ok {
		restore, err := hideEcho(f)
		if err != nil {
			return Secret{}, Secret{}, errors.New("enter Signal credentials directly in a terminal; hidden input is required")
		}
		defer restore()
	}
	in := bufio.NewReader(r)
	fmt.Fprint(prompts, "Approval-app setup code from Signal /beacon (input hidden): ")
	code, err := readSecretLine(ctx, in)
	fmt.Fprintln(prompts)
	if err != nil {
		return Secret{}, Secret{}, errors.New("no Signal approval-app setup code read")
	}
	defer code.Clear()
	origin, app, err := parseSignalSetup(code)
	if err != nil {
		return Secret{}, Secret{}, err
	}
	if origin != expectedOrigin {
		app.Clear()
		return Secret{}, Secret{}, errors.New("the approval-app code names a different Signal origin; no credentials were sent")
	}
	fmt.Fprint(prompts, "Separate Signal collector key (input hidden): ")
	collector, err := readSecretLine(ctx, in)
	fmt.Fprintln(prompts)
	if err != nil {
		app.Clear()
		return Secret{}, Secret{}, errors.New("no Signal collector key read")
	}
	return app, collector, nil
}

func parseSignalSetup(code Secret) (string, Secret, error) {
	const prefix = "beacon-setup:v1:"
	bad := errors.New("expected the new setup code from Signal's /beacon page")
	b, ok := bytes.CutPrefix(code.value, []byte(prefix))
	if !ok || len(b) > 8192 {
		return "", Secret{}, bad
	}
	decoded := make([]byte, base64.RawURLEncoding.DecodedLen(len(b)))
	defer clear(decoded)
	n, err := base64.RawURLEncoding.Strict().Decode(decoded, bytes.TrimRight(b, "="))
	if err != nil {
		return "", Secret{}, bad
	}
	if fields, err := approval.ParseObject(decoded[:n]); err != nil || len(fields) != 2 {
		return "", Secret{}, bad
	}
	var v struct{ Origin, Key string }
	if json.Unmarshal(decoded[:n], &v) != nil || v.Origin == "" {
		return "", Secret{}, bad
	}
	secret := Secret{value: []byte(v.Key)}
	if !ActionToken(secret) || !bytes.HasPrefix(secret.value, []byte("sig_")) || len(secret.value) == 4 {
		secret.Clear()
		return "", Secret{}, bad
	}
	return v.Origin, secret, nil
}

// SignalPrompts shares one terminal reader across hidden input and confirmations. Do not
// wrap a real terminal before checking its type: accepting a pipe would bypass hidden input.
type SignalPrompts struct {
	source io.Reader
	in     *bufio.Reader
	out    io.Writer
}

func NewSignalPrompts(r io.Reader, out io.Writer) *SignalPrompts {
	return &SignalPrompts{r, bufio.NewReader(r), out}
}

func (p *SignalPrompts) hidden(ctx context.Context, prompt string) (Secret, error) {
	if p.source == nil {
		return Secret{}, errors.New("enter Signal credentials directly in a terminal; hidden input is required")
	}
	if f, ok := p.source.(*os.File); ok {
		restore, err := hideEcho(f)
		if err != nil {
			return Secret{}, errors.New("enter Signal credentials directly in a terminal; hidden input is required")
		}
		defer restore()
	}
	fmt.Fprint(p.out, prompt, " (input hidden): ")
	s, err := readSecretLine(ctx, p.in)
	fmt.Fprintln(p.out)
	if err != nil {
		return Secret{}, errors.New("no Signal credential read")
	}
	return s, nil
}

// PairingCode reads a v2 code and returns only the origin and the redacting bearer.
func (p *SignalPrompts) PairingCode(ctx context.Context) (string, Secret, error) {
	code, err := p.hidden(ctx, "Pairing code from Signal /beacon")
	if err != nil {
		return "", Secret{}, err
	}
	defer code.Clear()
	b, ok := bytes.CutPrefix(code.value, []byte("beacon-setup:v2:"))
	bad := errors.New("expected a valid pairing code from Signal's Beacon page")
	if !ok || len(b) > 8192 {
		return "", Secret{}, bad
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(string(b))
	defer clear(decoded)
	fields, parseErr := approval.ParseObject(decoded)
	if err != nil || parseErr != nil || len(fields) != 2 {
		return "", Secret{}, bad
	}
	origin, _ := fields["origin"].(string)
	for _, c := range origin {
		if c > 127 {
			return "", Secret{}, errors.New("the Signal origin in the pairing code must contain only ASCII characters")
		}
	}
	value, _ := fields["pair"].(string)
	key := Secret{value: []byte(value)}
	if origin == "" || !SignalAPIKey(key) || strings.Contains(strings.ToLower(origin), strings.ToLower(value)) {
		key.Clear()
		return "", Secret{}, bad
	}
	return origin, key, nil
}

func (p *SignalPrompts) Confirm(ctx context.Context, question string) bool {
	fmt.Fprint(p.out, question, " [y/N] ")
	answer, err := readSecretLine(ctx, p.in)
	defer answer.Clear()
	return err == nil && ctx.Err() == nil && (strings.EqualFold(string(answer.value), "y") || strings.EqualFold(string(answer.value), "yes"))
}
