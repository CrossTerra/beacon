package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/cutover"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/pairing"
)

// RegisterSignal verifies the new /beacon key and pins a cutover to the same app actor and person.
// Caller holds the instance lock. Saving only changes the unattended credential and settings.
func RegisterSignal(ctx context.Context, dir, origin string, key keychain.Secret, old *cutover.SignalActor,
	transport func([]string) http.RoundTripper) error {
	if !approval.HoldsInstance(dir) {
		return approval.ErrLocked
	}
	host, err := approval.RecordEgress(origin)
	if err != nil || !keychain.ActionToken(key) {
		return errors.New("invalid Signal setup code")
	}
	s, err := LoadSettings(dir)
	if err != nil {
		return err
	}
	if s.Signal.Paired() {
		return errors.New("paired Signal setup does not support single-key enrollment or rotation")
	}
	if old == nil && s.Signal != nil {
		old = &cutover.SignalActor{Origin: s.Signal.Origin, Actor: s.Signal.Actor, Person: s.Signal.Person}
	}
	if old != nil && old.Origin != origin {
		return errors.New("the code is for a different Signal origin")
	}
	var pin *pairing.AppPin
	if old != nil {
		pin = &pairing.AppPin{Actor: old.Actor, Person: old.Person}
	}
	app, err := pairing.CheckAppKey(ctx, origin, host, key, pin, transport)
	if err != nil {
		return err
	}
	next := SignalSettings{Origin: origin, Actor: app.Actor, Person: app.Person, Handle: app.Handle}
	if _, err := next.identity(); err != nil {
		return err
	}
	s.Signal = &next
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := keychain.StoreBound(dir, next.binding(), key); err != nil {
		return err
	}
	return approval.WritePrivate(filepath.Join(dir, settingsName), b)
}
