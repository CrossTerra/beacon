package pairing

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/statefile"
)

// AppPin is the approval app and person a single-key enrollment must keep.
type AppPin struct{ Actor, Person string }

// AppKey is what Signal confirmed about a single approval-app key.
type AppKey struct{ Actor, Person, Handle string }

// CheckAppKey verifies a single approval-app key at host: an integration with exactly read and write scopes, working
// for an active person, and the same actor and person as pin when one is given.
func CheckAppKey(ctx context.Context, origin string, host egress.Host, key keychain.Secret, pin *AppPin,
	transport func([]string) http.RoundTripper) (AppKey, error) {
	v := newSignalCheck(origin, host, transport)
	defer v.client.CloseIdleConnections()
	var me signalCaller
	if err := v.get(ctx, key, buildinfo.App, verifyMePath, &me); err != nil {
		return AppKey{}, err
	}
	slices.Sort(me.Scopes)
	if me.Actor.Type != "integration" || !statefile.ValidID(me.Actor.ID, "act") || !slices.Equal(me.Scopes, []string{"read", "write"}) {
		return AppKey{}, errors.New("expected an integration approval-app key with exactly read and write scopes")
	}
	if pin != nil && pin.Actor != me.Actor.ID {
		return AppKey{}, errors.New("rotate the key on the same Signal app actor; this code names another one")
	}
	var app, person signalCheckActor
	if err := v.get(ctx, key, buildinfo.App, verifyActorPath+me.Actor.ID, &app); err != nil {
		return AppKey{}, err
	}
	if app.ID != me.Actor.ID || app.Type != "integration" || app.ApprovalApp == nil || !*app.ApprovalApp || string(app.Deactivated) != "null" ||
		!statefile.ValidID(app.WorksFor, "act") || app.WorksFor == app.ID || pin != nil && pin.Person != app.WorksFor {
		return AppKey{}, errors.New("the approval app does not work for the required active person")
	}
	if err := v.get(ctx, key, buildinfo.App, verifyActorPath+app.WorksFor, &person); err != nil {
		return AppKey{}, err
	}
	if person.ID != app.WorksFor || person.Type != "human" || string(person.Deactivated) != "null" {
		return AppKey{}, errors.New("the approval app does not work for an active person")
	}
	return AppKey{Actor: app.ID, Person: person.ID, Handle: strings.TrimPrefix(person.Handle, "@")}, nil
}

// IdentityRoutes are the reads that confirm a key's actor and person.
func IdentityRoutes() []string { return slices.Clone(signalIdentityRoutes[:]) }
