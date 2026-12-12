package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/hubspot"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/limited"
	"github.com/CrossTerra/beacon/internal/source"
)

func (a *app) addHubSpot(ctx context.Context, args []string) error {
	fs, cfgPath := a.flags("source add hubspot")
	portal := fs.String("portal", "", "numeric Hub ID")
	account := fs.String("account", "", "the HubSpot owner's email")
	name := fs.String("name", "hubspot", "source name (must be hubspot)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *portal == "" || *account == "" || *name == "" {
		return errors.New("usage: beacon source add hubspot --portal ID --account EMAIL")
	}
	path, err := configPath(*cfgPath)
	if err != nil {
		return err
	}
	if err := checkSignalStarterPath(path); err != nil {
		return err // ordinary collector only, before an API request or secret prompt
	}
	before, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(before)
	if err != nil {
		return err
	}
	cfg.Path = path
	src := config.Source{Kind: "hubspot", Name: *name, Portal: *portal, Account: strings.TrimSpace(*account)}
	if src.Name == src.Kind {
		src.Name = ""
	}
	for _, old := range cfg.Sources {
		if old.SourceName() == src.SourceName() {
			if old.Kind != src.Kind {
				return errors.New("hubspot: source name is already used by another kind")
			}
			src.Objects, src.Interval = old.Objects, old.Interval
			src.Properties, src.UpcomingDays = old.Properties, old.UpcomingDays
		}
	}
	h, err := hubspot.New(hubspot.Options{Name: src.SourceName(), Portal: src.Portal, Account: src.Account,
		Objects: src.Objects, Properties: src.Properties, UpcomingDays: src.UpcomingDays, Now: a.now, Sleep: a.sleep})
	if err != nil {
		return err
	}
	if cfg.KeychainAccount() == keychain.SourceAccount(src.SourceName()) {
		return errors.New("hubspot: source slot is already used by Signal")
	}
	transport := a.transport
	if transport == nil {
		transport = egress.Transport
	}
	h.SetHTTP(limited.HTTPClient(transport(h.Hosts())))
	fmt.Fprint(a.stderr, "Read-only HubSpot service key (input hidden): ")
	secret, err := keychain.ReadSecret(ctx, a.stdin)
	fmt.Fprintln(a.stderr)
	if err != nil {
		return err
	}
	defer secret.Clear()
	owner, err := h.VerifySetup(ctx, secret)
	if errors.Is(err, source.ErrIdentity) {
		return errors.New("hubspot: the key did not match the portal or the email did not identify exactly one active owner")
	}
	if err != nil {
		return err
	}
	cfg.Sources = upsert(cfg.Sources, src)
	if cfg.Person.Identities == nil {
		cfg.Person.Identities = map[string]string{}
	}
	cfg.Person.Identities[src.SourceName()] = "hubspot:owner:" + owner
	if err := validateConfig(cfg); err != nil {
		return err
	}
	candidate, err := cfg.Marshal()
	if err != nil {
		return err
	}
	store, err := a.collectorStore(cfg, true)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, before) {
		return errors.New("hubspot: config changed during setup; retry")
	}
	// Publish the nonsecret file before writing the key so an unwritable config cannot leave a new vault
	// entry. Restore the original bytes if the credential save fails. A process stop between the two
	// publications leaves no new key; collection still requires its portal and owner checks.
	published, err := writeConfigBytes(path, candidate)
	if err == nil {
		err = store.Set(keychain.SourceAccount(src.SourceName()), secret)
	}
	if err != nil {
		if published {
			current, readErr := os.ReadFile(path)
			if readErr != nil || !bytes.Equal(current, candidate) {
				return errors.New("hubspot: setup failed and config changed before it could be restored")
			}
			if _, restoreErr := writeConfigBytes(path, before); restoreErr != nil {
				return errors.New("hubspot: setup failed and config could not be restored")
			}
		}
		return errors.New("hubspot: could not save the source and credential")
	}
	fmt.Fprintf(a.stdout, "Enabled source %s (portal %s, owner %s)\n", src.SourceName(), src.Portal, owner)
	return nil
}
