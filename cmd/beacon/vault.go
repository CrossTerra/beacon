package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/hubspot"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/signal"
	"github.com/CrossTerra/beacon/internal/slack"
	"github.com/CrossTerra/beacon/internal/vault"
)

func collectorBindings(cfg *config.Config) map[string]vault.Binding {
	u, _ := config.SignalURL(cfg.Signal.URL)
	account := cfg.KeychainAccount() // historical account name is also the collector's stable slot
	out := map[string]vault.Binding{account: vault.SignalCollectorBinding(u.Scheme+"://"+u.Host, account)}
	for _, s := range cfg.Sources {
		if s.IsGoogle() {
			out[keychain.GoogleClientAccount(s.Account)] = vault.GoogleCollectorClientBinding(s.Account)
			out[keychain.GoogleRefreshAccount(s.Account)] = vault.GoogleCollectorRefreshBinding(s.Account)
			continue
		}
		slot := keychain.SourceAccount(s.SourceName())
		switch s.Kind {
		case "github":
			host := strings.ToLower(s.Host)
			if host == "" {
				host = "api.github.com"
			}
			out[slot] = vault.Binding{Service: "github-collector", Origin: "https://" + host, Account: slot, Use: "read"}
		case "jira":
			out[slot] = vault.Binding{Service: "jira", Origin: "https://" + s.Site + ".atlassian.net", Account: slot, Use: "read"}
		case "hubspot":
			out[slot] = vault.Binding{Service: "hubspot", Origin: hubspot.Origin, Account: slot, Use: "read"}
		case "slack":
			out[keychain.SlackAccount(s.Workspace, s.User)] = vault.Binding{Service: "slack-collector", Origin: slack.Base,
				Account: "slack:user:" + s.User, Workspace: s.Workspace, Use: "read"}
		}
	}
	return out
}

func (a *app) bindCollectorCapabilities(client *signal.Client, cfg *config.Config) {
	u, err := config.SignalURL(cfg.Signal.URL)
	if err != nil {
		return
	}
	origin := u.Scheme + "://" + u.Host
	dir, managed := localstate.PairedCollectorDir(cfg.Path)
	var person string
	if managed {
		p, err := localstate.LoadSignalPreparation(dir)
		if err != nil || p == nil || p.Origin != origin || cfg.Person.Handle != "@"+p.Handle {
			return
		}
		person = p.Person
	} else {
		dir, err = localstate.Dir(a.vaultDir, false)
		if err != nil {
			return
		}
		person = cfg.Person.Handle
		if s, _, err := actionexec.LegacySignalSnapshot(dir); err == nil && s != nil && s.Origin == origin && ("@"+s.Handle == person || s.Person == person) {
			person = s.Person
		}
	}
	client.CapabilityPolicy = approval.CapabilityPolicy{
		Gate:     approval.CachedRecordedCapabilities(dir, origin, person),
		NotFound: func(feature string) { signalPeer404(dir, origin, person, feature) },
	}
}

func signalPeer404(dir, origin, person, feature string) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _ = actsocket.Call(ctx, dir, approval.Object{"op": "signal-peer-404", "origin": origin, "person": person, "feature": feature}, 0)
}

func (a *app) collectorStore(cfg *config.Config, create bool) (keychain.Store, error) {
	dir, starter := localstate.SignalCollectorDir(cfg.Path)
	managedDir, managed := localstate.PairedCollectorDir(cfg.Path)
	if starter || managed {
		if managed {
			dir = managedDir
		}
		if create && starter {
			return nil, errSignalStarter
		}
		if a.vaultDir != "" {
			requested, err := localstate.Dir(a.vaultDir, false)
			if err != nil || requested != dir {
				return nil, vault.ErrConflict
			}
		}
		prep, err := localstate.LoadSignalPreparation(dir)
		if err != nil || prep == nil || cfg.Person.Handle != "@"+prep.Handle || cfg.Signal.URL != prep.Origin {
			return nil, vault.ErrConflict
		}
		if managed && (!prep.MatchesPairedCollector(dir, cfg) || prep.CheckInstance(dir) != nil) {
			return nil, vault.ErrConflict
		}
		pair := prep.Pair()
		return keychain.Unattended{Dir: dir, Bindings: collectorBindings(cfg), Signal: &pair}, nil
	}
	if a.keychain != nil { // in-memory fixtures, never the system Keychain
		return a.keychain()
	}
	dir, err := localstate.Dir(a.vaultDir, create)
	if err != nil {
		return nil, err
	}
	return keychain.Unattended{Dir: dir, Bindings: collectorBindings(cfg)}, nil
}

var errSignalStarter = errors.New("the paired Signal collector starter is read-only")

func checkSignalStarterPath(path string) error {
	if _, managed := localstate.PairedCollectorDir(path); managed {
		return localstate.ErrPairedCollector
	}
	if _, starter := localstate.SignalCollectorDir(path); starter {
		return errSignalStarter
	}
	if target, err := filepath.EvalSymlinks(path); err == nil {
		if _, managed := localstate.PairedCollectorDir(target); managed {
			return localstate.ErrPairedCollector
		}
		if _, starter := localstate.SignalCollectorDir(target); starter {
			return errSignalStarter
		}
	}
	return nil
}

func (a *app) cmdVault(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: beacon vault import-keychain | beacon vault key-file PATH")
	}
	if err := a.refuseRoot(); err != nil {
		return err
	}
	fs, path := a.reviewFlags("vault " + args[0])
	if args[0] == "key-file" {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: beacon vault key-file [--state-dir DIR] PATH")
		}
		dir, err := localstate.Dir(*path, false)
		if err != nil {
			return err
		}
		return vault.ExportKey(dir, fs.Arg(0))
	}
	if args[0] != "import-keychain" || runtime.GOOS != "darwin" && a.legacyRead == nil {
		return errors.New("vault import-keychain is only available on macOS")
	}
	configPath := fs.String("config", "", "collector config naming the legacy items")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("vault import-keychain takes no positional arguments")
	}
	cfg, err := a.loadConfig(*configPath)
	if err != nil {
		return err
	}
	if err := checkSignalStarterPath(cfg.Path); err != nil {
		return err
	}
	dir, err := localstate.Dir(*path, false)
	if err != nil {
		return err
	}
	if _, err := localstate.Load(dir); err != nil {
		return err
	}
	lock, err := approval.LockInstance(dir)
	if err != nil {
		return err
	}
	defer approval.CloseInstance(dir, lock)
	read := a.legacyRead
	if read == nil {
		if !isTerminal(a.stdin) {
			return errors.New("run the one-time Keychain import yourself in a terminal with the service stopped")
		}
		if err := a.confirm("Import the configured collector items? GitHub and Slack must report read-only grants. [y/N] ", false); err != nil {
			return err
		}
		read = keychain.LegacyRead
	}
	bindings := collectorBindings(cfg)
	slots := make([]string, 0, len(bindings))
	for slot := range bindings {
		if bindings[slot].Service == "hubspot" {
			continue // HubSpot service keys are enrolled directly and have no legacy Keychain slot.
		}
		slots = append(slots, slot)
	}
	slices.Sort(slots)
	store := keychain.Unattended{Dir: dir, Bindings: bindings}
	var failures int
	for _, slot := range slots {
		if s, err := store.Get(slot); err == nil {
			s.Clear()
			continue // an existing Go credential always wins
		} else if !errors.Is(err, keychain.ErrNotFound) {
			return err
		}
		secret, err := read(ctx, slot)
		if err != nil {
			fmt.Fprintf(a.stderr, "Could not import collector item %s; re-enter it if needed.\n", slot)
			failures++
			continue
		}
		binding := bindings[slot]
		switch binding.Service {
		case "github-collector":
			_, err = a.checkGitHubReadGrant(ctx, binding.Origin, secret, false)
		case "slack-collector":
			var id slack.Identity
			id, err = a.checkSlackReadGrant(ctx, secret)
			if err == nil && (id.Workspace != binding.Workspace || "slack:user:"+id.User != binding.Account) {
				err = errors.New("the Slack token is for a different workspace or user")
			}
		}
		if err != nil {
			secret.Clear()
			fmt.Fprintf(a.stderr, "Skipped collector item %s: %v.\n", slot, err)
			failures++
			continue
		}
		err = keychain.ImportBound(dir, binding, secret)
		secret.Clear()
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "Imported collector item %s.\n", slot)
	}
	fmt.Fprintf(a.stdout, "The old Keychain items are unchanged. Verify the collector before removing them.\nVault: %s\n", filepath.Join(dir, "unattended.kdbx"))
	if failures != 0 {
		return fmt.Errorf("%d collector items could not be imported", failures)
	}
	return nil
}
