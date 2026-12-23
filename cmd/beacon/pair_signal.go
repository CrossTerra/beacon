package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cutover"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/pairing"
	"github.com/CrossTerra/beacon/internal/vault"
)

func (a *app) confirmSignalPairing(ctx context.Context, target *pairing.SignalCheckTarget, prompts *keychain.SignalPrompts,
	origin string, bearer keychain.Secret, keepCollector, previouslyPaired bool, assistantPin string, check func() error,
) (*pairing.SignalPairing, pairing.VerifiedSignal, string, error) {
	var none pairing.VerifiedSignal
	if _, err := pairing.SignalPairingEgress(origin); err != nil {
		return nil, none, "", err
	}
	if target.Origin != "" && target.Origin != origin {
		return nil, none, "", errors.New("setup_origin_mismatch: the code names a different Signal origin; no credentials were sent")
	}
	if target.Origin == "" && !prompts.Confirm(ctx, fmt.Sprintf("Send the pairing code to Signal at %+q?", origin)) {
		return nil, none, "", errors.New("the Signal origin was not confirmed; no credentials were sent")
	}
	if err := check(); err != nil {
		return nil, none, "", err
	}
	target.Origin = origin
	issued, err := pairing.ExchangeSignalPairing(ctx, origin, bearer, keepCollector, a.transport, check)
	bearer.Clear()
	if err != nil {
		if errors.Is(err, pairing.ErrPairingOutcomeUnknown) || errors.Is(err, pairing.ErrPairingInvalidSuccess) {
			err = pairingRecovery(err, errors.Is(err, pairing.ErrPairingOutcomeUnknown), previouslyPaired)
		}
		return nil, none, "", err
	}
	verified, assistant, err := issued.Check(ctx, *target, assistantPin, a.transport)
	if err == nil {
		for _, gap := range issued.Capabilities.Missing() {
			if gap.Name != "collector.relay_grant" || !keepCollector {
				fmt.Fprintf(a.stdout, "%s: %s (%v unavailable)\n", approval.SignalCapabilityMissing, gap.Name, gap.Features)
			}
		}
	}
	if err == nil && !prompts.Confirm(ctx, "Connect this Mac to Signal as @"+verified.Handle+"?") {
		err = errors.New("the Signal person was not confirmed")
	}
	if err != nil {
		issued.Clear()
		return nil, none, "", pairingRecovery(err, false, previouslyPaired)
	}
	return issued, verified, assistant, nil
}

func localBeaconBuild() approval.BeaconBuild {
	build := buildinfo.Current()
	return approval.NewBeaconBuild(build.Version, build.Commit)
}

func (a *app) savePairingPeer(dir, origin, person string, caps approval.SignalCapabilities) {
	if approval.SaveSignalPeer(dir, origin, person, approval.SignalPeerEntry{
		CheckedAt: time.Now().UTC(), Beacon: localBeaconBuild(), SignalCapabilities: caps,
	}) != nil {
		fmt.Fprintln(a.stderr, "Could not save the local Signal capability record.")
	}
}

func pairingRecovery(err error, uncertain, previouslyPaired bool) error {
	issued := "Signal has already issued new credentials for that account."
	if uncertain {
		issued = "Signal may have issued new credentials for that account."
	}
	guidance := issued + " This Mac did not keep them. Press Disconnect on the Beacon page for that account to revoke them, then get a new pairing code."
	if previouslyPaired {
		if uncertain {
			guidance += " This Mac may need to be paired again with a new code."
		} else {
			guidance += " This Mac must be paired again with a new code."
		}
	}
	return fmt.Errorf("%w. %s", err, guidance)
}

func checkPairedRotation(lock *approval.OfflineLock, pending *localstate.SignalPreparation) error {
	dir := lock.Dir()
	current, err := localstate.LoadSignalPreparation(dir)
	_, settingsErr := actionexec.UnboundSettingsDigest(dir)
	if lock.Check() != nil || err != nil || current == nil || *current != *pending || settingsErr != nil ||
		pending.CheckInstance(dir) != nil || checkNoCollectorConfig(dir) != nil || checkUnconfirmedSignalSetup(dir) != nil {
		return errSignalApplyChanged
	}
	return nil
}

func (a *app) applySignalPairing(ctx context.Context, lock *approval.OfflineLock, u *vault.SignalPairUpdate,
	pending *localstate.SignalPreparation, complete bool, journal, localBase string, target pairing.SignalCheckTarget,
	prompts *keychain.SignalPrompts, codeOrigin string, bearer keychain.Secret,
	service *pairService,
) error {
	dir := lock.Dir()
	check := func(expect *localstate.SignalPreparation) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if complete {
			return checkPairedRotation(lock, pending)
		}
		_, base, err := signalApplyBase(lock)
		current, readErr := localstate.LoadSignalPreparation(dir)
		if err != nil || readErr != nil || base != localBase || (expect == nil) != (current == nil) || expect != nil && *expect != *current {
			return errSignalApplyChanged
		}
		return nil
	}
	var assistantPin string
	keepCollector := pending != nil && pending.Version == 1
	if keepCollector && !complete {
		return errors.New("finish the interrupted v1 setup before retrying beacon setup --pair")
	}
	if pending != nil {
		assistantPin = pending.AssistantActor
	}
	issued, verified, assistant, err := a.confirmSignalPairing(ctx, &target, prompts, codeOrigin, bearer, keepCollector, complete, assistantPin,
		func() error {
			if err := check(pending); err != nil {
				return err
			}
			return u.CheckBase(ctx)
		})
	if err != nil {
		return err
	}
	defer issued.Clear()
	var plan localstate.SignalPreparation
	if pending != nil {
		plan = *pending
	} else {
		base := u.Base()
		plan = localstate.SignalPreparation{Version: 2, Origin: target.Origin, Person: verified.Person, Handle: verified.Handle,
			ApprovalActor: verified.ApprovalActor, CollectorActor: verified.CollectorActor, AssistantActor: assistant,
			Journal: journal, LocalBase: localBase, VaultBase: hex.EncodeToString(base[:])}
	}
	app, collector, agent := issued.Credentials()
	_, err = keychain.CommitSignalPairing(ctx, u, plan.Pair(), app, collector, agent, assistant, vault.SignalPairCommit{
		Prepare: func(exists bool) error {
			if complete != exists {
				return errSignalApplyChanged
			}
			if err := check(pending); err != nil {
				return err
			}
			if pending == nil {
				if err := localstate.PrepareSignal(lock, plan, func() error { return check(nil) }, service.published); err != nil {
					return err
				}
			} else if err := approval.FlushDirectory(dir); err != nil {
				return err
			}
			return a.signalApplyStep(signalConfigSynced)
		},
		Check: func() error {
			if err := a.signalApplyStep(signalVaultReady); err != nil {
				return err
			}
			return check(&plan)
		},
		Renamed: func() error {
			service.wrote = true
			return a.signalApplyStep(signalVaultRenamed)
		},
	})
	if err != nil {
		return pairingSaveError(err)
	}
	a.savePairingPeer(dir, target.Origin, verified.Person, issued.Capabilities)
	if keepCollector {
		fmt.Fprintln(a.stdout, "Signal approval app and assistant connected. The existing collector key and settings were kept.")
	} else if service.stopped {
		fmt.Fprintln(a.stdout, "Signal connected. All three keys were saved together. The collector starter is dry-run with no sources.")
	} else {
		fmt.Fprintln(a.stdout, "Signal connected. All three keys were saved together. No service was started; the collector starter is dry-run with no sources.")
	}
	return nil
}

func pairingSaveError(err error) error {
	return fmt.Errorf("%w; Signal has already issued new credentials. If this Mac did not keep them, press Disconnect on the Beacon page to revoke them, then get a new code and retry beacon setup --pair", signalApplyCommitError(err))
}

type legacySignalConfig struct {
	Binding vault.Binding
	Person  string
	Path    string
	Digest  [32]byte
}

// An ordinary legacy installation has a collector config and its matching unattended slot;
// the key is never released to setup or used in a request. A v1 starter has its own manifest.
func readLegacySignalConfig(dir string) (legacySignalConfig, error) {
	path, err := config.DefaultPath()
	if err != nil {
		return legacySignalConfig{}, err
	}
	var selected string
	for _, name := range []string{path, filepath.Join(dir, "config.yaml")} {
		name, err := filepath.Abs(name)
		if err != nil {
			return legacySignalConfig{}, err
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return legacySignalConfig{}, err
		}
		name = filepath.Join(parent, filepath.Base(name))
		if name == selected {
			continue
		}
		if _, err := os.Lstat(name); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return legacySignalConfig{}, errors.New("cannot locate the private collector config for beacon setup --pair")
		}
		if selected != "" {
			return legacySignalConfig{}, errors.New("both the standard collector config and the state directory config are present; resolve the ambiguity before retrying beacon setup --pair")
		}
		selected = name
	}
	if selected == "" {
		return legacySignalConfig{}, nil
	}
	f, err := approval.OpenPrivate(selected, os.O_RDONLY)
	if err != nil {
		return legacySignalConfig{}, errors.New("cannot open the private collector config for beacon setup --pair")
	}
	defer f.Close()
	const limit = 1 << 20
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(body) > limit {
		return legacySignalConfig{}, errors.New("cannot read the private collector config for beacon setup --pair")
	}
	cfg, err := config.Parse(body)
	if err != nil {
		return legacySignalConfig{}, errors.New("the collector config is invalid; fix it before retrying beacon setup --pair")
	}
	return legacySignalConfig{collectorBindings(cfg)[cfg.KeychainAccount()], cfg.Person.Handle, selected, sha256.Sum256(body)}, nil
}

func (a *app) pairLegacySignal(ctx context.Context, lock *approval.OfflineLock, target pairing.SignalCheckTarget, legacy legacySignalConfig, service *pairService) error {
	dir := lock.Dir()
	if _, err := localstate.Load(dir); err != nil {
		return err
	}
	archive, err := cutover.Load(dir)
	if err != nil {
		return err
	}
	if target.Origin != "" && target.Origin != legacy.Binding.Origin {
		return errors.New("--signal-origin does not match the configured collector origin; no credentials were sent")
	}
	if target.PinPerson(legacy.Person) != nil {
		return errors.New("--person does not match the configured collector person; no credentials were sent")
	}
	target.Origin = legacy.Binding.Origin
	u, err := vault.BeginSignalPair(lock)
	if err != nil {
		return signalApplyVaultError(err)
	}
	defer u.Close()
	if !u.HasLegacySignalCollector(legacy.Binding) {
		return errors.New("this vault does not contain the configured legacy collector key; no credentials were sent")
	}
	settings, snapshot, err := actionexec.LegacySignalSnapshot(dir)
	if err != nil {
		return err
	}
	pinApp := func(origin, actor, person string) error {
		if target.Origin != origin || target.ApprovalActor != "" && target.ApprovalActor != actor {
			return errors.New("the existing approval app origin or actor conflicts with this installation; no credentials were sent")
		}
		target.ApprovalActor = actor
		if target.PinPerson(person) != nil {
			return errors.New("the configured person does not match the existing approval app; no credentials were sent")
		}
		return nil
	}
	if settings != nil {
		if err := pinApp(settings.Origin, settings.Actor, settings.Person); err != nil {
			return err
		}
		if target.PinPerson("@"+settings.Handle) != nil {
			return errors.New("the configured person does not match the existing approval app; no credentials were sent")
		}
	}
	if old := archive.Signal; old != nil {
		if err := pinApp(old.Origin, old.Actor, old.Person); err != nil {
			return err
		}
	}
	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		p, pErr := localstate.HasSignalPreparation(dir)
		currentArchive, aErr := cutover.Load(dir)
		current, err := readLegacySignalConfig(dir)
		_, digest, sErr := actionexec.LegacySignalSnapshot(dir)
		if lock.Check() != nil || err != nil || current != legacy || sErr != nil || digest != snapshot || pErr != nil || p || aErr != nil ||
			archive.Journal != currentArchive.Journal || archive.SnapshotSHA256 != currentArchive.SnapshotSHA256 ||
			(archive.Signal == nil) != (currentArchive.Signal == nil) || archive.Signal != nil && *archive.Signal != *currentArchive.Signal {
			return errSignalApplyChanged
		}
		return nil
	}
	prompts := service.signalPrompts(a)
	codeOrigin, bearer, err := prompts.PairingCode(ctx)
	if err != nil {
		return err
	}
	defer bearer.Clear()
	issued, verified, assistant, err := a.confirmSignalPairing(ctx, &target, prompts, codeOrigin, bearer, true, settings != nil || archive.Signal != nil, "", func() error {
		if err := check(); err != nil {
			return err
		}
		return u.CheckBase(ctx)
	})
	if err != nil {
		return err
	}
	defer issued.Clear()
	app, _, agent := issued.Credentials()
	err = keychain.CommitLegacySignalPairing(ctx, u, target.Origin, verified.Person, verified.ApprovalActor, assistant, legacy.Binding, app, agent, vault.SignalPairCommit{
		Prepare: func(bool) error { return check() },
		Check: func() error {
			if err := a.signalApplyStep(signalVaultReady); err != nil {
				return err
			}
			return check()
		},
		Renamed: service.published,
	})
	if err != nil {
		return pairingSaveError(err)
	}
	if settings == nil {
		// Publish the delivery binding only after the keys it names are durable.
		next := actionexec.SignalSettings{Origin: target.Origin, Actor: verified.ApprovalActor, Person: verified.Person, Handle: verified.Handle}
		if err := actionexec.SaveLegacySignal(lock, snapshot, next); err != nil {
			return errors.New("the Signal keys were saved, but approval app settings could not be published; keep the service stopped and retry beacon setup --pair with a new code")
		}
	}
	a.savePairingPeer(dir, target.Origin, verified.Person, issued.Capabilities)
	_, err = fmt.Fprintln(a.stdout, "Signal approval app and assistant connected. The existing collector key and settings were kept.")
	return err
}
