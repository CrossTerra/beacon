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

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/cutover"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

func (a *app) confirmSignalPairing(ctx context.Context, target *actionexec.SignalCheckTarget, prompts *keychain.SignalPrompts,
	origin string, bearer keychain.Secret, keepCollector, previouslyPaired bool, assistantPin string, check func() error,
) (*actionexec.SignalPairing, actionexec.VerifiedSignal, string, error) {
	var none actionexec.VerifiedSignal
	if _, err := actionexec.SignalPairingEgress(origin); err != nil {
		return nil, none, "", err
	}
	if target.Origin != "" && target.Origin != origin {
		return nil, none, "", errors.New("the code names a different Signal origin; no credentials were sent")
	}
	if target.Origin == "" && !prompts.Confirm(ctx, fmt.Sprintf("Send the pairing code to Signal at %q?", origin)) {
		return nil, none, "", errors.New("the Signal origin was not confirmed; no credentials were sent")
	}
	if err := check(); err != nil {
		return nil, none, "", err
	}
	target.Origin = origin
	issued, err := actionexec.ExchangeSignalPairing(ctx, origin, bearer, keepCollector, a.transport)
	bearer.Clear()
	if err != nil {
		return nil, none, "", err
	}
	verified, assistant, err := issued.Check(ctx, *target, assistantPin, a.transport)
	if err == nil && !prompts.Confirm(ctx, "Connect this Mac to Signal as @"+verified.Handle+"?") {
		err = errors.New("the Signal person was not confirmed")
	}
	if err != nil {
		issued.Clear()
		guidance := "Signal has already issued new credentials for that account. This Mac did not keep them. Press Disconnect on the Beacon page for that account to revoke them."
		if previouslyPaired {
			guidance += " This Mac must be paired again with a new code."
		}
		return nil, none, "", fmt.Errorf("%w. %s", err, guidance)
	}
	return issued, verified, assistant, nil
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
	pending *localstate.SignalPreparation, complete bool, journal, localBase string, target actionexec.SignalCheckTarget,
	prompts *keychain.SignalPrompts, codeOrigin string, bearer keychain.Secret,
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
		return errors.New("finish the interrupted v1 setup with apply-signal before pairing these roles")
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
				if err := localstate.PrepareSignal(lock, plan, func() error { return check(nil) }, nil); err != nil {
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
		Renamed: func() error { return a.signalApplyStep(signalVaultRenamed) },
	})
	if err != nil {
		return pairingSaveError(err)
	}
	if keepCollector {
		fmt.Fprintln(a.stdout, "Signal approval app and assistant connected. The existing collector key and settings were kept.")
	} else {
		fmt.Fprintln(a.stdout, "Signal connected. All three keys were saved together. No service was started; the collector starter is dry-run with no sources.")
	}
	return nil
}

func pairingSaveError(err error) error {
	return fmt.Errorf("%w; Signal has already rotated the requested keys. Check the local setup and get a new code from the Beacon page before pairing again", signalApplyCommitError(err))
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
	var state legacySignalConfig
	for _, name := range []string{path, filepath.Join(dir, "config.yaml")} {
		name, err := filepath.Abs(name)
		if err != nil {
			return state, err
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return state, err
		}
		name = filepath.Join(parent, filepath.Base(name))
		if name == state.Path {
			continue
		}
		f, err := approval.OpenPrivate(name, os.O_RDONLY)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || state.Path != "" {
			if f != nil {
				f.Close()
			}
			return state, errSignalApplyChanged
		}
		const limit = 1 << 20
		body, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil || len(body) > limit {
			return state, errSignalApplyChanged
		}
		cfg, err := config.Parse(body)
		if err != nil {
			return state, errSignalApplyChanged
		}
		state = legacySignalConfig{collectorBindings(cfg)[cfg.KeychainAccount()], cfg.Person.Handle, name, sha256.Sum256(body)}
	}
	return state, nil
}

func (a *app) connectSignal(ctx context.Context, lock *approval.OfflineLock, archive cutover.Archive, origin, person string) error {
	dir := lock.Dir()
	collectorLock, err := localstate.LockCollectorSetup(dir)
	if err != nil {
		return err
	}
	defer collectorLock.Close()
	pending, err := localstate.LoadSignalPreparation(dir)
	if err != nil {
		return err
	}
	prompts := keychain.NewSignalPrompts(a.stdin, a.stderr)
	codeOrigin, bearer, v2, err := prompts.Code(ctx, "Paste the new code from Signal’s /beacon page")
	if err != nil {
		return err
	}
	defer bearer.Clear()
	if !v2 {
		if pending != nil {
			return errors.New("paired Signal setup does not support single-key enrollment or rotation")
		}
		if person != "" || origin != "" && origin != codeOrigin {
			return errors.New("v1 setup --signal does not take a person override or a code for a different origin")
		}
		if err := actionexec.RegisterSignalOffline(ctx, lock, codeOrigin, bearer, archive.Signal, a.transport); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Signal approval app verified. Start the service to resume delivery.")
		return nil
	}
	target := actionexec.SignalCheckTarget{Origin: origin}
	if person != "" && target.PinPerson(person) != nil {
		return errors.New("specify --person as the intended Signal @handle or act_ actor ID")
	}
	u, err := vault.BeginSignalPair(lock)
	if err != nil {
		return signalApplyVaultError(err)
	}
	defer u.Close()
	if pending != nil {
		if target.Origin != "" && target.Origin != pending.Origin || target.PinPerson(pending.Person) != nil || target.PinPerson("@"+pending.Handle) != nil {
			return errSignalApplyChanged
		}
		target.Origin, target.ApprovalActor, target.CollectorActor = pending.Origin, pending.ApprovalActor, pending.CollectorActor
		pair := pending.Pair()
		complete, err := u.Existing(&pair)
		if err != nil || !complete {
			return errors.New("finish the interrupted paired connection with setup apply-signal")
		}
		return a.applySignalPairing(ctx, lock, u, pending, true, pending.Journal, pending.LocalBase, target, prompts, codeOrigin, bearer)
	}
	legacy, err := readLegacySignalConfig(dir)
	if err != nil || legacy.Path == "" || !u.HasLegacySignalCollector(legacy.Binding) {
		return errors.New("no matching legacy collector is configured in this vault; for a new localhost connection use beacon setup apply-signal")
	}
	if target.Origin != "" && target.Origin != legacy.Binding.Origin || target.PinPerson(legacy.Person) != nil {
		return errSignalApplyChanged
	}
	target.Origin = legacy.Binding.Origin
	settings, snapshot, err := actionexec.LegacySignalSnapshot(dir)
	if err != nil {
		return err
	}
	if settings != nil && (pinApprovalApp(&target, settings.Origin, settings.Actor, settings.Person) != nil || target.PinPerson("@"+settings.Handle) != nil) {
		return errSignalApplyChanged
	}
	if old := archive.Signal; old != nil && pinApprovalApp(&target, old.Origin, old.Actor, old.Person) != nil {
		return errSignalApplyChanged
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
	issued, verified, assistant, err := a.confirmSignalPairing(ctx, &target, prompts, codeOrigin, bearer, true, settings != nil, "", func() error {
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
		Prepare: func(exists bool) error {
			if err := check(); err != nil {
				return err
			}
			if settings != nil {
				return nil
			}
			if exists {
				return errSignalApplyChanged
			}
			next := actionexec.SignalSettings{Origin: target.Origin, Actor: verified.ApprovalActor, Person: verified.Person, Handle: verified.Handle}
			if err := actionexec.PrepareLegacySignal(lock, snapshot, next); err != nil {
				return err
			}
			current, digest, err := actionexec.LegacySignalSnapshot(dir)
			if err != nil || current == nil || *current != next {
				return errSignalApplyChanged
			}
			snapshot = digest
			return nil
		},
		Check: check,
	})
	if err != nil {
		return pairingSaveError(err)
	}
	_, err = fmt.Fprintln(a.stdout, "Signal approval app and assistant connected. The existing collector key and settings were kept.")
	return err
}
