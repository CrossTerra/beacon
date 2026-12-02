package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"strings"
	"syscall"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/cutover"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/review"
	"github.com/CrossTerra/beacon/internal/vault"
)

func (a *app) cmdSetup(ctx context.Context, args []string) error {
	for _, arg := range args {
		if strings.Contains(arg, "beacon-setup:") {
			return errors.New("setup_code_in_arguments: paste Signal setup codes only at the hidden prompt, never as arguments")
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "verify-signal":
			return a.cmdVerifySignal(ctx, args[1:])
		case "apply-signal":
			return a.cmdApplySignal(ctx, args[1:])
		}
	}
	fs, path := a.reviewFlags("setup")
	reset := fs.Bool("reset-passkeys", false, "end browser sessions, record a passkey reset and remove the passkey list and write vault")
	origin := fs.String("origin", "", "localhost or tailscale (default: preserve existing origin, else localhost)")
	show := fs.Bool("show-origin", false, "print the configured browser origin without changing it")
	connect := fs.Bool("signal", false, "verify the Signal approval-app setup code in hidden input (service stopped)")
	pair := fs.Bool("pair", false, "pair with a Signal v2 code in hidden input")
	manageService := fs.Bool("manage-service", false, "with --pair, allow stopping and restarting the installed service without asking")
	signalOrigin := fs.String("signal-origin", "", "independently trusted Signal origin for pairing")
	person := fs.String("person", "", "independently trusted Signal @handle or act_ actor ID for pairing")
	stopped := fs.Bool("check-stopped", false, "check the instance lock without changing settings")
	reissue := fs.Bool("reissue-code", false, "issue a new passkey setup code without changing settings (service stopped)")
	checkReissue := fs.Bool("check-reissue-code", false, "check whether an existing install can reissue a code, without issuing one")
	registrationStatus := fs.Bool("registration-status", false, "report whether passkey registration is needed, without issuing a code")
	deferRegistration := fs.Bool("defer-registration", false, "initialize settings without issuing a passkey code")
	fs.SetOutput(io.Discard) // flag errors can include pasted credentials
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fs.SetOutput(a.stderr)
		fs.Usage()
		return nil
	} else if err != nil {
		return errors.New("setup_invalid_flags: invalid setup flags; paste Signal codes only at the hidden prompt")
	}
	var exclusive int
	for _, enabled := range []bool{*show, *stopped, *connect, *pair, *reissue, *checkReissue, *registrationStatus} {
		if enabled {
			exclusive++
		}
	}
	if fs.NArg() != 0 || exclusive > 1 || exclusive == 1 && (*reset || *origin != "" || *deferRegistration) {
		return errors.New("use setup --show-origin, --check-stopped, --signal, --pair, --registration-status, --check-reissue-code or --reissue-code separately")
	}
	if *deferRegistration && (*origin == "" || *reset) {
		return errors.New("setup --defer-registration requires an origin and cannot reset passkeys")
	}
	flagSet := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { flagSet[f.Name] = true })
	if flagSet["manage-service"] && !*pair {
		return errors.New("use --manage-service only with beacon setup --pair")
	}
	if flagSet["signal-origin"] || flagSet["person"] {
		if !*pair {
			return errors.New("use --signal-origin and --person with beacon setup --pair")
		}
		if flagSet["signal-origin"] && *signalOrigin == "" || flagSet["person"] && *person == "" {
			return errors.New("--signal-origin and --person cannot be empty when supplied")
		}
	}
	if err := a.refuseRoot(); err != nil {
		return err
	}
	if *origin != "" && *origin != "localhost" && *origin != "tailscale" {
		return errors.New("setup --origin must be localhost or tailscale")
	}
	if *pair {
		ctx, cancel := signal.NotifyContext(ctx, syscall.SIGHUP)
		defer cancel()
		return a.applySignal(ctx, *path, *signalOrigin, *person, &pairService{explicit: *manageService})
	}
	dir, err := localstate.Dir(*path, exclusive == 0)
	if err != nil {
		return err
	}
	if *checkReissue || *reissue || *registrationStatus {
		if _, err := localstate.Load(dir); err != nil {
			return err
		}
		if _, err := cutover.Load(dir); err != nil {
			return err
		}
		if *checkReissue {
			return passkey.CheckReissue(dir)
		}
		if *registrationStatus {
			status := "needed"
			if err := passkey.CheckReissue(dir); errors.Is(err, passkey.ErrRegistered) {
				status = "enrolled"
			} else if err != nil {
				return err
			}
			_, err := fmt.Fprintln(a.stdout, status)
			return err
		}
		code, err := passkey.Reissue(dir, a.now, a.setupInstanceWait(ctx, dir))
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(a.stdout, code)
		return err
	}
	if *show {
		o, err := localstate.Load(dir)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(a.stdout, o.URL())
		return err
	}
	if *stopped {
		lock, err := approval.LockInstance(dir)
		if err != nil {
			return err
		}
		return approval.CloseInstance(dir, lock)
	}
	archive, err := cutover.Load(dir)
	if err != nil {
		return err
	}
	checkArchive := func() error {
		current, err := cutover.Load(dir)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, archive) {
			return errors.New("the Swift archive changed during setup; leave the service stopped and retry setup")
		}
		return nil
	}
	if *connect {
		if _, err := localstate.Load(dir); err != nil {
			return err
		}
		lock, err := approval.LockInstanceWaiting(dir, a.setupInstanceWait(ctx, dir))
		if err != nil {
			return err
		}
		defer approval.CloseInstance(dir, lock)
		if err := checkArchive(); err != nil {
			return err
		}
		if p, err := localstate.LoadSignalPreparation(dir); err != nil {
			return err
		} else if p != nil {
			return errors.New("setup_pair_required: paired Signal setup does not support single-key enrollment or rotation; use beacon setup --pair for v2")
		}
		fmt.Fprint(a.stderr, "Paste the new code from Signal’s /beacon page (input hidden): ")
		origin, key, err := keychain.ReadSignalSetup(ctx, a.stdin)
		fmt.Fprintln(a.stderr)
		if err != nil {
			return err
		}
		defer key.Clear()
		if err := actionexec.RegisterSignal(ctx, dir, origin, key, archive.Signal, a.transport); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Signal approval app verified. Start the service to resume delivery.")
		return nil
	}
	// A migration or Signal apply may have finished while setup waited. Check under the
	// lock before replay can repair or append to the journal.
	beforeReplay := func(*approval.InstanceLock) (func() error, error) {
		if err := checkArchive(); err != nil {
			return nil, err
		}
		if *origin != "" || *reset {
			return nil, checkSignalReviewChange(ctx, dir, *origin, *reset)
		}
		return nil, nil
	}
	j, err := approval.OpenJournalBeforeReplayWaiting(dir, a.now, archive.Journal, beforeReplay, a.setupInstanceWait(ctx, dir))
	if err != nil {
		return err
	}
	defer j.Close()
	old, err := localstate.Load(dir)
	first := errors.Is(err, os.ErrNotExist)
	if err != nil && !first {
		return err
	}
	next := old
	if *origin == "tailscale" {
		next, err = localstate.TailOrigin(ctx, a.tailscale)
		if err != nil {
			return err
		}
	} else if *origin == "localhost" || first {
		next, _ = approval.ParseOrigin(approval.LocalOrigin, "")
	}
	in := bufio.NewReader(a.stdin)
	confirm := func(question string) error {
		fmt.Fprint(a.stderr, question, " [y/N] ")
		if a.stdin != nil {
			answer, _ := in.ReadString('\n')
			if s := strings.TrimSpace(answer); strings.EqualFold(s, "y") || strings.EqualFold(s, "yes") {
				return nil
			}
		}
		return errors.New("setup was not confirmed")
	}
	changed := !first && old != next
	if changed {
		if err := confirm("Change origin? This signs out every browser, removes every registered passkey and destroys the write vault. Re-register and re-enter the write credentials. The journal and unattended vault stay."); err != nil {
			return err
		}
	}
	create := vault.Setup
	if a.keychain != nil { // fixture, not a login service or a D-Bus session
		create = func(_ context.Context, dir string) error { return vault.Create(dir) }
	}
	if err := create(ctx, dir); err != nil && !errors.Is(err, vault.ErrExists) {
		return err
	}
	if next.Secure() && *origin == "tailscale" {
		if err := localstate.EnsureServe(ctx, next, a.tailscale, confirm); err != nil {
			return err
		}
	}
	if *reset || changed {
		if err := review.ForgetSessions(dir); err != nil {
			return err
		}
		if err := passkey.Reset(dir, a.now(), j.RecordLocal); err != nil {
			return err
		}
		if err := vault.RemoveWriteCredentials(dir); err != nil {
			return err
		}
		if changed {
			if err := j.RecordLocal("origin_changed", a.now()); err != nil {
				return err
			}
		}
	}
	var code string
	if !*deferRegistration {
		code, err = passkey.IssueLocked(dir, a.now())
		if err != nil {
			return err
		}
	}
	if first || changed {
		if changed && a.beforeSetupOriginSave != nil {
			a.beforeSetupOriginSave()
		}
		if err := localstate.Save(dir, next); err != nil {
			return err
		}
	}
	fmt.Fprintf(a.stderr, "Unattended vault key: %s.\n", vault.KeyStore(dir))
	if runtime.GOOS == "darwin" {
		fmt.Fprintln(a.stderr, "The key file is excluded from Time Machine; back it up separately.")
	} else if vault.KeyStore(dir) != "Secret Service" {
		fmt.Fprintln(a.stderr, "No Secret Service answered at vault creation; keep the key file separate from backups.")
	}
	if *deferRegistration {
		return nil
	}
	fmt.Fprintf(a.stderr, "Start the service and register at %s/passkeys/new within ten minutes.\n", next.URL())
	_, err = fmt.Fprintln(a.stdout, code)
	return err
}

var errSetupPairingIncomplete = errors.New("setup_pairing_incomplete: cannot change the review origin or reset passkeys until the Signal pairing is complete and verified; keep the service stopped and check the pairing setup")

// Verify completion before replay or Tailscale discovery: an interrupted pairing still
// needs its original origin, journal and passkey state to retry. A same-origin reset
// changes that base too. This check does not return or change any keys.
func checkSignalReviewChange(ctx context.Context, dir, mode string, reset bool) error {
	if mode == "localhost" && !reset {
		if o, err := localstate.Load(dir); err == nil && !o.Secure() {
			return nil // No origin change or reset was requested.
		}
	}
	p, err := localstate.LoadSignalPreparation(dir)
	if err != nil || p == nil {
		return err
	}
	if p.CheckInstance(dir) != nil || vault.CheckSignalPairActivation(ctx, dir, p.Pair()) != nil {
		return errSetupPairingIncomplete
	}
	return nil
}

// The live cutover is an explicit offline operation. No executable or Keychain item from Swift is used.
func (a *app) cmdMigrateSwift(ctx context.Context, args []string) error {
	fs, path := a.reviewFlags("migrate-swift")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if runtime.GOOS != "darwin" || fs.NArg() != 0 {
		return errors.New("migrate-swift runs only on macOS and takes no positional arguments")
	}
	if err := a.refuseRoot(); err != nil {
		return err
	}
	dir, err := localstate.Dir(*path, false)
	if err != nil {
		return err
	}
	lock, err := approval.LockInstance(dir)
	if err != nil {
		return err
	}
	defer approval.CloseInstance(dir, lock)
	archive, err := cutover.Migrate(ctx, dir, "/usr/bin/sqlite3")
	if err == nil && archive.Journal != "" {
		_, err = io.WriteString(a.stdout, "Archived "+archive.Journal+". No Swift actions will be replayed.\n")
	}
	return err
}
