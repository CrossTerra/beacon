package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	personalstate "github.com/CrossTerra/beacon/internal/personal"
)

const personalBindingMissingText = "Beacon could not verify the local Signal binding for personal restrictions."

func collectorRestrictions(cfg *config.Config) personalstate.Store {
	u, err := config.SignalURL(cfg.Signal.URL)
	if err != nil {
		return personalstate.Store{}
	}
	s := personalstate.Store{Dir: cfg.StatePath(), Binding: personalstate.Binding{
		Origin: u.String(), Handle: strings.TrimPrefix(cfg.Person.Handle, "@"),
	}}
	if dir, paired := localstate.PairedCollectorDir(cfg.Path); paired {
		dir, p, err := pairedCollectorPrep(dir)
		if err != nil || !p.MatchesPairedCollector(dir, cfg) {
			return personalstate.Store{} // never fall back to a handle-only binding for a pair
		}
		s.Person = p.Person
	}
	return s
}

const restrictionsUsage = `usage: beacon restrictions [--config PATH]
       beacon restrictions remove PREFIX [--config PATH]
`

// cmdRestrictions lists personal restriction confirmations and removes one. Removing only sends less, so it works in
// a terminal; confirming lets personal items leave, so it needs the passkey on the review page (DEC-142).
func (a *app) cmdRestrictions(args []string) error {
	remove := len(args) > 0 && args[0] == "remove"
	if remove {
		args = args[1:]
	}
	fs, cfgPath := a.flags("restrictions")
	var prefix string
	if remove && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		prefix, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || remove && prefix == "" {
		fmt.Fprint(a.stderr, restrictionsUsage)
		return exitError{2}
	}
	cfg, err := a.loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	store := collectorRestrictions(cfg)
	if !store.Configured() {
		return errors.New("beacon could not verify the local Signal binding for personal restrictions")
	}
	confirmed, err := store.Confirmed()
	if err != nil {
		return errors.New("beacon could not read the personal restriction confirmations")
	}
	if !remove {
		observed, err := store.Observed()
		if err != nil {
			return errors.New("beacon could not read the reported personal restrictions")
		}
		var waiting []string
		for _, stem := range observed {
			if !slices.Contains(confirmed, stem) {
				waiting = append(waiting, stem)
			}
		}
		fmt.Fprintln(a.stdout, "Confirmed (personal items under these prefixes can be sent):")
		printStems(a.stdout, confirmed)
		fmt.Fprintln(a.stdout, "Waiting (held until you confirm them with your passkey on the review page):")
		printStems(a.stdout, waiting)
		return nil
	}
	if !a.pairHasTerminal() {
		return errors.New("beacon restrictions remove needs an interactive terminal")
	}
	if !slices.Contains(confirmed, prefix) {
		return fmt.Errorf("%q is not a confirmed prefix; beacon restrictions lists them", prefix)
	}
	fmt.Fprintf(a.stdout, "Removing the confirmation holds personal items under %q again.\nType the prefix to remove it: ", prefix)
	line, err := bufio.NewReader(a.stdin).ReadString('\n')
	if err != nil && line == "" || strings.TrimRight(line, "\r\n") != prefix {
		fmt.Fprintln(a.stdout, "The prefix did not match. Nothing was removed.")
		return exitError{1}
	}
	if err := store.SetConfirmed(prefix, false); err != nil {
		return fmt.Errorf("beacon could not confirm the removal was saved (%v); run beacon restrictions to check", err)
	}
	fmt.Fprintln(a.stdout, "Removed. Personal items under this prefix are held again.")
	return nil
}

func printStems(w io.Writer, stems []string) {
	if len(stems) == 0 {
		fmt.Fprintln(w, "  none")
	}
	for _, stem := range stems {
		fmt.Fprintf(w, "  %s\n", stem)
	}
}
