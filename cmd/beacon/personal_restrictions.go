package main

import (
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
