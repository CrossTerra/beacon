package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/compass"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/runner"
	"github.com/CrossTerra/beacon/internal/schedule"
	"github.com/CrossTerra/beacon/internal/source"
)

// compassNewsAge is how long before the last sync something can have happened and still be news. Older things turn up
// when the person joins a channel or a pull request, and are history.
const compassNewsAge = 24 * time.Hour

// cmdCompass reads Slack and GitHub into the person's local Compass (DEC-148). It applies no rules, sends nothing to
// Signal and touches none of the collector's state.
func (a *app) cmdCompass(ctx context.Context, args []string) error {
	if err := a.refuseRoot(); err != nil {
		return err
	}
	fs, cfgPath := a.flags("compass")
	once := fs.Bool("once", false, "read each source once and exit")
	program := fs.String("compass", "compass", "the compass program")
	vaultDir := fs.String("vault-dir", a.vaultDir, "service state directory for the unattended vault")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("usage: beacon compass [--config PATH] [--once] [--compass PATH]")
	}
	original := a.vaultDir
	a.vaultDir = *vaultDir
	defer func() { a.vaultDir = original }()
	path, err := exec.LookPath(*program)
	if err != nil {
		return fmt.Errorf("the compass program wasn't found: %w", err)
	}
	e, err := a.load(*cfgPath)
	if err != nil {
		return err
	}
	c := &compassSync{app: a, client: compass.Client{Path: path, Exec: a.compassExec}, cfg: e.cfg, sources: map[string]compassSource{}}
	loops := c.take(e.sources)
	if len(loops) == 0 {
		return errors.New("the config has no Slack or GitHub source")
	}
	if *once {
		failed := false
		for _, l := range loops {
			res, err := c.pass(ctx, l.Name, false)
			if err != nil {
				return err
			}
			failed = failed || res.Failed
		}
		if failed {
			return exitError{code: 1}
		}
		return ctx.Err()
	}
	err = (&schedule.Scheduler{Loops: loops, Pass: c.pass, Stop: a.termDone()}).Run(ctx)
	if errors.Is(err, errCollectorChanged) {
		return a.exitCollectorChanged(err)
	}
	return err
}

type compassSource struct {
	source.Source
	kind, account string
}

type compassSync struct {
	app     *app
	client  compass.Client
	cfg     *config.Config
	sources map[string]compassSource
	mu      sync.Mutex // keeps output lines whole
}

// take picks the sources Compass gets, and has them read message text and names whatever the rules list.
func (c *compassSync) take(sources []source.Source) []schedule.Loop {
	var loops []schedule.Loop
	for i, s := range sources {
		from := c.cfg.Sources[i]
		if !slices.Contains(compass.Kinds, from.Kind) {
			continue
		}
		if b, ok := s.(interface{ SetBodies(bool) }); ok {
			b.SetBodies(true)
		}
		if n, ok := s.(interface{ SetNames(bool) }); ok {
			n.SetNames(true)
		}
		account := from.Workspace
		if from.Kind == "github" {
			if account = from.Host; account == "" {
				account = "api.github.com"
			}
		}
		c.sources[s.Name()] = compassSource{Source: s, kind: from.Kind, account: account}
		loops = append(loops, schedule.Loop{Name: s.Name(), Every: c.cfg.SourceInterval(from)})
	}
	return loops
}

// pass reads one source from where Compass has got to. A failure is reported and tried again on the next pass.
func (c *compassSync) pass(ctx context.Context, name string, _ bool) (schedule.Result, error) {
	if err := checkCollectorGeneration(c.cfg); err != nil {
		return schedule.Result{}, err
	}
	line, err := c.sync(ctx, c.sources[name])
	if ctx.Err() != nil {
		return schedule.Result{}, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		fmt.Fprintf(c.app.stderr, "%s: %v\n", name, err)
		return schedule.Result{Failed: true}, nil
	}
	fmt.Fprintf(c.app.stdout, "%s: %s\n", name, line)
	return schedule.Result{}, nil
}

func (c *compassSync) sync(ctx context.Context, s compassSource) (string, error) {
	at, err := c.client.Position(ctx, s.Name(), s.account)
	if err != nil {
		return "", err
	}
	position, err := compass.ParsePosition(at)
	if err != nil {
		return "", err
	}
	started := c.app.now().UTC()
	got, err := s.Collect(ctx, position.Cursor)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	batch := compass.Batch{Source: s.Name(), Account: s.account, From: at, Events: []compass.Event{}}
	if err != nil {
		// A fixed code, not the error's text: it goes in Compass's database, and the text can name anything.
		batch.Error = "Beacon couldn't read it (" + string(runner.Classify(err)) + ")"
		if _, reportErr := c.client.Ingest(ctx, batch); reportErr != nil {
			return "", fmt.Errorf("%s; and it couldn't be reported: %w", batch.Error, reportErr)
		}
		return "", errors.New(batch.Error)
	}
	events := compass.Events(s.kind, got.Items)
	var total compass.Ingested
	if at != "" {
		var history []compass.Event
		history, events = splitHistory(events, position.Synced.Add(-compassNewsAge))
		if len(history) > 0 {
			// The position stays, so a crash before the rest is saved reads all of it again.
			old := batch
			old.Next, old.Backfill, old.Events = at, true, history
			if total, err = c.client.Ingest(ctx, old); err != nil {
				return "", err
			}
		}
	}
	next := compass.Position{Cursor: got.Next, Synced: started}
	if len(next.Cursor) == 0 {
		next.Cursor = position.Cursor
	}
	batch.Next, batch.Events = next.String(), events
	batch.Error, batch.Gap = unread(got)
	saved, err := c.client.Ingest(ctx, batch)
	if err != nil {
		return "", err
	}
	line := fmt.Sprintf("%d saved, %d already there", total.Saved+saved.Saved, total.Repeated+saved.Repeated)
	if n := total.Conflicting + saved.Conflicting; n > 0 {
		line += fmt.Sprintf(", %d conflicting", n)
	}
	for _, note := range []string{batch.Error, batch.Gap} {
		if note != "" {
			line += "; " + note
		}
	}
	if got.Warning != "" {
		line += "; some names are missing (" + got.Warning + ")"
	}
	return line, nil
}

func splitHistory(events []compass.Event, newsSince time.Time) (history, news []compass.Event) {
	news = []compass.Event{}
	for _, e := range events {
		if e.OccurredAt.Before(newsSince) {
			history = append(history, e)
		} else {
			news = append(news, e)
		}
	}
	return history, news
}

// unread says what a read didn't cover: what a later pass will still get to, and what none will.
func unread(got source.Collected) (later, never string) {
	if got.Partial {
		later = "a rate limit stopped the read partway"
	} else if r := got.Reach; r != nil && r.Never+r.Gaps > 0 {
		later = fmt.Sprintf("still catching up on %d of %d conversations", r.Never+r.Gaps, r.Total)
	}
	var lost []string
	if got.Gap {
		lost = append(lost, "the service no longer had every change since the last read")
	}
	if got.Cut {
		lost = append(lost, "a read stopped at its limit, so older items were missed")
	}
	if got.Dropped > 0 {
		lost = append(lost, fmt.Sprintf("%d items couldn't be understood", got.Dropped))
	}
	return later, strings.Join(lost, "; ")
}
