// Package commandgate keeps the rules that let the OpenCode gate run a caught command without asking
// (DEC-112). The gate plugin parses each shell command; Beacon matches the parsed command against the
// person's rules. A rule only ever lets the plugin run a command in the person's own process: Beacon
// performs nothing and releases no credential.
package commandgate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

// Command and Option are the gate's parsed command, shared with command.permit.
type (
	Command = approval.Command
	Option  = approval.Option
)

const maxSubcommand, maxOptions = 3, 64

const (
	// RulesFile and MatchesFile live in the service's private state directory.
	RulesFile   = "command-rules.json"
	MatchesFile = "command-matches.jsonl"
	// The record moves to MatchesFile+".1" once it passes this size, replacing an older one.
	matchesLimit = 10 << 20
	rulesMax     = 1 << 20
	rulesVersion = 1
	seedFrom     = "seed"
)

var (
	ruleIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,79}$`)
	fromPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)
	// A seed rule may end a subcommand word with "*", or use "*" for any word.
	seedWordPattern = regexp.MustCompile(`^(?:\*|[a-z][a-z0-9-]{0,62}\*)$`)
)

// Rule lets the gate run matching commands without asking. Options maps each allowed option to its
// pinned value, or to nil for any value. A command matches when its program and subcommand match and
// every option it uses is listed with an allowed value; positional arguments are not matched.
// AnyOptions and subcommand word patterns are only for Beacon's seed rules.
type Rule struct {
	ID         string             `json:"id"`
	Program    string             `json:"program"`
	Subcommand []string           `json:"subcommand"`
	Options    map[string]*string `json:"options"`
	AnyOptions bool               `json:"any_options,omitempty"`
	From       string             `json:"from"`
	AddedAt    time.Time          `json:"added_at"`
}

// Matches reports whether the rule allows the command. Code an interpreter runs never matches.
func (r Rule) Matches(c Command) bool {
	if c.Embedded || r.Program != c.Program || len(r.Subcommand) != len(c.Subcommand) {
		return false
	}
	for i, want := range r.Subcommand {
		got := c.Subcommand[i]
		switch prefix, glob := strings.CutSuffix(want, "*"); {
		case want == "*":
		case glob && strings.HasPrefix(got, prefix):
		case want != got:
			return false
		}
	}
	if r.AnyOptions {
		return true
	}
	for _, o := range c.Options {
		want, listed := r.Options[o.Name]
		if !listed || want != nil && (o.Value == nil || *o.Value != *want) {
			return false
		}
	}
	return true
}

func (r Rule) check() error {
	seed := r.From == seedFrom
	if !ruleIDPattern.MatchString(r.ID) || !fromPattern.MatchString(r.From) || r.AddedAt.IsZero() {
		return errors.New("rule identity")
	}
	if !approval.CommandProgram.MatchString(r.Program) || len(r.Subcommand) > maxSubcommand || r.AnyOptions && !seed {
		return errors.New("rule shape")
	}
	for _, w := range r.Subcommand {
		if !approval.CommandWord.MatchString(w) && !(seed && seedWordPattern.MatchString(w)) {
			return errors.New("rule subcommand")
		}
	}
	if len(r.Options) > maxOptions {
		return errors.New("rule options")
	}
	for name, value := range r.Options {
		if !approval.CommandOption.MatchString(name) || value != nil && !approval.ValidCommandValue(*value) {
			return errors.New("rule options")
		}
	}
	return nil
}

func seedRule(id, program string, subcommand ...string) Rule {
	return Rule{ID: "seed-" + id, Program: program, Subcommand: subcommand, Options: map[string]*string{},
		AnyOptions: true, From: seedFrom}
}

func versionRule(program string) Rule {
	return Rule{ID: "seed-" + program + "-version", Program: program, Subcommand: []string{},
		Options: map[string]*string{"--version": nil}, From: seedFrom}
}

// Seeds are the read-only commands that run without asking from the start. Secret reads
// (aws ssm get-parameter, aws secretsmanager get-secret-value), gh api and beacon act propose
// (which can start an action under an approve-all window) are not seeded.
func Seeds() []Rule {
	return []Rule{
		seedRule("gh-pr-view", "gh", "pr", "view"),
		seedRule("gh-pr-list", "gh", "pr", "list"),
		seedRule("gh-pr-diff", "gh", "pr", "diff"),
		seedRule("gh-pr-checks", "gh", "pr", "checks"),
		seedRule("gh-pr-status", "gh", "pr", "status"),
		seedRule("gh-run-view", "gh", "run", "view"),
		seedRule("gh-run-list", "gh", "run", "list"),
		seedRule("gh-issue-view", "gh", "issue", "view"),
		seedRule("gh-issue-list", "gh", "issue", "list"),
		seedRule("gh-repo-view", "gh", "repo", "view"),
		seedRule("aws-describe", "aws", "*", "describe-*"),
		seedRule("aws-list", "aws", "*", "list-*"),
		seedRule("acli-workitem-view", "acli", "jira", "workitem", "view"),
		seedRule("acli-workitem-search", "acli", "jira", "workitem", "search"),
		seedRule("gh-auth-status", "gh", "auth", "status"),
		seedRule("beacon-act-get", "beacon", "act", "get"),
		seedRule("beacon-act-wait", "beacon", "act", "wait"),
		seedRule("beacon-act-types", "beacon", "act", "types"),
		versionRule("gh"),
		versionRule("aws"),
	}
}

// ScopeOptions keep their values in a rule made from a request unless the person frees them: they choose
// where a command acts (a repository, region, account, cluster or host).
var ScopeOptions = []string{"--repo", "-R", "--region", "--profile", "--cluster", "--namespace", "-n", "--context", "--host", "-h", "--site"}

// RuleFor makes the rule the person reviews from one permit's command: the same program and subcommand,
// these options in any order, with the pinned options keeping their values and the rest any value. A flag
// is always any value. Code an interpreter runs never gets a rule.
func RuleFor(c Command, pinned map[string]bool, proposalID string, at time.Time) (Rule, error) {
	if c.Embedded {
		return Rule{}, errors.New("no rule for code an interpreter runs")
	}
	r := Rule{ID: "permit-" + strings.ToLower(strings.TrimPrefix(proposalID, "apr_")), Program: c.Program,
		Subcommand: slices.Clone(c.Subcommand), Options: map[string]*string{}, From: proposalID, AddedAt: at.UTC()}
	if r.Subcommand == nil {
		r.Subcommand = []string{}
	}
	for _, o := range c.Options {
		if o.Value != nil && pinned[o.Name] {
			if prev, seen := r.Options[o.Name]; seen && (prev == nil || *prev != *o.Value) {
				r.Options[o.Name] = nil // the same option given twice with different values cannot be pinned
				continue
			}
			v := *o.Value
			r.Options[o.Name] = &v
		} else {
			r.Options[o.Name] = nil
		}
	}
	return r, r.check()
}

// Statement is the rule as the passkey assertion binds it: what it matches, not when it was saved.
func (r Rule) Statement() approval.Object {
	words := make([]any, len(r.Subcommand))
	for i, w := range r.Subcommand {
		words[i] = w
	}
	options := approval.Object{}
	for name, v := range r.Options {
		if v == nil {
			options[name] = nil
		} else {
			options[name] = *v
		}
	}
	return approval.Object{"id": r.ID, "program": r.Program, "subcommand": words, "options": options, "from": r.From}
}

// Add saves a rule made from an approved permit. Only the review service calls it, after the person's
// passkey assertion bound the rule's statement.
func (s *Store) Add(r Rule) error {
	if r.From == seedFrom || r.AnyOptions {
		return errors.New("only Beacon writes seed rules")
	}
	if err := r.check(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadFile()
	if err != nil {
		return err
	}
	if slices.ContainsFunc(file.Rules, func(o Rule) bool { return o.ID == r.ID }) {
		return errors.New("a rule with this ID exists")
	}
	file.Rules = append(file.Rules, r)
	return s.save(file)
}

// Remove deletes a rule, which only narrows what runs without asking.
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := s.loadFile()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(file.Rules, func(o Rule) bool { return o.ID == id })
	if i < 0 {
		return os.ErrNotExist
	}
	file.Rules = slices.Delete(file.Rules, i, i+1)
	return s.save(file)
}

// Uses counts each rule's recorded matches, in the current and previous match records.
func (s *Store) Uses() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := map[string]int{}
	for _, name := range []string{MatchesFile + ".1", MatchesFile} {
		f, err := approval.OpenPrivate(filepath.Join(s.dir, name), os.O_RDONLY)
		if err != nil {
			continue
		}
		d := json.NewDecoder(io.LimitReader(f, matchesLimit*2))
		for {
			var e struct{ Rule string }
			if d.Decode(&e) != nil {
				break
			}
			counts[e.Rule]++
		}
		f.Close()
	}
	return counts
}

type rulesFile struct {
	Version  int       `json:"version"`
	SeededAt time.Time `json:"seeded_at"`
	Rules    []Rule    `json:"rules"`
}

// Store reads the rules file and appends matches to their record. Only the service writes either file.
type Store struct {
	mu  sync.Mutex
	dir string
	now func() time.Time
}

func NewStore(dir string, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{dir: dir, now: now}
}

// Rules returns the saved rules, creating the file with the seed rules the first time.
// A removed seed rule is never added back.
func (s *Store) Rules() ([]Rule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Check returns the ID of the first rule that allows the command, or "" when none does. A match is
// recorded before it is returned; a rules file or record that cannot be used is an error, never a match.
func (s *Store) Check(c Command) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rules, err := s.load()
	if err != nil {
		return "", err
	}
	for _, r := range rules {
		if r.Matches(c) {
			if err := s.record(r.ID, c); err != nil {
				return "", err
			}
			return r.ID, nil
		}
	}
	return "", nil
}

func (s *Store) load() ([]Rule, error) {
	file, err := s.loadFile()
	return file.Rules, err
}

func (s *Store) loadFile() (rulesFile, error) {
	path := filepath.Join(s.dir, RulesFile)
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		at := s.now().UTC()
		seeds := Seeds()
		for i := range seeds {
			seeds[i].AddedAt = at
		}
		file := rulesFile{Version: rulesVersion, SeededAt: at, Rules: seeds}
		if err := s.save(file); err != nil {
			return rulesFile{}, err
		}
		return file, nil
	}
	if err != nil {
		return rulesFile{}, err
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, rulesMax+1))
	if err != nil {
		return rulesFile{}, err
	}
	if len(body) > rulesMax {
		return rulesFile{}, errors.New("command rules file is too large")
	}
	var file rulesFile
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil || d.More() {
		return rulesFile{}, errors.New("command rules file is not valid")
	}
	if file.Version != rulesVersion {
		return rulesFile{}, fmt.Errorf("command rules file version %d is not supported", file.Version)
	}
	for i, r := range file.Rules {
		if r.Options == nil {
			r.Options = map[string]*string{}
			file.Rules[i] = r
		}
		if err := r.check(); err != nil || slices.ContainsFunc(file.Rules[:i], func(o Rule) bool { return o.ID == r.ID }) {
			return rulesFile{}, fmt.Errorf("command rule %d is not valid", i)
		}
	}
	return file, nil
}

func (s *Store) save(file rulesFile) error {
	body, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return approval.WritePrivate(filepath.Join(s.dir, RulesFile), append(body, '\n'))
}

type matchEntry struct {
	At      time.Time `json:"at"`
	Rule    string    `json:"rule"`
	Command Command   `json:"command"`
}

func (s *Store) record(rule string, c Command) error {
	path := filepath.Join(s.dir, MatchesFile)
	if info, err := approval.CheckPrivate(path, 0o600); err == nil && info.Size() >= matchesLimit {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	line, err := json.Marshal(matchEntry{At: s.now().UTC(), Rule: rule, Command: c})
	if err != nil {
		return err
	}
	f, err := approval.OpenPrivate(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE)
	if err != nil {
		return err
	}
	_, err = f.Write(append(line, '\n'))
	return errors.Join(err, f.Close())
}
