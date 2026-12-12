package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const providerUsage = `usage: beacon provider schema
       beacon provider check [--state-dir DIR | --file PATH] [--live] [--json]
       beacon provider show [--state-dir DIR] [--json]
       beacon provider add github --origin URL --user-id N [--web-origin URL] [--allow-classic] [--state-dir DIR] [--yes] [--manage-service]
       beacon provider remove github [--state-dir DIR] [--yes] [--manage-service]
       beacon provider add hubspot --portal ID --account EMAIL [--state-dir DIR] [--yes] [--manage-service]
       beacon provider remove hubspot [--state-dir DIR] [--yes] [--manage-service]
       beacon provider add workflow --repo OWNER/NAME --workflow FILE (--production | --non-production) [flags]
       beacon provider remove workflow (--repo OWNER/NAME --workflow FILE | --all) [--state-dir DIR] [--yes] [--manage-service]`

func (a *app) cmdProvider(ctx context.Context, args []string) error {
	usage := func() error {
		fmt.Fprintln(a.stderr, providerUsage)
		return exitError{2}
	}
	if len(args) == 0 {
		return usage()
	}
	cmd, args := args[0], args[1:]
	if cmd == "schema" {
		if len(args) != 0 {
			return usage()
		}
		_, err := a.stdout.Write(actionexec.ProviderSchema())
		return err
	}
	fs := flag.NewFlagSet("provider "+cmd, flag.ContinueOnError)
	// The stock flag parser may echo a supplied value when parsing fails.
	fs.SetOutput(io.Discard)
	state := fs.String("state-dir", "", "approval state directory")
	switch cmd {
	case "show", "check":
		asJSON := fs.Bool("json", false, "JSON output")
		var live *bool
		var file *string
		if cmd == "check" {
			file = fs.String("file", "", "validate a separate file")
			live = fs.Bool("live", false, "verify GitHub using the unattended read slot")
		}
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return usage()
		}
		if file != nil && *file != "" {
			if *live || *state != "" {
				return usage()
			}
			return a.reportProvider(ctx, cmd, "", *file, *asJSON, false)
		}
		dir, err := localstate.Dir(*state, false)
		if err != nil {
			return errors.New("state directory unavailable; run beacon setup first or check a separate file")
		}
		return a.reportProvider(ctx, cmd, dir, actionexec.ProviderConfigPath(dir), *asJSON, live != nil && *live)
	case "add", "remove":
		if len(args) == 0 {
			return usage()
		}
		yes := fs.Bool("yes", false, "save without the terminal prompt")
		manage := pairedManageFlag(fs)
		if args[0] == "workflow" {
			return a.editWorkflowProvider(ctx, fs, cmd, args[1:], state, yes, manage, usage)
		}
		if args[0] == "hubspot" {
			var hub *actionexec.HubSpotSettings
			if cmd == "add" {
				hub = &actionexec.HubSpotSettings{}
				fs.Int64Var(&hub.Portal, "portal", 0, "numeric HubSpot portal ID")
				fs.StringVar(&hub.Account, "account", "", "HubSpot account email")
			}
			if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
				return usage()
			}
			return a.editHubSpotProvider(ctx, *state, hub, *yes, *manage)
		}
		if args[0] != "github" {
			return usage()
		}
		var github *actionexec.GitHubSettings
		var classic *bool
		if cmd == "add" {
			github = &actionexec.GitHubSettings{}
			fs.StringVar(&github.Origin, "origin", "", "GitHub REST API address")
			fs.StringVar(&github.WebOrigin, "web-origin", "", "web address for links")
			fs.Int64Var(&github.UserID, "user-id", 0, "numeric personal GitHub user ID")
			classic = fs.Bool("allow-classic", false, "allow a classic personal token in an Actions slot")
		}
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return usage()
		}
		if classic != nil && *classic {
			fine := false
			github.RequireFineGrained = &fine
		}
		return a.editGitHubProvider(ctx, *state, github, *yes, *manage)
	default:
		return usage()
	}
}

func (a *app) reportProvider(ctx context.Context, cmd, dir, path string, asJSON, live bool) error {
	c := actionexec.ReadProviderConfig(path)
	var warnings []actionexec.ConfigProblem
	if dir == "" && c.Status == "absent" {
		return errors.New("the specified settings file does not exist")
	}
	if live && c.Status != "invalid" {
		problems, notes := actionexec.CheckLiveGitHub(ctx, dir, c.Settings().GitHub, a.transport)
		c.Problems = append(c.Problems, problems...)
		warnings = notes
	}
	var slots []actionexec.ProviderSlot
	var github *actionexec.GitHubSettings
	if cmd == "show" {
		slots = c.Slots(dir)
		github = c.Settings().GitHub
	}
	loaded := ""
	if cmd == "show" {
		loaded = c.LoadedStatus(dir)
	}
	if asJSON {
		if err := json.NewEncoder(a.stdout).Encode(struct {
			actionexec.ProviderConfig
			Warnings []actionexec.ConfigProblem `json:"warnings,omitempty"`
			Slots    []actionexec.ProviderSlot  `json:"slots,omitempty"`
			Loaded   string                     `json:"service_settings,omitempty"`
			GitHub   *actionexec.GitHubSettings `json:"github,omitempty"`
		}{c, warnings, slots, loaded, github}); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(a.stdout, "Provider settings: %s\n", c.Status)
		if loaded != "" {
			fmt.Fprintf(a.stdout, "Service settings: %s\n", loaded)
		}
		for _, kind := range []string{"github", "slack", "google", "hubspot", "signal", "github.workflow_dispatch"} {
			fmt.Fprintf(a.stdout, "  %s: %s\n", kind, c.Adapters[kind])
		}
		if github != nil {
			fmt.Fprintf(a.stdout, "  GitHub API: %s (user %d)\n", github.Origin, github.UserID)
			for _, entry := range github.WorkflowDispatch {
				fmt.Fprintf(a.stdout, "  staged only: %s %s\n", entry.Repo, entry.Workflow)
			}
		}
		for _, s := range slots {
			fmt.Fprintf(a.stdout, "  %s (%s): %s\n", s.Name, s.Kind, keychain.ActionSlotStatusLabel(s.Status))
		}
		a.providerProblems(c.Problems)
		a.providerProblems(warnings)
	}
	if len(c.Problems) != 0 {
		return exitError{1}
	}
	if len(warnings) != 0 {
		return exitError{2}
	}
	return nil
}

func (a *app) providerProblems(problems []actionexec.ConfigProblem) {
	for _, p := range problems {
		fmt.Fprintf(a.stdout, "  %q: %s — %s\n", p.Path, p.Code, p.Detail)
	}
}

func (a *app) editGitHubProvider(ctx context.Context, state string, github *actionexec.GitHubSettings, yes, manage bool) error {
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return errors.New("state directory unavailable; run beacon setup first")
	}
	current := actionexec.ReadProviderConfig(actionexec.ProviderConfigPath(dir))
	if current.Status == "invalid" {
		a.providerProblems(current.Problems)
		return exitError{1}
	}
	next := current.Settings()
	previous := next.GitHub
	if github == nil && next.GitHub == nil {
		fmt.Fprintln(a.stdout, "GitHub is not configured.")
		return nil
	}
	if github != nil && next.GitHub != nil {
		github.IntakeRepositories = next.GitHub.IntakeRepositories
		github.PRCreateRepositories = next.GitHub.PRCreateRepositories
		github.WorkflowDispatch = next.GitHub.WorkflowDispatch
	}
	next.GitHub = github
	checked := actionexec.ValidateProviderSettings(next)
	return a.saveProviderEdit(ctx, dir, current, checked, yes, manage, func() {
		if github != nil {
			if previous != nil {
				fmt.Fprintf(a.stdout, "Previous GitHub API: %s (user %d)\n", previous.Origin, previous.UserID)
			}
			fmt.Fprintf(a.stdout, "Bind GitHub API %s to personal user %d. This enables no new action type.\n", github.Origin, github.UserID)
			if github.EnterpriseSetupOnly() {
				fmt.Fprintln(a.stdout, "Enterprise Server is setup-only: GitHub merges and pull request creation will be disabled when Beacon restarts.")
			}
		} else {
			fmt.Fprintln(a.stdout, "Remove the GitHub binding and its allow-lists. This does not delete or revoke existing vault credentials.")
		}
	})
}

func (a *app) editHubSpotProvider(ctx context.Context, state string, hub *actionexec.HubSpotSettings, yes, manage bool) error {
	dir, err := localstate.Dir(state, false)
	if err != nil {
		return errors.New("state directory unavailable; run beacon setup first")
	}
	current := actionexec.ReadProviderConfig(actionexec.ProviderConfigPath(dir))
	if current.Status == "invalid" {
		a.providerProblems(current.Problems)
		return exitError{1}
	}
	next := current.Settings()
	if hub == nil && next.HubSpot == nil {
		fmt.Fprintln(a.stdout, "HubSpot is not configured.")
		return nil
	}
	next.HubSpot = hub
	return a.saveProviderEdit(ctx, dir, current, actionexec.ValidateProviderSettings(next), yes, manage, func() {
		if hub != nil {
			fmt.Fprintf(a.stdout, "Enable HubSpot email drafts for portal %d (%s). Beacon will not send emails.\n", hub.Portal, hub.Account)
		} else {
			fmt.Fprintln(a.stdout, "Remove the HubSpot action binding. This does not delete or revoke its keys or change the collector.")
		}
	})
}

func (a *app) saveProviderEdit(ctx context.Context, dir string, current, next actionexec.ProviderConfig, yes, manage bool, preview func()) error {
	if next.Status != "ok" {
		a.providerProblems(next.Problems)
		return exitError{1}
	}
	preview()
	in := bufio.NewReader(a.stdin)
	if !yes {
		if !a.pairHasTerminal() {
			return errors.New("use --yes to save without a terminal")
		}
		if !keychain.NewSignalPrompts(in, a.stderr).Confirm(ctx, "Save?") {
			return nil
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := actionexec.SaveProviderConfig(dir, current, next); err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Saved %s.\n", filepath.Base(actionexec.ProviderConfigPath(dir)))
	for _, slot := range next.Slots(dir) {
		if slot.Status != "saved" {
			fmt.Fprintf(a.stdout, "  %s (%s): %s — check or save in Settings → Provider credentials.\n", slot.Name, slot.Kind, keychain.ActionSlotStatusLabel(slot.Status))
		}
	}
	return a.restartConfiguredService(ctx, dir, in, manage, "Restart Beacon now to use the new provider settings?", "provider settings saved")
}

func (a *app) editWorkflowProvider(ctx context.Context, fs *flag.FlagSet, cmd string, args []string, state *string, yes, manage *bool, usage func() error) error {
	entry := actionexec.WorkflowSettings{}
	fs.StringVar(&entry.Repo, "repo", "", "exact owner/repository")
	fs.StringVar(&entry.Workflow, "workflow", "", "workflow file name")
	var production, nonProduction, noWindow, allowRunning, all bool
	var follow time.Duration
	var rules, warnings, services []string
	if cmd == "add" {
		fs.BoolVar(&production, "production", false, "production workflow")
		fs.BoolVar(&nonProduction, "non-production", false, "non-production workflow")
		fs.BoolVar(&noWindow, "no-window", false, "require individual approval")
		fs.BoolVar(&allowRunning, "allow-while-running", false, "allow concurrent runs")
		fs.StringVar(&entry.Environment, "environment", "", "environment for the display baseline")
		fs.StringVar(&entry.ReadSlot, "read-slot", "", "named read credential")
		fs.StringVar(&entry.WriteSlot, "write-slot", "", "named Actions write credential")
		fs.DurationVar(&follow, "follow", time.Hour, "follow time (whole minutes)")
		for name, dest := range map[string]*[]string{"branch": &entry.Branches, "input": &rules, "warn": &warnings, "service": &services} {
			fs.Func(name, "repeatable setting", func(s string) error { *dest = append(*dest, s); return nil })
		}
	} else {
		fs.BoolVar(&all, "all", false, "remove the entire workflow policy section")
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || (all && (entry.Repo != "" || entry.Workflow != "")) ||
		(!all && (entry.Repo == "" || entry.Workflow == "")) || (cmd == "add" && production == nonProduction) {
		return usage()
	}
	if cmd == "add" {
		if follow%time.Minute != 0 || follow < 10*time.Minute || follow > 720*time.Minute {
			return errors.New("use a follow time of 10–720 whole minutes")
		}
		entry.FollowMinutes = int(follow / time.Minute)
		entry.Production = &production
		if noWindow {
			window := false
			entry.Window = &window
		}
		if allowRunning {
			refuse := false
			entry.RefuseWhileRunning = &refuse
		}
		entry.Inputs = make(map[string]actionexec.WorkflowInputRule)
		for _, flag := range rules {
			name, spec, ok := strings.Cut(flag, "=")
			kind, value, hasValue := strings.Cut(spec, ":")
			if _, duplicate := entry.Inputs[name]; !ok || name == "" || duplicate {
				return errors.New("supply each input rule once as NAME=RULE")
			}
			var rule actionexec.WorkflowInputRule
			switch {
			case kind == "boolean" && !hasValue:
				rule.Boolean = true
			case kind == "one_of" && hasValue:
				rule.OneOf = strings.Split(value, ",")
			case kind == "list" && hasValue:
				rule.List = strings.Split(value, ",")
			case kind == "pattern" && value != "":
				rule.Pattern = value
			default:
				return errors.New("use one_of:VALUES, list:VALUES, boolean or pattern:REGEX for each rule")
			}
			entry.Inputs[name] = rule
		}
		for _, flag := range warnings {
			name, value, ok := strings.Cut(flag, "=")
			rule, found := entry.Inputs[name]
			if !ok || !found || !rule.Allows(value) {
				return errors.New("supply each warning as NAME=VALUE for a value the input rule allows")
			}
			rule.Warn = append(rule.Warn, value)
			entry.Inputs[name] = rule
		}
		entry.Services = make(map[string][]string)
		for _, flag := range services {
			name, prefix, ok := strings.Cut(flag, "=")
			if !ok || name == "" || prefix == "" {
				return errors.New("supply a service path as NAME=PREFIX")
			}
			entry.Services[name] = append(entry.Services[name], prefix)
		}
	}
	dir, err := localstate.Dir(*state, false)
	if err != nil {
		return errors.New("state directory unavailable; run beacon setup first")
	}
	current := actionexec.ReadProviderConfig(actionexec.ProviderConfigPath(dir))
	var replacement *actionexec.WorkflowSettings
	if cmd == "add" {
		replacement = &entry
	}
	next, replaced, err := current.EditWorkflow(entry.Repo, entry.Workflow, replacement, all)
	if err != nil {
		if current.Status == "invalid" {
			a.providerProblems(current.Problems)
		}
		return err
	}
	return a.saveProviderEdit(ctx, dir, current, next, *yes, *manage, func() {
		switch {
		case all:
			fmt.Fprintln(a.stdout, "Proposed change: remove the entire staged workflow section.")
		case cmd == "remove":
			fmt.Fprintln(a.stdout, "Proposed change: remove the staged workflow entry.")
		case replaced:
			fmt.Fprintln(a.stdout, "Proposed change: replace the staged workflow entry.")
		default:
			fmt.Fprintln(a.stdout, "Proposed change: add a staged workflow entry.")
		}
		if cmd == "add" {
			fmt.Fprintln(a.stdout, "Storing an entry does not enable workflow dispatch or approval windows in this build.")
		}
	})
}
