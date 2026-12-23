package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/rules"
)

const rulesUsage = `usage: beacon rules check [--config PATH]
       beacon rules show [--private] [--state-dir DIR]
       beacon rules edit [--reset] [--state-dir DIR]
       beacon rules apply [--propose-again] [--state-dir DIR]
`

func (a *app) cmdRules(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(a.stderr, rulesUsage)
		return exitError{2}
	}
	switch args[0] {
	case "check":
		return a.cmdRulesCheck(args[1:])
	case "show":
		return a.cmdRulesShow(args[1:])
	case "edit":
		return a.cmdRulesEdit(args[1:])
	case "apply":
		return a.cmdRulesApply(ctx, args[1:])
	}
	fmt.Fprint(a.stderr, rulesUsage)
	return exitError{2}
}

// pairedPolicy is the paired collector's applied policy, verified against its sealed pin.
type pairedPolicy struct {
	dir     string
	prep    localstate.SignalPreparation
	cfg     *config.Config
	applied []byte
	file    *rules.File
}

func (a *app) loadPairedPolicy(state string) (*pairedPolicy, error) {
	dir, prep, err := pairedCollectorPrep(state)
	if err != nil {
		return nil, errors.New("this installation has no paired collector")
	}
	c, body, err := localstate.LoadPairedCollector(dir, *prep)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, errors.New("this installation has no paired collector")
	case errors.Is(err, localstate.ErrPairedRulesChanged):
		rulesPath, _ := localstate.PairedEditPaths(dir)
		return nil, fmt.Errorf("the applied rules.yaml was changed outside Beacon, so the collector stopped; restore it, and make changes in %s instead", rulesPath)
	case errors.Is(err, localstate.ErrPairedRulesPending):
		return nil, errors.New("an applied rules change is still being published; start the Beacon service, or wait for the collector's next start")
	case err != nil:
		return nil, err
	}
	if c.Mode != config.Send {
		return nil, errors.New("the paired collector is not accepted yet; finish setting it up first")
	}
	f, err := rules.Parse(body)
	if err != nil {
		return nil, errors.New("beacon could not read the applied rules")
	}
	return &pairedPolicy{dir: dir, prep: *prep, cfg: c, applied: body, file: f}, nil
}

func (a *app) cmdRulesShow(args []string) error {
	fs, state := a.reviewFlags("rules show")
	private := fs.Bool("private", false, "also print the private list, to an interactive terminal only")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fmt.Fprint(a.stderr, rulesUsage)
		return exitError{2}
	}
	if *private && !a.pairHasTerminal() {
		return errors.New("--private prints the private list only to an interactive terminal")
	}
	p, err := a.loadPairedPolicy(*state)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.stdout, "Applied rules:\n%s", p.applied)
	if len(p.applied) > 0 && p.applied[len(p.applied)-1] != '\n' {
		fmt.Fprintln(a.stdout)
	}
	fmt.Fprintf(a.stdout, "\n%s\n\n", rules.Summarize(p.file))
	list := p.cfg.Seal.Owner
	if *private {
		b, err := localstate.MarshalPrivateList(list)
		if err != nil {
			return err
		}
		fmt.Fprintf(a.stdout, "Private list:\n%s", b)
	} else {
		fmt.Fprintf(a.stdout, "Private list: %d words, %d senders, %d labels (--private prints them).\n", len(list.Words), len(list.Senders), len(list.Labels))
	}
	if pending, err := localstate.PairedEditPending(p.dir, p.cfg, func() ([]byte, error) { return p.applied, nil }); err != nil {
		fmt.Fprintf(a.stdout, "Edited rules: unreadable (%v).\n", err)
	} else if pending {
		fmt.Fprintln(a.stdout, "Edited rules: not applied yet. Run beacon rules apply.")
	}
	return nil
}

func (a *app) cmdRulesEdit(args []string) error {
	fs, state := a.reviewFlags("rules edit")
	reset := fs.Bool("reset", false, "replace the edited files with the applied rules and private list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fmt.Fprint(a.stderr, rulesUsage)
		return exitError{2}
	}
	dir, _, err := pairedCollectorPrep(*state)
	if err != nil {
		return errors.New("this installation has no paired collector")
	}
	if a.beforeRulesEditLock != nil {
		a.beforeRulesEditLock()
	}
	lock, err := localstate.LockCollectorSetup(dir)
	if err != nil {
		return errors.New("another Beacon setup or rules change is running; try again when it finishes")
	}
	defer lock.Close()
	// Read the applied policy under the lock, so a change published meanwhile is the one copied.
	p, err := a.loadPairedPolicy(*state)
	if err != nil {
		return err
	}
	edit, err := localstate.ReadPairedEdit(p.dir)
	if err != nil && !*reset {
		return fmt.Errorf("%w (beacon rules edit --reset starts again from the applied rules)", err)
	}
	if !edit.Exists || *reset {
		if err := localstate.WritePairedEdit(p.dir, p.applied, p.cfg.Seal.Owner); err != nil {
			return err
		}
		fmt.Fprintln(a.stdout, "Copied the applied rules and private list for editing.")
	}
	rulesPath, privatePath := localstate.PairedEditPaths(p.dir)
	fmt.Fprintf(a.stdout, "Rules: %s\nPrivate list: %s\n", rulesPath, privatePath)
	fmt.Fprintln(a.stdout, "Edit them, then run beacon rules apply. The collector keeps the applied rules until then.")
	return nil
}

// rulesChange is an edit checked against the applied policy. id names exactly the applied and edited policy that
// was checked, so a decision made on what was shown applies to nothing else.
type rulesChange struct {
	*pairedPolicy
	edit      localstate.PairedEdit
	next      *rules.File
	candidate config.Config
	base      string // the applied policy's base, as a beacon.rules proposal names it
	review    rules.Review
	same      bool
	id        string
}

func (a *app) planRulesChange(state string) (*rulesChange, error) {
	p, err := a.loadPairedPolicy(state)
	if err != nil {
		return nil, err
	}
	edit, err := localstate.ReadPairedEdit(p.dir)
	if err != nil {
		return nil, err
	}
	if !edit.Exists {
		return nil, errors.New("there are no edited rules; run beacon rules edit first")
	}
	next, err := rules.Parse(edit.Rules)
	if err != nil {
		return nil, fmt.Errorf("the edited rules.yaml is not valid: %w", err)
	}
	ch := &rulesChange{pairedPolicy: p, edit: edit, next: next, candidate: *p.cfg}
	ch.candidate.Seal.Owner = edit.Private
	if err := actionexec.CheckPairedRules(&ch.candidate, next); err != nil {
		var r approval.Refusal
		if errors.As(err, &r) && r.Detail != "" {
			return nil, fmt.Errorf("the edited rules cannot be applied: %s", r.Detail)
		}
		return nil, fmt.Errorf("the edited rules cannot be applied (%v)", err)
	}
	if ch.base, err = actionexec.RulesBase(p.applied, p.cfg.Seal.Owner); err != nil {
		return nil, err
	}
	edited, err := actionexec.RulesBase(edit.Rules, edit.Private)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(ch.base + "\x00" + edited))
	ch.id = hex.EncodeToString(sum[:])
	ch.same = localstate.SamePolicy(p.applied, p.cfg.Seal.Owner, edit.Rules, edit.Private)
	ch.review = rules.Describe(p.file, next, p.cfg.Seal.Owner, edit.Private)
	ch.review.AddUnchangedSummary()
	return ch, nil
}

// cmdRulesApply applies an edit that only sends less after the person types y. An edit that may send more or protect
// less is never applied from a terminal (DEC-142): it is proposed for passkey review instead.
func (a *app) cmdRulesApply(ctx context.Context, args []string) error {
	fs, state := a.reviewFlags("rules apply")
	again := fs.Bool("propose-again", false, "propose a widening change again even if an earlier proposal's outcome is unknown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		fmt.Fprint(a.stderr, rulesUsage)
		return exitError{2}
	}
	if !a.pairHasTerminal() {
		return errors.New("beacon rules apply needs an interactive terminal")
	}
	ch, err := a.planRulesChange(*state)
	if err != nil {
		return err
	}
	if ch.same {
		fmt.Fprintln(a.stdout, "The edited rules and private list are already applied.")
		return nil
	}
	a.printRulesChange(ch.review)
	in := bufio.NewReader(a.stdin)
	if len(ch.review.Widens) == 0 {
		if !a.confirmLine(in, "Apply? [y/N] ") {
			fmt.Fprintln(a.stdout, "Nothing was applied.")
			return exitError{1}
		}
		return a.applyRulesChange(*state, ch.id)
	}
	fmt.Fprintln(a.stdout, "This change may send more or protect less, so it needs your passkey. Beacon proposes it for review in the browser and applies it only if you approve it there.")
	if !a.confirmLine(in, "Propose it for review? [y/N] ") {
		fmt.Fprintln(a.stdout, "Nothing was proposed.")
		return exitError{1}
	}
	return a.proposeRulesChange(ctx, *state, ch.id, *again)
}

func (a *app) printRulesChange(r rules.Review) {
	fmt.Fprintln(a.stdout, "Changes:")
	for _, line := range append(r.Changes, r.PrivateChanges...) {
		fmt.Fprintf(a.stdout, "  %s\n", line)
	}
	if len(r.Widens) > 0 {
		fmt.Fprintln(a.stdout, "May send more or protect less:")
		for _, line := range r.Widens {
			fmt.Fprintf(a.stdout, "  %s\n", line)
		}
	}
}

func (a *app) confirmLine(in *bufio.Reader, prompt string) bool {
	fmt.Fprint(a.stdout, prompt)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		return false
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
}

// lockRulesChange takes the setup lock and checks again, under it, that the policy is the one that was shown.
func (a *app) lockRulesChange(state, shown string) (*rulesChange, func(), error) {
	dir, _, err := pairedCollectorPrep(state)
	if err != nil {
		return nil, nil, errors.New("this installation has no paired collector")
	}
	lock, err := localstate.LockCollectorSetup(dir)
	if err != nil {
		return nil, nil, errors.New("another Beacon setup or rules change is running; nothing was applied")
	}
	ch, err := a.planRulesChange(state)
	if err == nil && ch.id != shown {
		err = errors.New("the rules or the edited files changed after Beacon showed them; nothing was applied, so run beacon rules apply again")
	}
	if err != nil {
		lock.Close()
		return nil, nil, err
	}
	return ch, func() { lock.Close() }, nil
}

func (a *app) applyRulesChange(state, shown string) error {
	ch, unlock, err := a.lockRulesChange(state, shown)
	if err != nil {
		return err
	}
	defer unlock()
	if len(ch.review.Widens) > 0 {
		return errors.New("this change may send more or protect less; nothing was applied") // unreachable for the same id
	}
	if a.beforeRulesWrite != nil {
		a.beforeRulesWrite()
	}
	if err := localstate.WritePairedCollector(ch.dir, ch.prep, &ch.candidate, ch.edit.Rules); err != nil {
		// The sealed pin may have committed before the error, so the outcome is unknown, not failed.
		return fmt.Errorf("beacon could not confirm the change was applied (%v); run beacon rules show to see the applied rules", err)
	}
	fmt.Fprintln(a.stdout, "Applied. The collector uses these rules from its next pass.")
	return nil
}

// rulesProposal records a widening change proposed for passkey review, so running apply again finds that proposal
// instead of making another. Proposal is empty from just before the request until its reply is recorded.
type rulesProposal struct {
	Apply    string `json:"apply"`
	Proposal string `json:"proposal"`
}

func rulesProposalPath(dir string) string {
	rulesPath, _ := localstate.PairedEditPaths(dir)
	return filepath.Join(filepath.Dir(rulesPath), "proposal.json")
}

func readRulesProposal(dir string) (rulesProposal, error) {
	var rec rulesProposal
	f, err := approval.OpenPrivate(rulesProposalPath(dir), os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rulesProposal{}, errors.New("the record of an earlier rules proposal is unreadable")
	}
	return rec, nil
}

func writeRulesProposal(dir string, rec rulesProposal) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return approval.WritePrivate(rulesProposalPath(dir), b)
}

func (a *app) proposeRulesChange(ctx context.Context, state, shown string, again bool) error {
	ch, unlock, err := a.lockRulesChange(state, shown)
	if err != nil {
		return err
	}
	defer unlock()
	origin, err := localstate.Load(ch.dir)
	if err != nil {
		return errors.New("this installation has no review service to propose the change to")
	}
	rec, err := readRulesProposal(ch.dir)
	if err != nil {
		return err
	}
	if rec.Apply == ch.id && !again {
		if rec.Proposal == "" {
			fmt.Fprintln(a.stdout, "A proposal for this change may already be waiting: Beacon stopped before it recorded the reply. Check Needs you in Beacon. To propose it again anyway, run beacon rules apply --propose-again.")
			return exitError{1}
		}
		reply, err := actsocket.Call(ctx, ch.dir, approval.Object{"op": "action-status", "id": rec.Proposal}, 0)
		if err != nil {
			return fmt.Errorf("beacon could not check the earlier proposal %s: %w", rec.Proposal, err)
		}
		answer, err := approval.ParseObject(reply)
		if err != nil {
			return fmt.Errorf("beacon could not check the earlier proposal %s", rec.Proposal)
		}
		if code, refused := answer["error"].(string); refused && code != "not_found" {
			return fmt.Errorf("beacon could not check the earlier proposal %s: %s", rec.Proposal, code)
		} else if !refused {
			status := projectActionStatus(rec.Proposal, answer, origin)
			if !actProposalEnded(status) {
				link := status["review_url"]
				if !validReviewLink(origin, rec.Proposal, link) {
					link = "Needs you in Beacon"
				}
				fmt.Fprintf(a.stdout, "Already proposed as %s (%v). Approve it with your passkey: %v\n", rec.Proposal, status["status"], link)
				return nil
			}
		}
	}
	private, err := approval.RulesPrivateJSON(ch.edit.Private)
	if err != nil {
		return err
	}
	request := approval.Object{"op": "propose", "type": string(approval.Rules), "approval_required": true,
		"reason": "Rules change from beacon rules apply", "agent": approval.Object{"name": "beacon-rules-apply"},
		"params": approval.Object{"base": ch.base, "rules": string(ch.edit.Rules), "private": string(private)}}
	// Record the request before making it, so a stop between the two is not mistaken for no proposal.
	if err := writeRulesProposal(ch.dir, rulesProposal{Apply: ch.id}); err != nil {
		return err
	}
	if a.beforeRulesPropose != nil {
		a.beforeRulesPropose()
	}
	reply, err := actsocket.Call(ctx, ch.dir, request, 0)
	var notSent actsocket.NotSentError
	if errors.As(err, &notSent) {
		if removeErr := os.Remove(rulesProposalPath(ch.dir)); removeErr != nil {
			return errors.Join(err, removeErr)
		}
		return fmt.Errorf("the Beacon service is not reachable, so nothing was proposed (%w); start it and run beacon rules apply again", err)
	}
	if err != nil {
		return fmt.Errorf("beacon could not confirm whether the change was proposed (%v); check Needs you in Beacon before running apply again", err)
	}
	answer, err := approval.ParseObject(reply)
	if err != nil {
		return errors.New("beacon could not read the service's reply; check Needs you in Beacon before running apply again")
	}
	if code, refused := answer["error"].(string); refused {
		if removeErr := os.Remove(rulesProposalPath(ch.dir)); removeErr != nil {
			return removeErr
		}
		if path, ok := answer["field"].(string); ok && path != "" {
			code += " at " + path
		}
		return fmt.Errorf("the service refused the proposal: %s", code)
	}
	id, _ := answer["id"].(string)
	if !approval.ValidID(id, "apr") {
		return errors.New("beacon could not read the proposal's ID; check Needs you in Beacon before running apply again")
	}
	if err := writeRulesProposal(ch.dir, rulesProposal{Apply: ch.id, Proposal: id}); err != nil {
		return fmt.Errorf("proposed as %s, but Beacon could not record it (%w); check Needs you in Beacon", id, err)
	}
	link := answer["review_url"]
	if !validReviewLink(origin, id, link) {
		link = "Needs you in Beacon"
	}
	fmt.Fprintf(a.stdout, "Proposed as %s. Approve it with your passkey: %v\nIt applies after you approve it; nothing changes before then.\n", id, link)
	return nil
}
