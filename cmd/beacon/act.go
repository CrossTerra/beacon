package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

const actUsage = `usage: beacon act [--state-dir DIR] types
       beacon act [--state-dir DIR] propose < REQUEST.json
       beacon act [--state-dir DIR] get ID
       beacon act [--state-dir DIR] wait ID[@VERSION]... [--until changed|ended] [--timeout SECONDS]
       beacon act [--state-dir DIR] wait ID [--after VERSION] [--timeout SECONDS]
       beacon act [--state-dir DIR] withdraw ID
       beacon act [--state-dir DIR] resume-delivery
       beacon act [--state-dir DIR] window-peer
       beacon act [--state-dir DIR] command-check < COMMAND.json

REQUEST.json is one object: {"type", "params", "reason", "agent": {"name", "session"?},
"context"?: {"subject"}, "approval_required"?}. Run types for each type's params.
`

const (
	// actWaitTimedOut is the exit status of a wait whose deadline passed before its condition was met.
	actWaitTimedOut = 3
	// actWaitEndedMax bounds --timeout with --until ended, in seconds.
	actWaitEndedMax = 24 * 60 * 60
)

// actWaitTarget is one proposal a wait follows, with the version it must pass for --until changed.
type actWaitTarget struct {
	id    string
	after int64
}

// cmdAct uses only the same-user socket. It never falls back to an older listener or executes an action.
func (a *app) cmdAct(ctx context.Context, args []string) error {
	usage := func() error {
		fmt.Fprint(a.stderr, actUsage)
		return exitError{2}
	}
	fs, path := a.reviewFlags("act")
	if fs.Parse(args) != nil {
		return usage()
	}
	args = fs.Args()
	if len(args) == 0 {
		return usage()
	}
	request := approval.Object{"op": args[0]}
	var targets []actWaitTarget
	var untilEnded bool
	var timeout time.Duration
	switch args[0] {
	case "types", "resume-delivery", "window-peer":
		if len(args) != 1 {
			return usage()
		}
	case "propose":
		if len(args) != 1 {
			return usage()
		}
		body, err := io.ReadAll(io.LimitReader(a.stdin, actsocket.FrameMax))
		if err != nil {
			return err
		}
		if len(body) >= actsocket.FrameMax-len(`,"op":"propose"`)-1 {
			return errors.New("the request is larger than one 256 KiB frame")
		}
		fields, err := approval.ParseObject(body)
		if err != nil {
			return errors.New("the request on standard input must be one JSON object")
		}
		if _, ok := fields["op"]; ok {
			return errors.New("the request must not name op")
		}
		for k, v := range fields {
			request[k] = v
		}
	case "command-check":
		if len(args) != 1 {
			return usage()
		}
		body, err := io.ReadAll(io.LimitReader(a.stdin, actsocket.FrameMax))
		if err != nil {
			return err
		}
		if len(body) >= actsocket.FrameMax-len(`{"op":"command-check","command":}`)-1 {
			return errors.New("the command is larger than one 256 KiB frame")
		}
		command, err := approval.ParseObject(body)
		if err != nil {
			return errors.New("the command on standard input must be one JSON object")
		}
		request["command"] = command
	case "get":
		if len(args) != 2 {
			return usage()
		}
		// The same status read as beacon_action_status, with its ownership checks.
		request = approval.Object{"op": "action-status", "id": args[1]}
	case "withdraw":
		if len(args) != 2 {
			return usage()
		}
		request["id"] = args[1]
	case "wait":
		var ok bool
		targets, untilEnded, timeout, ok = a.parseActWait(args[1:])
		if !ok {
			return usage()
		}
	default:
		return usage()
	}
	dir, err := localstate.Dir(*path, false)
	if err != nil {
		return err
	}
	origin, err := localstate.Load(dir)
	if err != nil {
		return errors.New("this state directory is not set up for Go Beacon")
	}
	if targets != nil {
		return a.actWait(ctx, dir, origin, targets, untilEnded, timeout)
	}
	reply, err := actsocket.Call(ctx, dir, request, 0)
	if err != nil {
		return err
	}
	if args[0] == "get" {
		fields, err := approval.ParseObject(reply)
		if err != nil {
			fmt.Fprintln(a.stdout, string(reply))
			return exitError{1}
		}
		if _, refused := fields["error"].(string); refused {
			return a.printAct(mcpActionRefusal(fields))
		}
		return a.printAct(projectMCPActionStatus(args[1], fields, origin))
	}
	var answer struct{ Error string }
	if json.Unmarshal(reply, &answer) != nil || answer.Error != "" {
		fmt.Fprintln(a.stdout, string(reply))
		return exitError{1}
	}
	fmt.Fprintln(a.stdout, string(reply))
	return nil
}

// parseActWait reads `ID[@VERSION]... [--until changed|ended] [--timeout SECONDS]`, with flags before,
// between or after the IDs, and the older single-ID `--after VERSION`. ok is false for a usage error, including a flag
// the flag package refuses.
func (a *app) parseActWait(args []string) (targets []actWaitTarget, untilEnded bool, timeout time.Duration, ok bool) {
	fs, _ := a.flags("act wait")
	after := fs.Int64("after", 0, "with one ID: answer once the proposal's version is past this")
	seconds := fs.Int("timeout", actsocket.MaxWait, "seconds to wait")
	until := fs.String("until", "changed", "changed: any version is newer; ended: a proposal has ended")
	// "--" ends option parsing for every pass: what follows it is only IDs. Find it as the flag package would,
	// where a value flag written without "=" takes the next argument even if that is "--".
	var rest []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			args, rest = args[:i], args[i+1:]
			break
		}
		if name, ok := strings.CutPrefix(args[i], "-"); ok && name != "" && !strings.Contains(name, "=") {
			if fs.Lookup(strings.TrimPrefix(name, "-")) != nil {
				i++ // its value
			}
		}
	}
	// The flag package stops at the first non-flag, so alternate: take IDs, then parse the flags after them.
	var positional []string
	for {
		for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			positional, args = append(positional, args[0]), args[1:]
		}
		if len(args) == 0 {
			break
		}
		if fs.Parse(args) != nil || len(fs.Args()) == len(args) { // a lone "-" is neither flag nor ID
			return nil, false, 0, false
		}
		args = fs.Args()
	}
	positional = append(positional, rest...)
	afterSet := false
	fs.Visit(func(f *flag.Flag) { afterSet = afterSet || f.Name == "after" })
	limit := actsocket.MaxWait
	switch *until {
	case "changed":
	case "ended":
		untilEnded, limit = true, actWaitEndedMax
	default:
		return nil, false, 0, false
	}
	if len(positional) == 0 || len(positional) > actsocket.MaxStatusBatch || *seconds < 1 || *seconds > limit {
		return nil, false, 0, false
	}
	for _, arg := range positional {
		t, valid := parseActWaitTarget(arg)
		if !valid || slices.ContainsFunc(targets, func(o actWaitTarget) bool { return o.id == t.id }) {
			return nil, false, 0, false
		}
		targets = append(targets, t)
	}
	if afterSet {
		if *after < 0 || len(targets) != 1 || strings.Contains(positional[0], "@") {
			return nil, false, 0, false
		}
		targets[0].after = *after
	}
	return targets, untilEnded, time.Duration(*seconds) * time.Second, true
}

func parseActWaitTarget(arg string) (actWaitTarget, bool) {
	id, version, versioned := strings.Cut(arg, "@")
	t := actWaitTarget{id: id}
	if versioned {
		if version == "" || strings.Trim(version, "0123456789") != "" {
			return t, false
		}
		n, err := strconv.ParseInt(version, 10, 64)
		if err != nil {
			return t, false
		}
		t.after = n
	}
	return t, approval.ValidID(id, "apr")
}

// actWait repeats the bounded multi-proposal status wait (DEC-99) until its condition is met or the deadline
// passes. Each entry is what beacon_action_status returns for that ID to this caller. Every request is cut
// off at the deadline. Expiry is checked before any reply is read: a late reply, even a complete one, is
// discarded and the last on-time snapshot is reported as a timeout. A refused request, such as busy, or a
// lost socket, such as during a service restart, exits 1 without retrying.
func (a *app) actWait(ctx context.Context, dir string, origin approval.Origin, targets []actWaitTarget, untilEnded bool, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ids := make([]string, len(targets))
	afters := make([]int64, len(targets))
	for i, t := range targets {
		ids[i], afters[i] = t.id, t.after
	}
	var latest []approval.Object // the last readable snapshot
	seconds := 0                 // the first read answers at once
	for call := 0; ; call++ {
		entries := make([]any, len(targets))
		for i := range targets {
			entries[i] = approval.Object{"id": ids[i], "after": afters[i]}
		}
		request := approval.Object{"op": "action-status", "proposals": entries}
		if seconds > 0 {
			request["timeout"] = seconds
		}
		callCtx, cancel := context.WithDeadline(ctx, deadline)
		reply, err := actsocket.Call(callCtx, dir, request, time.Duration(seconds)*time.Second)
		cancel()
		if a.afterActWaitCall != nil {
			a.afterActWaitCall(call)
		}
		expired := !time.Now().Before(deadline)
		if err != nil {
			// Only a transport error can be a cancellation; a reply never is.
			if expired && ctx.Err() == nil {
				return a.finishActWait(ids, latest, untilEnded, false)
			}
			return err
		}
		if expired {
			return a.finishActWait(ids, latest, untilEnded, false)
		}
		answer, err := approval.ParseObject(reply)
		if err != nil {
			fmt.Fprintln(a.stdout, string(reply))
			return exitError{1}
		}
		if _, refused := answer["error"].(string); refused {
			return a.printAct(mcpActionRefusal(answer))
		}
		projected := projectMCPActionStatuses(ids, answer, origin)
		list, ok := projected["proposals"].([]approval.Object)
		if !ok {
			return a.printAct(projected)
		}
		met, answered := false, false
		for i, entry := range list {
			if _, refused := entry["error"]; refused {
				entry["proposal_id"] = ids[i]
				entry["ended"] = false
				continue
			}
			answered = true
			version, _ := entry["version"].(int64)
			ended := actProposalEnded(entry)
			entry["ended"] = ended
			met = met || (untilEnded && ended) || (!untilEnded && version > targets[i].after)
			if untilEnded {
				afters[i] = version // wake on the next change of any entry
			}
		}
		latest = list
		if met || !answered {
			return a.finishActWait(ids, latest, untilEnded, met)
		}
		// Round up: the call is cut off at the deadline, and a change before it still answers at once.
		seconds = min(actsocket.MaxStatusBatchWait, int((time.Until(deadline)+time.Second-1)/time.Second))
	}
}

// finishActWait prints the result with ended entries first, otherwise in the order given. Without a readable
// snapshot, each ID is listed as unconfirmed.
func (a *app) finishActWait(ids []string, list []approval.Object, untilEnded, met bool) error {
	answered := list == nil
	if list == nil {
		list = make([]approval.Object, len(ids))
		for i, id := range ids {
			list[i] = mcpActionUnconfirmed(mcpActionStatus)
			list[i]["proposal_id"], list[i]["ended"] = id, false
		}
	}
	for _, entry := range list {
		_, refused := entry["error"]
		answered = answered || !refused
	}
	order := slices.Clone(list)
	slices.SortStableFunc(order, func(x, y approval.Object) int {
		return cmp.Compare(boolRank(y["ended"] == true), boolRank(x["ended"] == true))
	})
	mode, result, exit := "changed", "met", error(nil)
	if untilEnded {
		mode = "ended"
	}
	switch {
	case met:
	case !answered: // every ID was refused, so nothing can meet the condition
		result, exit = "refused", exitError{1}
	default:
		result, exit = "timeout", exitError{actWaitTimedOut}
	}
	if err := a.printAct(approval.Object{"until": mode, "result": result, "proposals": order}); err != nil {
		return err
	}
	return exit
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// actProposalEnded reports whether a projected status entry has nothing left to follow: its run recorded a
// finish or failure, or the proposal reached a final state without a run.
func actProposalEnded(entry approval.Object) bool {
	if event := entry["runner_event"]; event == "app.runner.finished" || event == "app.runner.failed" {
		return true
	}
	switch entry["status"] {
	// blocked is a stopped when-ready merge; needs_reapproval and outcome_unknown can still change.
	case "declined", "withdrawn", "expired", "failed", "blocked", approval.RunRefused, approval.MergeMergedOtherwise, approval.MergeClosed:
		return true
	case "executed", approval.HubSpotPartial:
		_, run := entry["runner_id"] // an agent.run reports its runner ID; executed means launched
		return !run
	}
	return false
}

// printAct prints one JSON document and exits 1 if it is an error.
func (a *app) printAct(out approval.Object) error {
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.stdout, string(b))
	if _, refused := out["error"]; refused {
		return exitError{1}
	}
	return nil
}
