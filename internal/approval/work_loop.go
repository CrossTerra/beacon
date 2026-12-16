package approval

import (
	"regexp"
	"time"
)

// WorkLoop starts the person's long-lived work loop session (DEC-112). Only Beacon proposes it, from the
// Work loop page; one individual presence assertion approves it. It performs nothing outside the
// person's machine and releases no credential.
const WorkLoop Action = "agent.work_loop"

// WorkLoopAgent is the claimed agent label on Beacon's work loop proposals.
const WorkLoopAgent = "beacon"

// WorkLoopReason is the fixed reason on a work loop proposal.
const WorkLoopReason = "Start the work loop: one long-lived OpenCode session that finds work and proposes it here."

var workLoopAgentName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func checkWorkLoopParams(o Object) error {
	if err := CheckKeys(o, "/params", "checkout", "model", "agent"); err != nil {
		return err
	}
	if !paramsSchemas[Run]["checkout"].matches(o["checkout"]) {
		return Invalid("/params/checkout")
	}
	if !paramsSchemas[Run]["model"].matches(o["model"]) {
		return Invalid("/params/model")
	}
	if v, ok := o["agent"]; ok {
		if s, _ := v.(string); !workLoopAgentName.MatchString(s) {
			return Invalid("/params/agent")
		}
	}
	return nil
}

func workLoopParamsSchema() Object {
	return Object{"type": "object", "additionalProperties": false, "required": []any{"checkout", "model"},
		"properties": Object{
			"checkout": Object{"type": "string", "pattern": paramsSchemas[Run]["checkout"].pattern.String()},
			"model":    Object{"type": "string", "pattern": paramsSchemas[Run]["model"].pattern.String()},
			"agent":    Object{"type": "string", "pattern": workLoopAgentName.String()},
		}}
}

// AddWorkLoop records Beacon's own proposal to start the work loop with the owner's settings. It has no
// socket peer, so no window or batch covers it.
func (j *Journal) AddWorkLoop(params Object, at time.Time) (Proposal, error) {
	p, err := j.newProposal(Request{Type: WorkLoop, Params: params, Reason: WorkLoopReason, Agent: WorkLoopAgent},
		PeerLabel{}, at, nil, nil, nil, nil)
	if err != nil {
		return Proposal{}, err
	}
	return j.add(p)
}

// validWorkLoopProposal checks the shape only Beacon makes: its fixed reason and agent, and no peer.
func validWorkLoopProposal(p Proposal) bool {
	return p.Type == WorkLoop && !p.ApprovalRequired && p.Agent == WorkLoopAgent && p.Reason == WorkLoopReason &&
		p.Session == "" && p.Context == "" && p.Peer.PID == 0 && p.Peer.Executable == "" && p.Peer.RunID == "" &&
		p.Peer.Window == nil && !p.BeaconResume && p.Loop == "" && p.LoopRun == ""
}

// PresenceApproved reports the action types approved with a presence assertion, without PRF or the
// write vault: command permits (DEC-111) and the work loop's start (DEC-112).
func (a Action) PresenceApproved() bool { return a == CommandPermit || a == WorkLoop }
