package approval

import (
	"regexp"
	"strings"
	"time"
)

// WorkLoop starts the person's long-lived work loop session (DEC-113). Only Beacon proposes it, from the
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
// write vault: command permits (DEC-112) and the work loop's start (DEC-113).
func (a Action) PresenceApproved() bool { return a == CommandPermit || a == WorkLoop }

// WorkLoopMessageMax is the most characters one message to the work loop may have.
const WorkLoopMessageMax = 4_000

// ValidWorkLoopMessage reports whether text and delivery can be sent to the work loop.
func ValidWorkLoopMessage(text, delivery string) bool {
	return (delivery == "steer" || delivery == "queue") && (field{max: WorkLoopMessageMax}).matches(text) && strings.TrimSpace(text) != ""
}

// RecordWorkLoopMessage journals a message the person confirmed with a presence assertion, before Beacon
// posts it to the work loop (DEC-114). The text stays in the local journal; nothing is sent to Signal.
func (j *Journal) RecordWorkLoopMessage(text, delivery string, at time.Time) error {
	if !ValidWorkLoopMessage(text, delivery) {
		return Invalid("/message")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() || !j.passkeys.active() {
		return ErrTransition
	}
	return j.commit(frame{Kind: workLoopMessageKind, At: at.UnixMilli(), Reason: delivery, Note: text})
}

// RecordWorkLoopMessageResult journals whether OpenCode accepted the last recorded message. Beacon never
// retries an undelivered one.
func (j *Journal) RecordWorkLoopMessageResult(delivered bool, at time.Time) error {
	reason := "not_delivered"
	if delivered {
		reason = "delivered"
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() {
		return ErrTransition
	}
	return j.commit(frame{Kind: workLoopMessageResultKind, At: at.UnixMilli(), Reason: reason})
}

const (
	workLoopMessageKind       = "work_loop_message"
	workLoopMessageResultKind = "work_loop_message_result"
)

func (j *Journal) foldWorkLoopMessage(e frame) bool {
	if e.Seq != 0 || e.ID != "" || e.Nonce != "" {
		return false
	}
	if e.Kind == workLoopMessageKind {
		return j.passkeys.active() && ValidWorkLoopMessage(e.Note, e.Reason)
	}
	return e.Note == "" && (e.Reason == "delivered" || e.Reason == "not_delivered")
}

const workLoopJobKind = "work_loop_job"

// RecordWorkLoopJob records the supervisor job an approved work loop runs as, before the job can start, so
// proposals from that job may include review loops (DEC-121). It carries only the two IDs.
func (j *Journal) RecordWorkLoopJob(proposal, job string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() || j.isStopping() {
		return ErrTransition
	}
	f := frame{Kind: workLoopJobKind, At: at.UnixMilli(), Reason: proposal, Note: job}
	if !j.workLoopJobValid(f) {
		return ErrTransition
	}
	return j.commit(f)
}

func (j *Journal) workLoopJobValid(e frame) bool {
	s := j.states[e.Reason]
	return e.Seq == 0 && e.ID == "" && e.Nonce == "" && ValidID(e.Note, "run") && j.workLoopJobs[e.Note] == "" &&
		s != nil && s.Type == WorkLoop && s.Status == "started"
}

func (j *Journal) foldWorkLoopJob(e frame) bool {
	if !j.workLoopJobValid(e) {
		return false
	}
	j.workLoopJobs[e.Note] = e.Reason
	return true
}

// IsWorkLoopJob reports whether a supervisor job is a work loop's.
func (j *Journal) IsWorkLoopJob(job string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return job != "" && j.workLoopJobs[job] != ""
}
