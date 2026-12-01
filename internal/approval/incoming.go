package approval

import (
	"slices"
	"time"
)

type IncomingStep struct {
	State string
	At    time.Time
}

// IncomingItem is one proposal's lifecycle, with the current runner summary on the same
// item after a run launch or launch attempt. Only homepage display fields cross this boundary.
type IncomingItem struct {
	ID, Agent      string
	Type           Action
	Slack          *IncomingSlack
	Steps          []IncomingStep // action transitions in journal order
	Run            *RunSummary
	Changed        IncomingStep // current displayed state, which may be from the runner
	WindowSequence int64
	WindowEvent    *WindowEvent
	Seq            int64 // sequence of Changed, for timestamp ties and paging
}

type IncomingSlack struct {
	Conversation, Workspace string
	Visibility              SlackVisibility
}

type IncomingSnapshot struct {
	Items   []IncomingItem // proposal order, including pending actions
	LastSeq int64
}

// Incoming snapshots committed action states under one lock, with the same expiry sweep
// as Pending. It does not read run files, inspect processes, or expose proposal/result bodies.
func (j *Journal) Incoming(at time.Time) (IncomingSnapshot, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.sweep(at); err != nil {
		return IncomingSnapshot{}, err
	}
	out := IncomingSnapshot{Items: make([]IncomingItem, 0, len(j.order)), LastSeq: j.lastSeq}
	for _, s := range j.order {
		item := IncomingItem{ID: s.ID, Type: s.Type, Steps: slices.Clone(s.incomingSteps),
			Changed: s.incomingSteps[len(s.incomingSteps)-1], Seq: s.incomingSeq, WindowSequence: s.WindowSequence}
		if run, ok := s.runSummary(); ok {
			item.Run, item.Changed, item.Seq = &run, IncomingStep{State: run.State, At: run.At}, run.seq
		} else {
			item.Agent = s.Agent
			if s.Type == Post && s.Slack != nil {
				item.Slack = &IncomingSlack{Conversation: s.Slack.Conversation, Workspace: s.Slack.WorkspaceLabel,
					Visibility: s.Slack.Visibility}
			}
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}
