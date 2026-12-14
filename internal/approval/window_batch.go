package approval

import (
	"bytes"
	"crypto/sha256"
	"time"
)

const maxWindowParts = 42 // Signal permits 40 approvals, plus opening and replacement end

type windowApproval struct {
	Proposal string `json:"proposal"`
	Hash     string `json:"approved_hash"`
}

type windowOpening struct {
	WindowGrant
	Salt     string           `json:"salt"`
	Approved []windowApproval `json:"approved"`
}

func (j *Journal) commitWindowBatch(parts []frame, at time.Time) error {
	for i := range parts {
		parts[i].WindowPart = true
	}
	j.stampBatch(parts, at)
	marker := frame{Kind: "window_commit", Seq: j.lastSeq + int64(len(parts))}
	return j.writeWindowBatch(parts, marker)
}

func (j *Journal) writeWindowBatch(parts []frame, marker frame) error {
	start, ok := j.validateWindowBatch(parts, marker)
	if !ok {
		return ErrStale
	}
	return j.commitBatch(parts, marker, func() bool { return j.applyWindowBatch(parts, start) })
}

// Both the writer and replay validate the exact transaction before applying any part.
// start is the index of the opening, after the optional replacement end.
func (j *Journal) validateWindowBatch(parts []frame, marker frame) (start int, ok bool) {
	if marker.Kind != "window_commit" || len(parts) == 0 || len(parts) > maxWindowParts || marker.Seq != j.lastSeq+int64(len(parts)) {
		return 0, false
	}
	for i, f := range parts {
		if !f.WindowPart || f.Seq != j.lastSeq+int64(i)+1 || f.At != parts[0].At || !replayNonce.matches(f.Nonce) || f.LimitBoot != "" || f.LimitUptime != 0 {
			return 0, false
		}
	}
	if j.window != nil {
		end := parts[0]
		if end.Kind != "window_ended" || end.ID != "" || end.Window != nil || end.WindowSeq != j.window.Sequence || end.Reason != string(WindowReplaced) || len(parts) < 2 {
			return 0, false
		}
		start = 1
	}
	opening := parts[start]
	w := opening.Window
	at := time.UnixMilli(opening.At)
	if opening.Kind != "window_opened" || opening.ID != "" || opening.WindowSeq != 0 || w == nil || !w.valid(at) ||
		!replayNonce.matches(w.Salt) || w.Approved == nil || len(w.Approved) != len(parts)-start-1 ||
		!j.passkeys.active() || len(opening.CredentialID) == 0 || len(opening.BatchChallenge) != sha256.Size {
		return 0, false
	}
	seen, checkouts := map[string]bool{}, map[string]bool{}
	for i, f := range parts[start+1:] {
		s := j.states[f.ID]
		if f.Kind != "approved" || f.Window != nil || f.WindowSeq != 0 || f.Runner != nil || !ValidID(f.ID, "apr") || s == nil || !s.Type.WindowEligible() || s.BeaconResume || s.LoopRun != "" || s.Loop != "" || s.Status != "pending" ||
			at.Before(time.UnixMilli(s.ProposedAt.UnixMilli())) || !at.Before(s.ExpiresAt) || seen[f.ID] ||
			f.Frozen == nil || f.Frozen.ID != f.ID || f.Frozen.Version != s.Version || !f.Frozen.MergeEvidence.valid(s.Type) ||
			!bytes.Equal(f.CredentialID, opening.CredentialID) || len(f.BatchChallenge) != 0 ||
			w.Approved[i] != (windowApproval{f.ID, f.Frozen.Hash}) {
			return 0, false
		}
		seen[f.ID] = true
		if s.Type == Run {
			id := text(f.Frozen.Destination, "checkout_id")
			if id == "" || checkouts[id] || f.Frozen.OriginalModel != "" || text(f.Frozen.Params, "model") != text(s.Params, "model") {
				return 0, false
			}
			checkouts[id] = true
		}
	}
	return start, true
}

func (j *Journal) foldWindowBatch(parts []frame, marker frame) bool {
	start, ok := j.validateWindowBatch(parts, marker)
	return ok && j.applyWindowBatch(parts, start)
}

func (j *Journal) applyWindowBatch(parts []frame, start int) bool {
	if start == 1 {
		end := parts[0]
		end.WindowPart = false
		if !j.fold(end) {
			return false
		}
	}
	opening := parts[start]
	j.window = &approvalWindow{OpenWindow: OpenWindow{WindowGrant: opening.Window.WindowGrant, Sequence: opening.Seq}, openedAt: time.UnixMilli(opening.At)}
	j.windowEvents = append(j.windowEvents, WindowEvent{Seq: opening.Seq, At: time.UnixMilli(opening.At)})
	opening.WindowPart = false
	j.frameIndex++
	j.lastSeq++
	// Signal requires a prior proposed record and a matching approved record for each entry.
	// Keep the full passkey-bound sheet local; hash and send only the deliverable entries.
	wire := *opening.Window
	wire.Approved = make([]windowApproval, 0, len(opening.Window.Approved))
	for _, a := range opening.Window.Approved {
		if p := j.states[a.Proposal]; p.queuesSignalRecord("proposed") && p.queuesSignalRecord("approved") {
			wire.Approved = append(wire.Approved, a)
		}
	}
	opening.Window = &wire
	j.queue = append(j.queue, &opening)
	for _, part := range parts[start+1:] {
		part.WindowPart = false
		if !j.fold(part) {
			return false
		}
	}
	j.frameIndex++ // commit marker
	return true
}

func (j *Journal) foldWindowEnd(e frame) bool {
	if j.window == nil || e.WindowSeq != j.window.Sequence || e.Seq != j.lastSeq+1 ||
		!replayNonce.matches(e.Nonce) || !WindowEnd(e.Reason).valid() {
		return false
	}
	j.clearWindows()
	j.window = nil
	j.windowEvents = append(j.windowEvents, WindowEvent{Seq: e.Seq, At: time.UnixMilli(e.At), End: WindowEnd(e.Reason)})
	j.lastSeq++
	j.queue = append(j.queue, &e)
	return true
}
