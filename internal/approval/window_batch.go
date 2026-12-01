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
	marker := frame{Kind: "window_commit", Seq: j.lastSeq + int64(len(parts))}
	return j.commitBatch(parts, marker, at, func() bool { return j.foldWindowBatch(parts, marker) })
}

// Only a complete opening, with exactly its listed approvals in order, can become visible.
func (j *Journal) foldWindowBatch(parts []frame, marker frame) bool {
	if len(parts) == 0 || len(parts) > maxWindowParts || marker.Seq != j.lastSeq+int64(len(parts)) {
		return false
	}
	for i, f := range parts {
		if !f.WindowPart || f.Seq != j.lastSeq+int64(i)+1 || f.At != parts[0].At || !replayNonce.matches(f.Nonce) {
			return false
		}
	}
	start := 0
	if j.window != nil {
		end := parts[0]
		if end.Kind != "window_ended" || end.ID != "" || end.Window != nil || end.WindowSeq != j.window.Sequence || end.Reason != string(WindowReplaced) || len(parts) < 2 {
			return false
		}
		start = 1
	}
	opening := parts[start]
	w := opening.Window
	at := time.UnixMilli(opening.At)
	if opening.Kind != "window_opened" || opening.ID != "" || opening.WindowSeq != 0 || w == nil || !w.valid(at) ||
		!replayNonce.matches(w.Salt) || w.Approved == nil || len(w.Approved) != len(parts)-start-1 ||
		!j.passkeys.active() || len(opening.CredentialID) == 0 || len(opening.BatchChallenge) != sha256.Size {
		return false
	}
	seen, checkouts := map[string]bool{}, map[string]bool{}
	for i, f := range parts[start+1:] {
		s := j.states[f.ID]
		if f.Kind != "approved" || f.Window != nil || f.WindowSeq != 0 || s == nil || s.Status != "pending" ||
			at.Before(time.UnixMilli(s.ProposedAt.UnixMilli())) || !at.Before(s.ExpiresAt) || seen[f.ID] ||
			f.Frozen == nil || f.Frozen.ID != f.ID || f.Frozen.Version != s.Version || !f.Frozen.MergeEvidence.valid(s.Type) ||
			!bytes.Equal(f.CredentialID, opening.CredentialID) || len(f.BatchChallenge) != 0 ||
			w.Approved[i] != (windowApproval{f.ID, f.Frozen.Hash}) {
			return false
		}
		seen[f.ID] = true
		if s.Type == Run {
			id := text(f.Frozen.Destination, "checkout_id")
			if id == "" || checkouts[id] || f.Frozen.OriginalModel != "" || text(f.Frozen.Params, "model") != text(s.Params, "model") {
				return false
			}
			checkouts[id] = true
		}
	}
	if start == 1 {
		end := parts[0]
		end.WindowPart = false
		if !j.fold(end) {
			return false
		}
	}
	j.window = &approvalWindow{OpenWindow: OpenWindow{w.WindowGrant, opening.Seq}}
	opening.WindowPart = false
	j.frameIndex++
	j.lastSeq++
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
	j.lastSeq++
	j.queue = append(j.queue, &e)
	return true
}
