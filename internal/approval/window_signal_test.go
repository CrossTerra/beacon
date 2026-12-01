package approval

import (
	"strings"
	"time"
)

func keyJournal(key string) string {
	_, tail, _ := strings.Cut(key, ":")
	id, _, _ := strings.Cut(tail, ":")
	return id
}

// Model the window-specific contract independently of the local journal and its dispatch.
func (s *fakeSignal) windowProblem(r Object) refusal {
	m := obj(r["metadata"])
	kind, key, person := text(r, "type"), text(r, "key"), text(m, "person")
	journal := keyJournal(key)
	at, _ := time.Parse(time.RFC3339Nano, text(r, "occurred_at"))
	bad := func(field string) refusal { return refusal{status: 400, code: "invalid", field: field} }
	conflict := func(reason string) refusal { return refusal{status: 409, code: "conflict", reason: reason} }
	read := func(kind, id string) Object {
		for _, b := range s.stored {
			p, _ := ParseObject(b)
			if p["type"] == kind && (p["key"] == id || obj(p["metadata"])["proposal"] == id) && obj(p["metadata"])["person"] == person {
				return p
			}
		}
		return nil
	}
	listed := func(id string) (Object, Object) {
		for _, b := range s.stored {
			p, _ := ParseObject(b)
			pm := obj(p["metadata"])
			if p["type"] != "app.window.opened" || pm["person"] != person {
				continue
			}
			list, _ := pm["approved"].([]any)
			for _, a := range list {
				if obj(a)["proposal"] == id {
					return p, obj(a)
				}
			}
		}
		return nil, nil
	}
	proposalID := text(m, "proposal")
	if kind == "app.window.opened" || kind == "app.window.ended" {
		if !ValidID(person, "act") || r["subject"] != "signal:actor:"+person {
			return bad("/subject")
		}
	}
	switch kind {
	case "app.window.opened":
		list, ok := m["approved"].([]any)
		sealed := obj(r["sealed"])
		secret := obj(sealed["metadata"])
		salt := text(secret, "salt")
		notAfter := text(m, "not_after")
		if len(r) != 7 || len(m) != 5 || m["scope"] != "all" || !ok || len(list) > 40 || len(sealed) != 3 || len(secret) != 1 || sealed["level"] != "owner+agents" || !replayNonce.matches(text(sealed, "replay_nonce")) || !pattern(`[0-9a-f]{32,128}`).matches(salt) {
			return bad("/metadata")
		}
		g := WindowGrant{WindowScope, notAfter}
		if timestamp(g.Expiry()) != notAfter || timestamp(at) != r["occurred_at"] {
			return bad("/occurred_at")
		}
		if !g.valid(at) {
			return conflict("expiry")
		}
		seen := map[string]bool{}
		for _, a := range list {
			item := obj(a)
			id := text(item, "proposal")
			if len(item) != 2 || !ValidID(id, "apr") || !pattern(`sha256:[0-9a-f]{64}`).matches(text(item, "approved_hash")) || seen[id] {
				return bad("/metadata/approved")
			}
			seen[id] = true
		}
		hash, _ := digest(Object{"approved": list, "journal": journal, "kind": "window", "not_after": notAfter, "person": person, "salt": salt, "scope": "all", "v": int64(1)})
		if m["statement_hash"] != hash {
			return bad("/metadata/statement_hash")
		}
		for id := range seen {
			p := read("app.action.proposed", id)
			pm := obj(p["metadata"])
			proposed, _ := time.Parse(time.RFC3339Nano, text(p, "occurred_at"))
			expires, _ := time.Parse(time.RFC3339Nano, text(pm, "expires_at"))
			if p == nil || keyJournal(text(p, "key")) != journal || at.Before(proposed) || !at.Before(expires) {
				return conflict("window_pending")
			}
			if o, _ := listed(id); o != nil {
				return conflict("window_pending")
			}
			for _, b := range s.stored {
				q, _ := ParseObject(b)
				if q["type"] != "app.action.proposed" && obj(q["metadata"])["proposal"] == id {
					return conflict("window_pending")
				}
			}
		}
	case "app.window.ended":
		window := text(m, "window")
		if len(r) != 6 || len(m) != 3 || !WindowEnd(text(m, "reason")).valid() || !pattern(`beacon:jrn_[0-9a-z]{26}:[1-9][0-9]*`).matches(window) {
			return bad("/metadata")
		}
		if read("app.window.opened", window) == nil {
			return conflict("window_not_found")
		}
	case "app.action.approved", "app.action.started":
		priorApproval := read("app.action.approved", proposalID)
		if opening, item := listed(proposalID); opening != nil && kind == "app.action.approved" && priorApproval == nil {
			openedAt, _ := time.Parse(time.RFC3339Nano, text(opening, "occurred_at"))
			if m["via"] == "window" || m["approved_hash"] != item["approved_hash"] || !at.Equal(openedAt) {
				return conflict("approval_binding")
			}
		}
		use := m
		if kind == "app.action.started" {
			if o, _ := listed(proposalID); o != nil && priorApproval == nil {
				return conflict("transition")
			}
			use = obj(priorApproval["metadata"])
		}
		if use["via"] == "window" {
			if kind == "app.action.approved" {
				edits, ok := m["edited"].([]any)
				if len(m) != 8 || !ok || len(edits) != 0 || len(obj(obj(r["sealed"])["metadata"])) != 5 || timestamp(at) != r["occurred_at"] {
					return bad("/metadata")
				}
			}
			opening := read("app.window.opened", text(use, "window"))
			if opening == nil {
				return conflict("window_not_found")
			}
			p := read("app.action.proposed", proposalID)
			opened, _ := time.Parse(time.RFC3339Nano, text(opening, "occurred_at"))
			proposed, _ := time.Parse(time.RFC3339Nano, text(p, "occurred_at"))
			expiry, _ := time.Parse(time.RFC3339Nano, text(obj(opening["metadata"]), "not_after"))
			oi, pi := -1, -1
			for i, k := range s.keys {
				if k == opening["key"] {
					oi = i
				}
				if k == p["key"] {
					pi = i
				}
			}
			if pi <= oi || proposed.Before(opened) || journal != keyJournal(text(opening, "key")) || journal != keyJournal(text(p, "key")) {
				return conflict("window_inactive")
			}
			for _, b := range s.stored[oi+1:] {
				q, _ := ParseObject(b)
				if q["type"] == "app.window.opened" || q["type"] == "app.window.ended" && obj(q["metadata"])["window"] == opening["key"] {
					return conflict("window_inactive")
				}
			}
			if at.Before(opened) || at.After(expiry) {
				return conflict("expiry")
			}
			run := text(obj(obj(p["metadata"])["proposer"]), "runner_id")
			if run != "" {
				for _, b := range s.stored {
					q, _ := ParseObject(b)
					qm := obj(q["metadata"])
					if q["type"] == "app.action.proposed" && qm["runner_id"] == run && obj(read("app.action.approved", text(qm, "proposal"))["metadata"])["via"] == "window" {
						return conflict("window_chain")
					}
				}
			}
		}
	default:
		if kind == "app.action.expired" {
			if o, _ := listed(proposalID); o != nil && read("app.action.approved", proposalID) == nil {
				p := read("app.action.proposed", proposalID)
				expires, _ := time.Parse(time.RFC3339Nano, text(obj(p["metadata"]), "expires_at"))
				if at.Before(expires) {
					return conflict("expiry")
				}
			}
		} else if strings.HasPrefix(kind, "app.action.") {
			if o, _ := listed(proposalID); o != nil && read("app.action.approved", proposalID) == nil {
				return conflict("transition")
			}
		}
	}
	return refusal{}
}
