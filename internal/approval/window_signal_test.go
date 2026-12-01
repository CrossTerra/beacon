package approval

import (
	"maps"
	"slices"
	"time"
)

// Model the Signal checks for records Beacon emits in this slice: openings and ends, not uses.
func (s *fakeSignal) windowProblem(r Object) refusal {
	m := obj(r["metadata"])
	a := Action(text(m, "action"))
	bad := func(field string) refusal { return refusal{status: 400, code: "invalid", field: field} }
	conflict := func(reason string) refusal { return refusal{status: 409, code: "conflict", reason: reason} }
	read := func(kind, id string) Object {
		for _, b := range s.stored {
			prior, _ := ParseObject(b)
			pm := obj(prior["metadata"])
			if prior["type"] == kind && pm["proposal"] == id && pm["person"] == m["person"] &&
				(kind != "app.action.approved" || pm["opens_window"] != nil) {
				return prior
			}
		}
		return nil
	}
	if v, exists := m["opens_window"]; exists {
		if !a.SupportsWindow() || r["type"] != "app.action.approved" || len(r) != 7 || len(m) != 7 {
			return bad("/metadata")
		}
		o := obj(v)
		if len(o) != 3 || o["scope"] != WindowScope {
			return bad("/metadata/opens_window")
		}
		wire := text(o, "not_after")
		g := WindowGrant{a, WindowScope, wire}
		at, err := time.Parse(time.RFC3339Nano, text(r, "occurred_at"))
		if err != nil || timestamp(at) != r["occurred_at"] {
			return bad("/occurred_at")
		}
		if g.Expiry().IsZero() || timestamp(g.Expiry()) != wire {
			return bad("/metadata/opens_window/not_after")
		}
		id := text(m, "proposal")
		sealed := obj(obj(r["sealed"])["metadata"])
		for k := range sealed {
			if !slices.Contains([]string{"params", "salt", "account", "destination", "origin", "original_model"}, k) {
				return bad("/sealed/metadata")
			}
		}
		edits, ok := m["edited"].([]any)
		original, hasOriginal := sealed["original_model"]
		if !ok || !(len(edits) == 0 || a == Run && len(edits) == 1 && edits[0] == "model") ||
			len(sealed) != 5 && !(a == Run && len(sealed) == 6 && text(sealed, "original_model") != "") {
			return bad("/sealed/metadata")
		}
		if hasOriginal != (len(edits) == 1) {
			return bad("/sealed/metadata/original_model")
		}
		hash, _ := digest(g.statement(id, text(sealed, "salt")))
		if o["statement_hash"] != hash {
			return bad("/metadata/opens_window/statement_hash")
		}
		p := read("app.action.proposed", id)
		if p == nil || p["subject"] != r["subject"] || obj(p["metadata"])["action"] != m["action"] {
			return conflict("proposal_not_found")
		}
		for _, b := range s.stored {
			prior, _ := ParseObject(b)
			if prior["type"] != "app.action.proposed" && obj(prior["metadata"])["proposal"] == id {
				return conflict("transition")
			}
		}
		proposedAt, _ := time.Parse(time.RFC3339Nano, text(p, "occurred_at"))
		expiresAt, _ := time.Parse(time.RFC3339Nano, text(obj(p["metadata"]), "expires_at"))
		if !g.valid(a, at) || at.Before(proposedAt) || !at.Before(expiresAt) {
			return conflict("expiry")
		}
		params := obj(sealed["params"])
		if hasOriginal {
			params = maps.Clone(params)
			params["model"] = original
		}
		originalHash, _ := digest(Object{"type": string(a), "params": params, "salt": sealed["salt"]})
		if originalHash != obj(p["metadata"])["params_hash"] {
			return conflict("approval_binding")
		}
	} else if r["type"] == "app.window.ended" {
		if !a.SupportsWindow() || len(r) != 6 || len(m) != 4 || !ValidID(text(m, "window"), "apr") ||
			!WindowEnd(text(m, "reason")).valid() {
			return bad("/metadata")
		}
		if _, exists := r["sealed"]; exists {
			return bad("")
		}
		if _, err := time.Parse(time.RFC3339Nano, text(r, "occurred_at")); err != nil {
			return bad("/occurred_at")
		}
		opening := read("app.action.approved", text(m, "window"))
		if opening == nil {
			return conflict("window_not_found")
		}
		if opening["subject"] != r["subject"] || obj(opening["metadata"])["action"] != m["action"] {
			return conflict("window_mismatch")
		}
	}
	return refusal{}
}
