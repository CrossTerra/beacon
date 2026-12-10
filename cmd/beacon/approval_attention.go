package main

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/localstate"
)

func projectApprovalWindow(raw any) approval.Object {
	v, _ := raw.(approval.Object)
	switch v["open"] {
	case false:
		return approval.Object{"open": false}
	case true:
		if end, ok := v["not_after"].(string); ok && !(approval.WindowGrant{NotAfter: end}).Expiry().IsZero() {
			return approval.Object{"open": true, "not_after": end}
		}
	}
	return nil
}

var recordTypePattern = regexp.MustCompile(`^app\.(action|runner|window)\.[a-z_]{1,32}$`)

// projectRecordDelivery keeps only the fixed record type, action type, how delivery stopped and when. The
// stop time is null when the journal did not record it.
func projectRecordDelivery(raw any) approval.Object {
	v, _ := raw.(approval.Object)
	switch v["blocked"] {
	case false:
		if len(v) == 1 {
			return approval.Object{"blocked": false}
		}
	case true:
		kind, _ := v["type"].(string)
		by, _ := v["stopped_by"].(string)
		if approval.CheckKeys(v, "", "blocked", "type", "action", "stopped_by", "status_class", "incompatible", "since") != nil ||
			!recordTypePattern.MatchString(kind) {
			return nil
		}
		out := approval.Object{"blocked": true, "type": kind, "stopped_by": by, "since": nil}
		if raw, present := v["action"]; present {
			action, _ := raw.(string)
			if approval.Action(action).ParamsSchema() == nil {
				return nil
			}
			out["action"] = action
		}
		class, hasClass := v["status_class"]
		incompatible, hasIncompatible := v["incompatible"]
		switch {
		case by == approval.StoppedByServer && class == "4xx" && (!hasIncompatible || incompatible == true):
			out["status_class"] = class
			if hasIncompatible {
				out["incompatible"] = true
			}
		case (by == approval.StoppedLocally || by == approval.StoppedUnknown) && !hasClass && !hasIncompatible:
		default:
			return nil
		}
		switch since := v["since"].(type) {
		case nil:
		case string:
			if _, err := time.Parse(time.RFC3339, since); err != nil {
				return nil
			}
			out["since"] = since
		default:
			return nil
		}
		return out
	}
	return nil
}

// takeRecordDelivery moves the delivery state out of an attention read, or reports it unavailable.
func takeRecordDelivery(attention approval.Object) approval.Object {
	delivery, _ := attention["record_delivery"].(approval.Object)
	delete(attention, "record_delivery")
	if delivery == nil {
		return sessionUnavailable()
	}
	return delivery
}

// The running socket rechecks personal scope on this very connection. Reads
// never open a vault or infer state from the presence of files on disk.
func readApprovalAttention(ctx context.Context, dir string, includeRows bool) approval.Object {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	wire, err := actsocket.Call(ctx, dir, approval.Object{"op": "approval-attention"}, 0)
	if err != nil {
		return nil
	}
	reply, err := approval.ParseObject(wire)
	window := projectApprovalWindow(reply["approval_window"])
	count, ok := reply["waiting_on_passkey"].(int64)
	if err != nil || window == nil || !ok || count < 0 {
		return nil
	}
	out := approval.Object{"approval_window": window, "waiting_on_passkey": count}
	if raw, present := reply["record_delivery"]; present {
		// An older service omits the field; a malformed one is not evidence either way.
		delivery := projectRecordDelivery(raw)
		if delivery == nil {
			return nil
		}
		out["record_delivery"] = delivery
	}
	if count > 0 {
		age, ok := reply["oldest_age_seconds"].(int64)
		if !ok || age < 0 {
			return nil
		}
		out["oldest_age_seconds"] = age
	}
	if !includeRows {
		return out
	}
	origin, err := localstate.Load(dir)
	rows, ok := reply["pending_proposals"].([]any)
	if err != nil || !ok {
		return nil
	}
	pending := make([]approval.Object, 0, len(rows))
	var observed int64
	for _, raw := range rows {
		row, _ := raw.(approval.Object)
		id, _ := row["proposal_id"].(string)
		state := row["status"]
		if (state != "pending" && state != "needs_reapproval") || !validRulesLink(origin, id, row["review_url"]) {
			return nil
		}
		p := approval.Object{"proposal_id": id, "status": state, "review_url": row["review_url"]}
		if row["waiting_on"] == "passkey" {
			p["waiting_on"] = "passkey"
			observed++
		}
		pending = append(pending, p)
	}
	if observed != count {
		return nil
	}
	out["pending_proposals"] = pending
	return out
}

func (a *app) printApprovalAttention(ctx context.Context, dir string) bool {
	s := readApprovalAttention(ctx, dir, true)
	if s == nil {
		return false
	}
	window := s["approval_window"].(approval.Object)
	if window["open"] == true {
		fmt.Fprintf(a.stdout, "Approve-all window: open until %s\n", window["not_after"])
	} else {
		fmt.Fprintln(a.stdout, "Approve-all window: closed")
	}
	fmt.Fprintf(a.stdout, "Proposals waiting on your passkey: %d\n", s["waiting_on_passkey"])
	for _, p := range s["pending_proposals"].([]approval.Object) {
		if p["waiting_on"] == "passkey" {
			fmt.Fprintf(a.stdout, "  %s  waiting_on: passkey  %s\n", p["proposal_id"], p["review_url"])
		} else {
			fmt.Fprintf(a.stdout, "  %s  %s  %s\n", p["proposal_id"], p["status"], p["review_url"])
		}
	}
	fmt.Fprint(a.stdout, formatRecordDelivery(s["record_delivery"]))
	return true
}

func formatRecordDelivery(raw any) string {
	delivery, _ := raw.(approval.Object)
	switch delivery["blocked"] {
	case false:
		return "Record delivery: not blocked\n"
	case true:
	default:
		return "Record delivery: unknown\n"
	}
	at := fmt.Sprint(delivery["type"])
	if action, ok := delivery["action"].(string); ok {
		at += " (" + action + ")"
	}
	since := "an unknown time"
	if s, ok := delivery["since"].(string); ok {
		since = s
	}
	incompatible := delivery["incompatible"] == true
	return fmt.Sprintf("Record delivery: blocked at record type %s since %s; %s\n"+
		"  Later records wait in order. %s\n", at, since, describeRecordStop(delivery), approval.RecordDeliveryGuidance(incompatible))
}

// describeRecordStop says how delivery stopped, from the fixed fields only.
func describeRecordStop(delivery approval.Object) string {
	switch delivery["stopped_by"] {
	case approval.StoppedByServer:
		if delivery["incompatible"] == true {
			return fmt.Sprintf("Signal refused it (HTTP %s) as unsupported", delivery["status_class"])
		}
		return fmt.Sprintf("Signal refused it (HTTP %s)", delivery["status_class"])
	case approval.StoppedLocally:
		return "Beacon stopped it before sending"
	}
	return "how it stopped is unknown"
}
