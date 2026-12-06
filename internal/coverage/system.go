package coverage

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/logs"
	"github.com/CrossTerra/beacon/internal/outbox"
)

type sourceHealth struct {
	OK      int `json:"ok"`
	Limited int `json:"limited"`
	Failing int `json:"failing"`
	Unknown int `json:"unknown"`
}

func summarizeHealth(names []string, rec Record, now time.Time) (h sourceHealth) {
	for _, name := range names {
		s := rec.Sources[name]
		switch {
		case s == nil:
			h.Unknown++
		case s.Status(now) == StatusFailing:
			h.Failing++
		case s.LastSuccess == nil || s.LastSuccess.After(now):
			h.Unknown++
		case s.Status(now) == StatusLimited:
			h.Limited++
		default:
			h.OK++
		}
	}
	return h
}

type systemFields struct {
	buildinfo.Build
	// The collector has no peer build observation. Do not borrow the MCP
	// session's view of the server or assert that no capabilities are missing.
	SignalCommit *string      `json:"signal_commit"`
	Sources      sourceHealth `json:"sources"`
	CheckedAt    string       `json:"checked_at"`
}

type systemBody struct {
	Subject    string `json:"subject"`
	Type       string `json:"type"`
	Key        string `json:"key"`
	OccurredAt string `json:"occurred_at"`
	State      struct {
		Fields     systemFields `json:"fields"`
		ObservedAt string       `json:"observed_at"`
		Version    string       `json:"version"`
	} `json:"state"`
}

// ReportStatus is called under the collector's send lock and lease, like Report.
// The outbox, not process memory or a server read, supplies spacing and deduplication.
func (r *Reporter) ReportStatus(ctx context.Context, names []string, rec Record, until time.Time) error {
	now := r.Now()
	if ctx.Err() != nil || !now.Before(until) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, until.Sub(now))
	defer cancel()
	subject := "beacon:status:" + strings.TrimPrefix(r.Person, "@")
	fields := systemFields{Build: buildinfo.Current(), Sources: summarizeHealth(names, rec, now)}
	entries := r.Outbox.Entries()
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.Kind != outbox.SystemStatus || e.Subject != subject {
			continue
		}
		if e.State == outbox.Pending {
			// Drain the stored bytes first. Reconsider current facts on the next pass.
			return r.sendStatus(ctx, e.Key, e.Body)
		}
		if now.Sub(e.AppendedAt) < MinSpacing {
			return nil
		}
		var prev systemBody
		if json.Unmarshal(e.Body, &prev) == nil {
			local := prev.State.Fields
			if local.Build == fields.Build && local.SignalCommit == nil && local.Sources == fields.Sources {
				return nil
			}
		}
		break
	}
	fields.CheckedAt = now.UTC().Format(time.RFC3339Nano)
	frozen, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	b := systemBody{Subject: subject, Type: "beacon.status", Key: fmt.Sprintf("%s:%x", subject, sha256.Sum256(frozen)), OccurredAt: now.UTC().Format(millis)}
	b.State.Fields, b.State.ObservedAt, b.State.Version = fields, b.OccurredAt, strconv.FormatInt(now.UnixMilli(), 10)
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	if _, exists := r.Outbox.Get(b.Key); exists {
		return nil
	}
	if err := r.Outbox.Append(outbox.SystemStatus, b.Key, subject, "", data); err != nil {
		return err
	}
	return r.sendStatus(ctx, b.Key, data)
}

func (r *Reporter) sendStatus(ctx context.Context, key string, data []byte) error {
	res, err := r.Writer.Write(ctx, data)
	if err != nil {
		r.Log.Log(logs.StatusReport, logs.Outcome("pending"))
		return nil // stays pending, as with coverage
	}
	if err := r.mark(key, res); err != nil {
		return err
	}
	r.Log.Log(logs.StatusReport, logs.Outcome(string(res.Outcome)), logs.Status(res.Status), logs.Code(res.Code))
	return nil
}
