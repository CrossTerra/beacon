package approval

import (
	"bytes"
	"errors"
	"strings"
	"time"
)

type deliveryHead struct {
	bytes     []byte
	inFlight  bool
	ambiguous bool // Signal may have stored exactly these bytes
	stopped   string
	stoppedAt int64         // Unix milliseconds; zero in journals written before the time was recorded
	stop      *deliveryStop // nil in journals written before Beacon recorded how delivery stopped
}

// deliveryStop is what Beacon itself observed when it stopped the head: a server refusal by status class, or a
// local stop before sending. It is derived from the fixed stop reason and carries no server text.
type deliveryStop struct {
	By    string `json:"by"`              // StoppedByServer or StoppedLocally
	Class string `json:"class,omitempty"` // "4xx" for a server refusal
}

// How ordered delivery stopped, as BlockedDelivery reports it.
const (
	StoppedByServer = "server"
	StoppedLocally  = "local"
	StoppedUnknown  = "unknown"
)

// observedStop classifies a stop reason. A record Beacon could not build, or refused to send, never reached the
// network. A refusal is kept only by status class: a 404 or 405 can come from a proxy or routing in front of
// Signal, and a field refusal cannot be told apart from other rejections, so none proves the record unsupported.
func observedStop(reason string) *deliveryStop {
	kind, rest, _ := strings.Cut(reason, ":")
	switch kind {
	case "record":
		return &deliveryStop{By: StoppedLocally}
	case "conflict":
		return &deliveryStop{By: StoppedByServer, Class: "4xx"}
	case "refused":
		status, _, _ := strings.Cut(rest, ":")
		if len(status) != 3 || status[0] != '4' || strings.Trim(status, "0123456789") != "" {
			return nil
		}
		return &deliveryStop{By: StoppedByServer, Class: "4xx"}
	}
	return nil
}

func (s *deliveryStop) valid() bool {
	switch s.By {
	case StoppedLocally:
		return s.Class == ""
	case StoppedByServer:
		return s.Class == "4xx"
	}
	return false
}

type DeliveryStatus struct {
	Delivered int64
	Waiting   int64
	Stopped   string
}

func (j *Journal) DeliveryStatus() DeliveryStatus {
	j.mu.Lock()
	defer j.mu.Unlock()
	return DeliveryStatus{j.delivered, int64(len(j.queue)), j.delivery.stopped}
}

// BlockedDelivery describes a stopped head by its fixed record type and action type, how it stopped and when.
// It carries no record content, identifiers or refusal text. Since is zero and StoppedBy is StoppedUnknown when
// the journal did not record them.
type BlockedDelivery struct {
	Type        string
	Action      Action
	StoppedBy   string
	StatusClass string // "4xx" when the server, or something in front of it, refused it
	Since       time.Time
}

// RecordDeliveryGuidance is the fixed next step for a blocked delivery. A refusal alone never establishes that
// Signal lacks support for a record, so a Signal update is suggested only on independent evidence: a missing
// Signal capability that beacon doctor reports from the server's capability list.
func RecordDeliveryGuidance(stoppedBy string) string {
	const resume = "Run beacon act resume-delivery only once the cause is understood (see Blocked record delivery in the assistant setup guide)."
	switch stoppedBy {
	case StoppedByServer:
		return "Check the Signal origin, any proxy in front of it and the approval app's access first. " +
			"Update Signal only if beacon doctor reports a missing Signal capability. " + resume
	case StoppedLocally:
		return "Nothing reached Signal. Check the Signal pairing with beacon doctor. " + resume
	}
	return "How it stopped was not recorded. Find the cause first. " + resume
}

// BlockedDelivery reports whether ordered record delivery is stopped and waiting for an explicit resume.
func (j *Journal) BlockedDelivery() (BlockedDelivery, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.delivery.stopped == "" || len(j.queue) == 0 {
		return BlockedDelivery{}, false
	}
	e := j.queue[0]
	out := BlockedDelivery{Type: signalRecordType(e), StoppedBy: StoppedUnknown}
	if stop := j.delivery.stop; stop != nil {
		out.StoppedBy, out.StatusClass = stop.By, stop.Class
	}
	if s := j.states[e.ID]; s != nil {
		out.Action = s.Type
	}
	if at := j.delivery.stoppedAt; at > 0 {
		out.Since = time.UnixMilli(at).UTC()
	}
	return out, true
}

// signalRecordType is the record type record and windowRecord give this frame.
func signalRecordType(e *frame) string {
	switch {
	case e.Kind == "window_opened":
		return "app.window.opened"
	case e.Kind == "window_ended":
		return "app.window.ended"
	case e.Runner != nil:
		return "app.runner." + strings.TrimPrefix(e.Kind, "runner_")
	case e.Kind == "loop_step":
		return "app.loop.step"
	case e.Kind == "loop_ended":
		return "app.loop.ended"
	}
	return "app.action." + e.Kind
}

func (j *Journal) deliveryClock() time.Time {
	if j.windowNow != nil {
		return j.windowNow()
	}
	return time.Now()
}

// beginDelivery syncs both the bytes and the in-flight marker before the network is touched. If a process
// dies between the POST and committing its answer, replay cannot mistake the send for a definite refusal.
func (j *Journal) beginDelivery(who SignalIdentity) ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return nil, ErrJournalIO
	}
	if len(j.queue) == 0 || j.delivery.stopped != "" {
		return nil, nil
	}
	e := j.queue[0]
	attempt := frame{Kind: "sending", Seq: e.Seq}
	if j.delivery.bytes == nil {
		b, err := record(j.id, e, j.states[e.ID], who)
		if err != nil {
			reason := "record:unreadable"
			var field Invalid
			if errors.As(err, &field) {
				reason = "record:" + string(field)
			}
			return nil, j.commit(frame{Kind: "stop", Seq: e.Seq, Reason: reason, At: j.deliveryClock().UnixMilli(), Stop: observedStop(reason)})
		}
		attempt.Bytes = b
	}
	if err := j.commit(attempt); err != nil {
		return nil, err
	}
	return bytes.Clone(j.delivery.bytes), nil
}

func (j *Journal) endDelivery(kind, reason string, ambiguous bool) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.queue) == 0 || !j.delivery.inFlight {
		return ErrTransition
	}
	e := frame{Kind: kind, Seq: j.queue[0].Seq, Reason: reason, Ambiguous: ambiguous}
	if kind == "stop" {
		e.At, e.Stop = j.deliveryClock().UnixMilli(), observedStop(reason)
	}
	return j.commit(e)
}

// ResumeDelivery retries the stopped head. Definite refusals can be rebuilt for corrected Signal settings;
// a record that could have been stored keeps its original exact bytes and key.
func (j *Journal) ResumeDelivery() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.healthy() {
		return ErrJournalIO
	}
	if j.delivery.stopped == "" {
		return nil
	}
	return j.commit(frame{Kind: "resume", Seq: j.queue[0].Seq})
}

func (j *Journal) foldDelivery(e frame) bool {
	if len(j.queue) == 0 || e.Seq != j.queue[0].Seq {
		return false
	}
	h := &j.delivery
	switch e.Kind {
	case "sending":
		if h.stopped != "" || (len(e.Bytes) > 0) == (len(h.bytes) > 0) || len(e.Bytes) > maxRecord {
			return false
		}
		if len(e.Bytes) > 0 {
			h.bytes = e.Bytes
		}
		h.ambiguous = h.ambiguous || h.inFlight
		h.inFlight = true
	case "ack":
		if !h.inFlight || !ValidID(e.Reason, "evt") {
			return false
		}
		j.queue[0] = nil
		j.queue = j.queue[1:]
		j.delivered++
		*h = deliveryHead{}
	case "retry":
		if !h.inFlight {
			return false
		}
		h.inFlight, h.ambiguous = false, h.ambiguous || e.Ambiguous
	case "stop":
		if e.Reason == "" || h.stopped != "" {
			return false
		}
		if e.Stop != nil && !e.Stop.valid() {
			return false
		}
		h.inFlight, h.stopped, h.stoppedAt, h.stop = false, e.Reason, max(e.At, 0), e.Stop
		h.ambiguous = h.ambiguous || e.Ambiguous
	case "resume":
		if h.stopped == "" {
			return false
		}
		h.stopped, h.stoppedAt, h.stop = "", 0, nil
		if !h.ambiguous {
			h.bytes = nil
		}
	default:
		return false
	}
	return true
}
