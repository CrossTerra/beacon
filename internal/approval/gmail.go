package approval

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	GmailOrigin                = "https://gmail.googleapis.com"
	DefaultGmailSendsPerHour   = 10
	MaxGmailSendsPerHour       = 30
	GmailRestartBeforeDispatch = "restart_before_dispatch"
)

var (
	gmailID     = pattern(`[0-9a-f]{1,32}`)
	gmailNative = pattern(`gmail:message:[0-9a-f]{1,32}`)
	// Dot-atom ASCII addr-spec only, not a display name, literal, or comment.
	gmailAddress = pattern("[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+")
)

func ValidGmailID(s string) bool { return gmailID.matches(s) }

func ValidGmailAddress(s string) bool {
	return validGmailAddress(s, false)
}

func validGmailAddress(s string, replay bool) bool {
	local, _, _ := strings.Cut(s, "@")
	// RFC 2047 encoded words are not addr-specs. Some clients render them as a
	// different mailbox. Keep the earlier syntax only for validating old frames.
	return len(s) <= 254 && len(local) <= 64 && gmailAddress.matches(s) && (replay || !strings.Contains(local, "=?"))
}

func ValidGmailSubject(s string) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= 250 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func checkGmailParams(o Object, replay bool) error {
	if o == nil {
		return Invalid("/params")
	}
	for k := range o {
		switch k {
		case "html", "html_body", "body_html":
			return Refusal{Code: "html_not_supported"}
		}
	}
	for _, k := range []string{"subject", "body"} {
		if s, ok := o[k].(string); ok && utf8.RuneCountInString(s) > paramsSchemas[GmailSend][k].max {
			return Refusal{Code: "too_long"}
		}
	}
	count := 0
	for _, k := range []string{"to", "cc", "bcc"} {
		list, _ := o[k].([]any)
		count += len(list)
	}
	if count > 20 {
		return Refusal{Code: "recipient_limit"}
	}
	if err := validate(o, "/params", paramsSchemas[GmailSend]); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, k := range []string{"to", "cc", "bcc"} {
		list, _ := o[k].([]any)
		for _, v := range list {
			s := v.(string) // checked by the array field
			if !validGmailAddress(s, replay) || seen[strings.ToLower(s)] {
				return Invalid("/params/" + k)
			}
			seen[strings.ToLower(s)] = true
		}
	}
	_, hasSubject := o["subject"]
	_, hasParent := o["in_reply_to"]
	reply := o["thread_id"] != nil
	if hasSubject == reply || hasSubject && !ValidGmailSubject(text(o, "subject")) {
		return Invalid("/params/subject")
	}
	if !reply && hasParent {
		return Invalid("/params/in_reply_to")
	}
	if strings.ContainsRune(text(o, "body"), 0) {
		return Invalid("/params/body")
	}
	return nil
}

// GmailPlacement pins mailbox and opaque IDs only. Context headers aren't journal fields.
type GmailPlacement struct {
	Account string `json:"account"`
	Latest  string `json:"latest,omitempty"`
	Parent  string `json:"parent,omitempty"`
	Owner   bool   `json:"owner,omitempty"`
}

func (p *GmailPlacement) valid(r Request, replay bool) bool {
	if p == nil || r.Type != GmailSend || !validGmailAddress(p.Account, replay) || checkGmailParams(r.Params, replay) != nil {
		return false
	}
	if text(r.Params, "thread_id") == "" {
		return p.Latest == "" && p.Parent == ""
	}
	parent := text(r.Params, "in_reply_to")
	if parent == "" {
		parent = p.Latest
	}
	return ValidGmailID(p.Latest) && ValidGmailID(p.Parent) && p.Parent == parent
}

func (p GmailPlacement) Destination(params Object) Object {
	d := Object{}
	if p.Latest != "" {
		d["thread_id"], d["latest"], d["in_reply_to"] = params["thread_id"], p.Latest, p.Parent
	}
	return d
}

type GmailRecipient struct {
	Kind, Address                string
	Outside, New, ReplyToDiffers bool
}

type GmailReview struct {
	Recipients                               []GmailRecipient
	Subject, Body, ThreadSubject, LastSender string
	ParentReplyTo, ParentSender              string // only shown when the selected parent's Reply-To differs
	LastAt                                   time.Time
}

// GmailDispatch is local-only evidence, committed before the first send can be attempted.
type GmailDispatch struct {
	HistoryID string `json:"history_id"`
	MessageID string `json:"message_id"`
}

var beaconMessageID = pattern(`<beacon\.[0-9a-f]{32}@beacon\.invalid>`)

func ValidGmailHistoryID(s string) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n != 0 && strconv.FormatUint(n, 10) == s
}

func (j *Journal) AddGmail(r Request, peer PeerLabel, at time.Time, placement GmailPlacement) (Proposal, error) {
	if peer.RunID != "" || !placement.valid(r, false) {
		return Proposal{}, Invalid("/gmail_placement")
	}
	return j.addRequest(r, peer, at, nil, nil, &placement, nil)
}

// ReserveGmailSend charges one verified individual assertion attempt, even if the
// vault can't open or the final check refuses. No rollback can create extra capacity.
func (j *Journal) ReserveGmailSend(f Frozen, at time.Time, limit int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() || limit < 1 || limit > MaxGmailSendsPerHour {
		return ErrTransition
	}
	if err := j.require(f.ID, "pending", at); err != nil {
		return err
	}
	s := j.states[f.ID]
	if s.Type != GmailSend || s.Version != f.Version {
		return ErrTransition
	}
	count := 0
	for _, ms := range j.gmailReservations {
		if at.UnixMilli()-ms < time.Hour.Milliseconds() {
			count++
		}
	}
	if count >= limit {
		return Refusal{Code: "rate_limited"}
	}
	return j.commit(frame{Kind: "gmail_reserved", ID: f.ID, At: at.UnixMilli()})
}

// ClaimGmailDispatch is the Gmail one-shot barrier. Recovery can read the marker but cannot claim it.
func (j *Journal) ClaimGmailDispatch(id, historyID, messageID string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if !j.dispatchable(s) || s.Type != GmailSend || !ValidGmailHistoryID(historyID) || !beaconMessageID.matches(messageID) {
		return ErrTransition
	}
	return j.commit(frame{Kind: "gmail_dispatch", ID: id, At: at.UnixMilli(), GmailDispatch: &GmailDispatch{historyID, messageID}})
}

func (j *Journal) foldGmail(e frame, s *proposalState) bool {
	if e.Seq != 0 || e.Nonce != "" || s == nil || s.Type != GmailSend {
		return false
	}
	switch e.Kind {
	case "gmail_reserved":
		if s.Status != "pending" || e.GmailDispatch != nil {
			return false
		}
		j.gmailReservations = append(j.gmailReservations, e.At)
		slices.Sort(j.gmailReservations)
		if n := len(j.gmailReservations); n > MaxGmailSendsPerHour {
			j.gmailReservations = j.gmailReservations[n-MaxGmailSendsPerHour:]
		}
		s.gmailReserved = true
	case "gmail_dispatch":
		if s.Status != "started" || !s.asserted || s.dispatched || e.GmailDispatch == nil || !ValidGmailHistoryID(e.GmailDispatch.HistoryID) || !beaconMessageID.matches(e.GmailDispatch.MessageID) {
			return false
		}
		s.GmailDispatch = *e.GmailDispatch
		s.GmailDispatchAt = time.UnixMilli(e.At)
		s.dispatched = true
	default:
		return false
	}
	return true
}

func gmailResultAllowed(s *proposalState, r Result) bool {
	if r.ConfirmedBy == "pre_dispatch" {
		return s.Status == "started" && !s.dispatched && r.Error != ""
	}
	return s.GmailDispatch.HistoryID != "" && (r.ConfirmedBy == "reply" || r.ConfirmedBy == "read_back" && r.Error == "")
}

func cloneParams(o Object) Object {
	p := maps.Clone(o)
	for k, v := range p {
		if o, ok := v.(Object); ok {
			p[k] = cloneParams(o)
		}
		if a, ok := v.([]any); ok {
			copy := slices.Clone(a)
			for i, v := range copy {
				if entry, ok := v.(Object); ok {
					copy[i] = cloneParams(entry)
				}
			}
			p[k] = copy
		}
	}
	return p
}
