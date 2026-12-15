package approval

import (
	"encoding/hex"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	HubSpotOrigin               = "https://api.hubapi.com"
	HubSpotPlaceholderPattern   = `^\[[^\]\r\n]{1,200}\]$`
	DefaultHubSpotDraftsPerHour = 10
	MaxHubSpotDraftsPerHour     = 30
	HubSpotPartial              = "partial"
	HubSpotDraftCreated         = "Draft created in HubSpot. Nothing was sent."
	HubSpotDraftIncomplete      = "The HubSpot draft exists, but the requested edits were not confirmed. Check it in HubSpot."
)

var (
	hubSpotPlaceholder = regexp.MustCompile(HubSpotPlaceholderPattern)
	hubSpotEmailID     = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	hubSpotUIDomain    = regexp.MustCompile(`^app(?:-[a-z]{2}[0-9]{1,3})?\.hubspot\.com$`)
)

type HubSpotReplacement struct{ Find, Text string }

type HubSpotDraftParams struct {
	TemplateID, Name, Subject string
	Replacements              []HubSpotReplacement
}

func DecodeHubSpotDraft(o Object) (HubSpotDraftParams, error) {
	base := maps.Clone(o)
	delete(base, "replacements")
	if err := validate(base, "/params", paramsSchemas[HubSpotDraft]); err != nil {
		return HubSpotDraftParams{}, err
	}
	d := HubSpotDraftParams{TemplateID: strconv.FormatInt(o["template_id"].(int64), 10), Name: text(o, "name"), Subject: text(o, "subject")}
	for _, k := range []string{"name", "subject"} {
		if strings.ContainsFunc(text(o, k), unicode.IsControl) {
			return d, Invalid("/params/" + k)
		}
	}
	rows, ok := o["replacements"].([]any)
	if !ok || len(rows) > 10 {
		return d, Invalid("/params/replacements")
	}
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		r, ok := row.(Object)
		find := text(r, "find")
		if !ok || len(r) != 2 || !hubSpotPlaceholder.MatchString(find) || seen[find] || !(field{max: 2000}).matches(r["text"]) {
			return d, Invalid("/params/replacements")
		}
		seen[find] = true
		d.Replacements = append(d.Replacements, HubSpotReplacement{Find: find, Text: text(r, "text")})
	}
	return d, nil
}

func (d HubSpotDraftParams) CloneName(id string) string {
	return d.Name + " · " + id[len(id)-12:]
}

func ValidHubSpotEmailID(id string) bool      { return hubSpotEmailID.MatchString(id) }
func ValidHubSpotUIDomain(domain string) bool { return hubSpotUIDomain.MatchString(domain) }

func HubSpotDraftURL(domain string, portal int64, id string) string {
	if !ValidHubSpotUIDomain(domain) || !positive.matches(portal) || !ValidHubSpotEmailID(id) {
		return ""
	}
	return "https://" + domain + "/email/" + strconv.FormatInt(portal, 10) + "/edit/" + id + "/content"
}

func HubSpotDraftID(native string) string {
	id, ok := strings.CutPrefix(native, "hubspot:email:")
	if ok && ValidHubSpotEmailID(id) {
		return id
	}
	return ""
}

type HubSpotPlacement struct {
	Account   string `json:"account"`
	Portal    int64  `json:"portal"`
	UpdatedAt string `json:"updated_at"`
	UIDomain  string `json:"ui_domain"`
}

func (p *HubSpotPlacement) valid(r Request) bool {
	if p == nil || r.Type != HubSpotDraft || !r.ApprovalRequired || !ValidGmailAddress(p.Account) || p.Account != strings.ToLower(p.Account) ||
		!positive.matches(p.Portal) || !ValidHubSpotUIDomain(p.UIDomain) || r.Type.CheckParams(r.Params) != nil {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, p.UpdatedAt)
	return err == nil && !t.IsZero() && t.UTC().Format(time.RFC3339Nano) == p.UpdatedAt
}

func (p HubSpotPlacement) Destination(params Object) Object {
	return Object{"portal": p.Portal, "template_id": params["template_id"], "updated_at": p.UpdatedAt}
}

type HubSpotReview struct {
	TemplateName, CloneName, Subject string
	Replacements                     []HubSpotReplacement
	Leftover                         []string
}

func (j *Journal) AddHubSpotDraft(r Request, peer PeerLabel, at time.Time, placement HubSpotPlacement) (Proposal, error) {
	r.ApprovalRequired = true
	if peer.RunID != "" || !placement.valid(r) {
		return Proposal{}, Invalid("/hubspot_placement")
	}
	return j.addRequest(r, peer, at, nil, nil, nil, &placement)
}

func (j *Journal) ReserveHubSpotDraft(f Frozen, at time.Time, limit int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.isStopping() || limit < 1 || limit > MaxHubSpotDraftsPerHour {
		return ErrTransition
	}
	if err := j.require(f.ID, "pending", at); err != nil {
		return err
	}
	s := j.states[f.ID]
	if s.Type != HubSpotDraft || s.Version != f.Version {
		return ErrTransition
	}
	count := 0
	for _, ms := range j.hubSpotReservations {
		if at.UnixMilli()-ms < time.Hour.Milliseconds() {
			count++
		}
	}
	if count >= limit {
		return Refusal{Code: "rate_limited"}
	}
	return j.commit(frame{Kind: "hubspot_reserved", ID: f.ID, At: at.UnixMilli()})
}

type HubSpotPatch struct {
	ID          string `json:"id"`
	ContentHash string `json:"content_hash"`
}

func (p *HubSpotPatch) valid(s *proposalState) bool {
	if p == nil || !ValidHubSpotEmailID(p.ID) || p.ID == strconv.FormatInt(s.Params["template_id"].(int64), 10) || len(p.ContentHash) != 64 {
		return false
	}
	_, err := hex.DecodeString(p.ContentHash)
	return err == nil && strings.ToLower(p.ContentHash) == p.ContentHash
}

func (j *Journal) ClaimHubSpotClone(id string, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if !j.dispatchable(s) || s.Type != HubSpotDraft || !s.asserted || s.WindowSequence != 0 {
		return ErrTransition
	}
	return j.commit(frame{Kind: "hubspot_clone", ID: id, At: at.UnixMilli()})
}

func (j *Journal) ClaimHubSpotPatch(id string, patch HubSpotPatch, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.states[id]
	if j.isStopping() || !j.healthy() || s == nil || s.Type != HubSpotDraft || s.Status != "started" || !s.dispatched ||
		s.HubSpotPatch != (HubSpotPatch{}) || !patch.valid(s) {
		return ErrTransition
	}
	return j.commit(frame{Kind: "hubspot_patch", ID: id, At: at.UnixMilli(), HubSpotPatch: &patch})
}

func (j *Journal) foldHubSpot(e frame, s *proposalState) bool {
	if e.Seq != 0 || e.Nonce != "" || e.GmailDispatch != nil || s == nil || s.Type != HubSpotDraft {
		return false
	}
	switch e.Kind {
	case "hubspot_reserved":
		if s.Status != "pending" || e.HubSpotPatch != nil {
			return false
		}
		j.hubSpotReservations = append(j.hubSpotReservations, e.At)
		slices.Sort(j.hubSpotReservations)
		if n := len(j.hubSpotReservations); n > MaxHubSpotDraftsPerHour {
			j.hubSpotReservations = j.hubSpotReservations[n-MaxHubSpotDraftsPerHour:]
		}
		s.hubSpotReserved = true
	case "hubspot_clone":
		if s.Status != "started" || !s.asserted || s.WindowSequence != 0 || s.dispatched || e.HubSpotPatch != nil {
			return false
		}
		s.HubSpotCloneAt, s.dispatched = time.UnixMilli(e.At).UTC(), true
	case "hubspot_patch":
		if s.Status != "started" || !s.dispatched || s.HubSpotPatch != (HubSpotPatch{}) || !e.HubSpotPatch.valid(s) {
			return false
		}
		s.HubSpotPatch = *e.HubSpotPatch
	default:
		return false
	}
	return true
}

func hubSpotResultAllowed(s *proposalState, r Result) bool {
	if r.ConfirmedBy == "pre_dispatch" {
		return s.Status == "started" && !s.dispatched && r.Error != "" && r.Error != HubSpotPartial
	}
	if !s.dispatched {
		return false
	}
	if r.Error == "" && r.ConfirmedBy != "read_back" {
		return false
	}
	if r.Error == "" || r.Error == HubSpotPartial {
		id := HubSpotDraftID(r.Native)
		return id != "" && id != strconv.FormatInt(s.Params["template_id"].(int64), 10) &&
			(s.HubSpotPatch.ID == id || s.HubSpotPatch.ID == "" && r.Error == HubSpotPartial)
	}
	return r.ConfirmedBy == "reply" && s.HubSpotPatch.ID == ""
}
