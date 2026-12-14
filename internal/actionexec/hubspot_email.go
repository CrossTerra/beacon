package actionexec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/egress"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/vault"
	jsonv2 "github.com/go-json-experiment/json"
)

const (
	hubEmails    = "/marketing/emails/2026-09"
	hubClone     = hubEmails + "/clone"
	hubDetails   = "/account-info/2026-09/details"
	hubListLimit = "50"
	hubReadSlot  = "hubspot-read"
	hubWriteSlot = "hubspot-write"
)

func hubSpotHosts() []egress.Host {
	return []egress.Host{(egress.Host{Address: "api.hubapi.com:443"}).WithRoutes("HubSpot draft setup, template reads, one clone and update, and draft verification", []string{
		"GET " + hubDetails, "GET " + hubEmails + "?limit=1",
		"GET " + hubEmails + "?limit=50&updatedAfter={time}[&after={cursor}]",
		"GET " + hubEmails + "/{emailId}", "POST " + hubClone, "PATCH " + hubEmails + "/{emailId}",
	})}
}

type HubSpotSettings struct {
	Portal  int64  `json:"portal"`
	Account string `json:"account"`
}

func (s HubSpotSettings) binding() (vault.Binding, error) {
	if s.Portal <= 0 || s.Portal > 1<<53-1 || s.Account != strings.ToLower(s.Account) || !approval.ValidGmailAddress(s.Account) {
		return vault.Binding{}, errSettings
	}
	return vault.Binding{Service: "hubspot", Origin: approval.HubSpotOrigin, Account: s.Account, Workspace: strconv.FormatInt(s.Portal, 10)}, nil
}

func hubSpotSlots(b vault.Binding) []keychain.ActionSlot {
	return []keychain.ActionSlot{{Name: hubReadSlot, Kind: "hubspot.read", Binding: b}, {Name: hubWriteSlot, Kind: "hubspot.write", Binding: b}}
}

type hubSpotHandler struct {
	*provider
	portal int64
	slots  []keychain.ActionSlot
	intake *budget
}

func newHubSpotHandler(s HubSpotSettings, dir string, now func() time.Time, transport func([]string) http.RoundTripper, preflight *budget) *hubSpotHandler {
	b, _ := s.binding()
	p := newProvider(b, dir, now, transport, preflight)
	if transport == nil {
		// Do not let a reused connection or an HTTP/2 stream replay either write.
		p.client.Transport = egress.SingleRequestTransport([]string{"api.hubapi.com:443"})
	}
	slots := hubSpotSlots(b)
	p.read = func() (keychain.Secret, error) { return slots[0].Read(dir) }
	p.write = func(k []byte) (keychain.Secret, error) { return slots[1].Unseal(dir, k) }
	return &hubSpotHandler{p, s.Portal, slots, newBudget(120, 2)}
}

type hubAPI struct {
	h     *hubSpotHandler
	key   keychain.Secret
	meter *budget
	write bool
}

// The call only joins a path to the one configured API origin after checking it.
// There is no caller-provided URL, redirect, alternate API version, or paging link.
func allowHubSpotEmail(method, path string, q url.Values, hasBody, write bool) bool {
	if method == http.MethodGet && !hasBody {
		if path == hubDetails {
			return len(q) == 0
		}
		if path == hubEmails {
			if len(q) == 0 || len(q["limit"]) != 1 || q.Get("limit") != "1" && q.Get("limit") != hubListLimit {
				return false
			}
			for k, v := range q {
				if len(v) != 1 {
					return false
				}
				switch k {
				case "limit":
				case "updatedAfter":
					if t, err := time.Parse(time.RFC3339Nano, v[0]); err != nil || t.UTC().Format(time.RFC3339Nano) != v[0] {
						return false
					}
				case "after":
					if !hubCursor(v[0]) {
						return false
					}
				default:
					return false
				}
			}
			return q.Get("limit") == "1" && len(q) == 1 || q.Get("limit") == hubListLimit && q.Get("updatedAfter") != ""
		}
	}
	if len(q) != 0 {
		return false
	}
	if method == http.MethodPost {
		return write && hasBody && path == hubClone
	}
	id, ok := strings.CutPrefix(path, hubEmails+"/")
	return ok && approval.ValidHubSpotEmailID(id) && (method == http.MethodGet && !hasBody || method == http.MethodPatch && write && hasBody)
}

func hubCursor(s string) bool {
	return len(s) > 0 && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_=+/", r))
	})
}

func (a hubAPI) call(ctx context.Context, method, path string, q url.Values, body any, step string) (answer, error) {
	if a.h.binding.Origin != approval.HubSpotOrigin || !allowHubSpotEmail(method, path, q, body != nil, a.write) {
		return answer{}, refusal("destination_changed")
	}
	return a.h.call(ctx, a.key, a.meter, method, path, q, body, step)
}

func hubDecode(r answer, out any) bool {
	return r.status >= 200 && r.status < 300 && jsonv2.Unmarshal(r.body, out) == nil
}

func (a hubAPI) account(ctx context.Context) (string, error) {
	r, err := a.call(ctx, http.MethodGet, hubDetails, nil, nil, "HubSpot account details")
	defer clear(r.body)
	if err != nil {
		return "", err
	}
	var reply struct {
		PortalID int64  `json:"portalId"`
		UIDomain string `json:"uiDomain"`
	}
	if !hubDecode(r, &reply) {
		return "", refusal("unavailable")
	}
	if reply.PortalID != a.h.portal || !approval.ValidHubSpotUIDomain(reply.UIDomain) {
		return "", refusal("destination_changed")
	}
	return reply.UIDomain, nil
}

func (h *hubSpotHandler) saveSlot(ctx context.Context, name string, token keychain.Secret, key []byte) (string, error) {
	if !keychain.ActionToken(token) || len(key) != 32 {
		return "", refusal("credential_unavailable")
	}
	if name != hubReadSlot && name != hubWriteSlot {
		return "", refusal("not_configured")
	}
	if name == hubReadSlot {
		same, err := h.slots[1].HubSpotWriteMatches(h.dir, token, key)
		if err != nil {
			return "", refusal("credential_unavailable")
		}
		if same {
			return "", refusal("credential_reused")
		}
	}
	// Reject reuse before making a provider call; StoreRead and Seal also check at save time.
	if name == hubWriteSlot {
		used, err := keychain.InUnattended(h.dir, token)
		if err != nil {
			return "", refusal("credential_unavailable")
		}
		if used {
			return "", refusal("credential_reused")
		}
	}
	leave, err := h.preflight.enter()
	if err != nil {
		return "", err
	}
	defer leave()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	a := hubAPI{h, token, h.preflight, false}
	if _, err := a.account(ctx); err != nil {
		return "", err
	}
	r, err := a.call(ctx, http.MethodGet, hubEmails, url.Values{"limit": {"1"}}, nil, "HubSpot email list")
	defer clear(r.body)
	var list struct {
		Results []json.RawMessage `json:"results"`
	}
	if err != nil || !hubDecode(r, &list) || list.Results == nil || ctx.Err() != nil {
		return "", refusal("unavailable")
	}
	var status string
	if name == hubReadSlot {
		status, err = h.slots[0].StoreReadWithStatus(h.dir, token)
	} else {
		status, err = h.slots[1].SealWithStatus(h.dir, token, key)
	}
	if errors.Is(err, vault.ErrCredentialReused) {
		return "", refusal("credential_reused")
	}
	if err != nil {
		return "", refusal("credential_unavailable")
	}
	return status, nil
}

type hubEmail struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	State           string          `json:"state"`
	Subject         string          `json:"subject"`
	ClonedFrom      string          `json:"clonedFrom"`
	IsPublished     bool            `json:"isPublished"`
	Archived        bool            `json:"archived"`
	IsTransactional bool            `json:"isTransactional"`
	IsAb            bool            `json:"isAb"`
	UpdatedAt       time.Time       `json:"updatedAt"`
	Content         json.RawMessage `json:"content"`
}

func (e hubEmail) draft() bool {
	return e.State == "DRAFT" && !e.IsPublished && !e.Archived && !e.IsTransactional && !e.IsAb
}

func (e hubEmail) cloneOf(d approval.HubSpotDraftParams, proposalID string) bool {
	return e.draft() && approval.ValidHubSpotEmailID(e.ID) && e.ID != d.TemplateID && e.Name == d.CloneName(proposalID) && (e.ClonedFrom == "" || e.ClonedFrom == d.TemplateID)
}

func (a hubAPI) get(ctx context.Context, id string) (hubEmail, []byte, error) {
	r, err := a.call(ctx, http.MethodGet, hubEmails+"/"+id, nil, nil, "HubSpot marketing email")
	if err != nil {
		clear(r.body)
		return hubEmail{}, nil, err
	}
	if r.status == http.StatusNotFound {
		clear(r.body)
		return hubEmail{}, nil, refusal("template_not_found")
	}
	var e hubEmail
	if !hubDecode(r, &e) || e.ID != id {
		clear(r.body)
		return hubEmail{}, nil, refusal("unavailable")
	}
	return e, r.body, nil
}

func (a hubAPI) template(ctx context.Context, d approval.HubSpotDraftParams, pinned string, warning bool) (hubEmail, []string, error) {
	e, raw, err := a.get(ctx, d.TemplateID)
	defer clear(raw)
	if err != nil {
		return e, nil, err
	}
	if e.UpdatedAt.IsZero() {
		return e, nil, refusal("unavailable")
	}
	if pinned != "" && pinned != e.UpdatedAt.UTC().Format(time.RFC3339Nano) {
		return e, nil, refusal("template_changed")
	}
	// Clone preserves template properties; never start from a published, automated or scheduled email.
	if !e.draft() {
		return e, nil, refusal("template_not_draft")
	}
	_, leftovers, err := hubContentEdit(raw, d, warning)
	return e, leftovers, err
}

func (h *hubSpotHandler) withRead(ctx context.Context, meter *budget, chargeOpen bool, use func(context.Context, hubAPI) error) error {
	read, done, err := h.readCredential(ctx, meter, chargeOpen)
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	err = use(ctx, hubAPI{h, read, meter, false})
	if errors.Is(err, errProviderReadDeadline) {
		return refusal("unavailable")
	}
	return err
}

// withIntakeRead holds an intake slot only while this request waits. Each vault open charges the intake quota.
func (h *hubSpotHandler) withIntakeRead(ctx context.Context, use func(context.Context, hubAPI) error) error {
	if ctx.Err() != nil {
		return refusal("unavailable")
	}
	leave, err := h.intake.enter()
	if err != nil {
		return err
	}
	defer leave()
	release, err := h.intake.reserveOpen()
	if err != nil {
		return err
	}
	if err := h.intake.take(h.now()); err != nil {
		release()
		return err
	}
	read, err := intakeOpen(ctx, release, h.reader, keychain.Secret.Clear)
	if err != nil {
		return err
	}
	defer read.Clear()
	ctx, cancel := providerReadContext(ctx)
	defer cancel()
	err = use(ctx, hubAPI{h, read, h.intake, false})
	if errors.Is(err, errProviderReadDeadline) {
		return refusal("unavailable")
	}
	return err
}

func (h *hubSpotHandler) place(ctx context.Context, r approval.Request) (p approval.HubSpotPlacement, err error) {
	d, err := approval.DecodeHubSpotDraft(r.Params)
	if err != nil || r.Type != approval.HubSpotDraft {
		return p, approval.Invalid("/params")
	}
	for _, replacement := range d.Replacements {
		if strings.Contains(d.Name, replacement.Find) || strings.Contains(d.Subject, replacement.Find) {
			return p, refusal("placeholder_in_name_or_subject")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	err = h.withIntakeRead(ctx, func(ctx context.Context, a hubAPI) error {
		domain, err := a.account(ctx)
		if err != nil {
			return err
		}
		e, _, err := a.template(ctx, d, "", false)
		if err == nil {
			p = approval.HubSpotPlacement{Account: h.binding.Account, Portal: h.portal, UpdatedAt: e.UpdatedAt.UTC().Format(time.RFC3339Nano), UIDomain: domain}
		}
		return err
	})
	return p, err
}

func (h *hubSpotHandler) matches(p approval.Proposal) bool {
	return p.Type == approval.HubSpotDraft && p.HubSpot != nil && p.HubSpot.Account == h.binding.Account && p.HubSpot.Portal == h.portal && approval.ValidID(p.ID, "apr")
}

func (h *hubSpotHandler) Resolve(ctx context.Context, p approval.Proposal) (out approval.Resolved, err error) {
	if !h.matches(p) {
		return out, refusal("destination_changed")
	}
	d, err := approval.DecodeHubSpotDraft(p.Params)
	if err != nil {
		return out, err
	}
	err = h.withRead(ctx, h.preflight, false, func(ctx context.Context, a hubAPI) error {
		e, leftovers, err := a.template(ctx, d, p.HubSpot.UpdatedAt, true)
		if err == nil {
			out = approval.Resolved{Binding: approval.Binding{Origin: approval.HubSpotOrigin, Account: h.binding.Account, Destination: p.HubSpot.Destination(p.Params)},
				HubSpotReview: &approval.HubSpotReview{TemplateName: oneLine(e.Name, 300), CloneName: d.CloneName(p.ID), Subject: d.Subject, Replacements: d.Replacements, Leftover: leftovers}}
		}
		return err
	})
	return out, err
}

func (h *hubSpotHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if f == nil || f.Origin != approval.HubSpotOrigin || f.Account != h.binding.Account || f.Destination["portal"] != h.portal || len(key) != 32 {
		return keychain.Secret{}, refusal("destination_changed")
	}
	s, err := h.write(key)
	if err != nil || !keychain.ActionToken(s) {
		s.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	used, err := keychain.InUnattended(h.dir, s)
	if err != nil || used {
		s.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	return s, nil
}

func (h *hubSpotHandler) snapshot(v approval.View) (approval.HubSpotDraftParams, error) {
	if !h.matches(v.Proposal) || v.WindowSequence != 0 || v.Frozen == nil || v.Frozen.Origin != approval.HubSpotOrigin || v.Frozen.Account != h.binding.Account ||
		!maps.Equal(v.Frozen.Destination, v.HubSpot.Destination(v.Params)) {
		return approval.HubSpotDraftParams{}, refusal("destination_changed")
	}
	return approval.DecodeHubSpotDraft(v.Frozen.Params)
}

func (h *hubSpotHandler) result(j *approval.Journal, proposal, id, by string, done bool, evidence string) error {
	r := approval.Result{ConfirmedBy: by, Native: "hubspot:email:" + id, Text: approval.HubSpotDraftCreated}
	if !done {
		r.Error, r.Text, r.Evidence = approval.HubSpotPartial, approval.HubSpotDraftIncomplete, evidence
	}
	return j.SetResult(proposal, r, h.now())
}

func (h *hubSpotHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret) error {
	defer write.Clear()
	if !j.MayDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	d, err := h.snapshot(v)
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	leave, err := h.final.enter()
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	defer leave()
	a := hubAPI{h, write, h.final, true}
	prep, cancel := providerReadContext(ctx)
	_, _, err = a.template(prep, d, v.HubSpot.UpdatedAt, false)
	cancel()
	if ctx.Err() != nil {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	if err := j.ClaimHubSpotClone(v.ID, h.now()); err != nil {
		if errors.Is(err, approval.ErrTransition) {
			return stopBeforeDispatch(j, v.ID, h.now())
		}
		return err
	}
	attempt, stopAttempt := context.WithTimeout(ctx, actionTimeout)
	defer stopAttempt()
	r, err := a.call(attempt, http.MethodPost, hubClone, nil, struct {
		ID   string `json:"id"`
		Name string `json:"cloneName"`
	}{d.TemplateID, d.CloneName(v.ID)}, "HubSpot clone")
	var cloned hubEmail
	known := err == nil && hubDecode(r, &cloned) && approval.ValidHubSpotEmailID(cloned.ID) && cloned.ID != d.TemplateID
	clear(r.body)
	if !known {
		write.Clear()
		if err == nil && r.status >= 400 && r.status < 500 && r.status != http.StatusRequestTimeout && r.status != http.StatusConflict {
			return h.fail(j, v.ID, "reply", refusal("clone_refused"))
		}
		if err := j.Unknown(v.ID, "hubspot_clone_unconfirmed", h.now()); err != nil {
			return err
		}
		return h.Reconcile(ctx, j, v.ID)
	}
	partial := func() error { return h.result(j, v.ID, cloned.ID, "reply", false, "") }
	clone, raw, err := a.get(attempt, cloned.ID)
	if err != nil || !clone.cloneOf(d, v.ID) {
		clear(raw)
		return partial()
	}
	content, _, err := hubContentEdit(raw, d, false)
	clear(raw)
	if err != nil {
		return h.result(j, v.ID, cloned.ID, "reply", false, "placeholder_unsupported")
	}
	hash := hubContentHash(content)
	if hash == "" || attempt.Err() != nil {
		return partial()
	}
	if err := j.ClaimHubSpotPatch(v.ID, approval.HubSpotPatch{ID: cloned.ID, ContentHash: hash}, h.now()); err != nil {
		if errors.Is(err, approval.ErrTransition) && ctx.Err() != nil {
			return partial()
		}
		return err
	}
	subject, _ := json.Marshal(d.Subject)
	body := bytes.Join([][]byte{[]byte(`{"subject":`), subject, []byte(`,"content":`), content, []byte("}")}, nil)
	r, err = a.call(attempt, http.MethodPatch, hubEmails+"/"+cloned.ID, nil, encodedProviderBody(body), "HubSpot draft update")
	write.Clear()
	clear(r.body)
	clear(body)
	if err != nil || r.status < 200 || r.status >= 300 {
		return partial()
	}
	var verified bool
	_ = h.withRead(approval.WithBoundedCredentialWait(ctx), h.recovery, true, func(ctx context.Context, a hubAPI) error {
		verified = a.verify(ctx, v.ID, d, cloned.ID, hash)
		return nil
	})
	if !verified {
		return partial()
	}
	return h.result(j, v.ID, cloned.ID, "read_back", true, "")
}

func (a hubAPI) verify(ctx context.Context, proposal string, d approval.HubSpotDraftParams, id, hash string) bool {
	e, raw, err := a.get(ctx, id)
	defer clear(raw)
	if err != nil || !e.cloneOf(d, proposal) || e.Subject != d.Subject || hubContentHash(e.Content) != hash {
		return false
	}
	found := false
	return scanHubStrings(raw, func(s hubSpan, rich bool) {
		if !rich {
			return
		}
		for _, r := range d.Replacements {
			found = found || strings.Contains(s.value, r.Find)
		}
	}) && !found
}

func (h *hubSpotHandler) Due(v approval.View) bool {
	return !v.HubSpotCloneAt.IsZero() && h.now().Sub(v.UnknownAt) < 5*time.Minute
}

func (h *hubSpotHandler) Reconcile(ctx context.Context, j *approval.Journal, id string) error {
	if _, busy := h.recovering.LoadOrStore(id, struct{}{}); busy {
		return nil
	}
	defer h.recovering.Delete(id)
	v, _, err := j.Get(id, h.now())
	if err != nil || v.Status != "outcome_unknown" || v.HubSpotCloneAt.IsZero() {
		return nil
	}
	d, err := h.snapshot(v)
	if err != nil {
		return nil
	}
	var match string
	var done bool
	err = h.withRead(approval.WithBoundedCredentialWait(ctx), h.recovery, true, func(ctx context.Context, a hubAPI) error {
		if p := v.HubSpotPatch; p.ID != "" {
			match, done = p.ID, a.verify(ctx, v.ID, d, p.ID, p.ContentHash)
			return nil
		}
		match, err = a.findClone(ctx, d, v.ID, v.HubSpotCloneAt)
		return err
	})
	if quotaDenied(err) {
		return ErrRecoveryQuota
	}
	if err != nil || match == "" {
		return nil
	}
	return h.result(j, v.ID, match, "read_back", done, "")
}

func (a hubAPI) findClone(ctx context.Context, d approval.HubSpotDraftParams, proposal string, since time.Time) (string, error) {
	q := url.Values{"limit": {hubListLimit}, "updatedAfter": {since.UTC().Format(time.RFC3339Nano)}}
	seen := map[string]bool{}
	match := ""
	total, read := -1, 0
	for range 10 {
		r, err := a.call(ctx, http.MethodGet, hubEmails, q, nil, "HubSpot email list")
		var page struct {
			Results []hubEmail `json:"results"`
			Total   *int       `json:"total"`
			Paging  *struct {
				Next *struct {
					After string `json:"after"`
				} `json:"next"`
			} `json:"paging"`
		}
		valid := err == nil && hubDecode(r, &page) && page.Results != nil && len(page.Results) <= 50 && page.Total != nil &&
			(total < 0 || *page.Total == total) && *page.Total >= read+len(page.Results)
		clear(r.body)
		if err != nil {
			return "", err
		}
		if !valid {
			return "", refusal("unavailable")
		}
		total, read = *page.Total, read+len(page.Results)
		for _, item := range page.Results {
			if item.Name != d.CloneName(proposal) {
				continue
			}
			if match != "" || !item.cloneOf(d, proposal) || item.UpdatedAt.Before(since) {
				return "", nil
			}
			match = item.ID
		}
		if page.Paging == nil || page.Paging.Next == nil {
			if read != total {
				return "", nil
			}
			return match, nil
		}
		after := page.Paging.Next.After
		if !hubCursor(after) || seen[after] {
			return "", nil
		}
		seen[after] = true
		q.Set("after", after)
	}
	return "", nil
}
