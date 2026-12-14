package actionexec

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/seal"
	"github.com/CrossTerra/beacon/internal/source"
	"github.com/CrossTerra/beacon/internal/vault"
)

const (
	gmailMe           = "/gmail/v1/users/me"
	gmailSendDeadline = actionTimeout // independent of the shared readDeadline for dispatch preparation
)

type gmailHandler struct {
	*provider
	g        *GoogleActions
	intake   *budget
	openRead func() (keychain.Secret, keychain.Secret, string, error)
	unseal   func(vault.Binding, []byte) (keychain.Secret, error)
	private  func() (*seal.OwnerList, bool)
}

func newGmailHandler(g *GoogleActions, signal *SignalSettings, now func() time.Time, preflight *budget) *gmailHandler {
	h := &gmailHandler{g: g, intake: newBudget(60, 2),
		provider: &provider{binding: vault.Binding{Service: "gmail", Origin: approval.GmailOrigin, Account: g.Account()},
			client: g.http, now: now, preflight: preflight, final: newBudget(120, 2), recovery: newBudget(120, 2)}}
	h.openRead = g.openGmailRead
	h.unseal = func(b vault.Binding, key []byte) (keychain.Secret, error) {
		return keychain.UnsealActionWrite(g.dir, b, key)
	}
	h.private = func() (*seal.OwnerList, bool) {
		if signal.Paired() {
			c, _, err := localstate.LoadPairedCollector(g.dir, *signal.prepared)
			if err == nil && c != nil {
				return &c.Seal.Owner, true
			}
		}
		// Never assume an unavailable private list is empty.
		return nil, false
	}
	return h
}

func (g *GoogleActions) openGmailRead() (client, read keychain.Secret, id string, err error) {
	slot, err := keychain.ReadGoogleActions(g.dir, g.Account())
	defer slot.Clear()
	if errors.Is(err, vault.ErrGoogleActionAccount) {
		return client, read, "", refusal("sender_not_enrolled")
	}
	if errors.Is(err, keychain.ErrNotFound) {
		return client, read, "", refusal("not_configured")
	}
	if err != nil {
		return client, read, "", refusal("credential_unavailable")
	}
	return checkGmailRead(slot.OpenGoogleActionsRead, func(client keychain.Secret) (string, error) {
		return g.separateClient(client, keychain.Secret{})
	})
}

// checkGmailRead owns the decoded grants until it returns them. If the second vault lookup panics, nothing
// would reach the caller to clear, so the grants are cleared here before the panic continues.
func checkGmailRead(decode func() (client, read keychain.Secret, err error), separate func(keychain.Secret) (string, error)) (client, read keychain.Secret, id string, err error) {
	client, read, err = decode()
	if err != nil {
		return client, read, "", refusal("credential_unavailable")
	}
	returned := false
	defer func() {
		if !returned {
			client.Clear()
			read.Clear()
		}
	}()
	id, err = separate(client)
	returned = true
	if err != nil {
		return client, read, "", refusal("sender_not_enrolled")
	}
	return client, read, id, nil
}

type gmailAPI struct {
	h     *gmailHandler
	token keychain.Secret
	meter *budget
}

func (a gmailAPI) get(ctx context.Context, path string, q url.Values, out any) (int, error) {
	r, err := a.h.call(ctx, a.token, a.meter, http.MethodGet, gmailMe+path, q, nil)
	defer clear(r.body)
	if err != nil {
		return r.status, err
	}
	return r.status, r.decode(out)
}

func (a gmailAPI) profile(ctx context.Context) (string, error) {
	var p struct{ EmailAddress, HistoryID string }
	if _, err := a.get(ctx, "/profile", url.Values{"fields": {"emailAddress,historyId"}}, &p); err != nil {
		return "", err
	}
	if !strings.EqualFold(p.EmailAddress, a.h.g.Account()) {
		return "", refusal("sender_not_enrolled")
	}
	return p.HistoryID, nil
}

type gmailReadGrant struct{ client, read keychain.Secret }

func (g gmailReadGrant) clear() {
	g.client.Clear()
	g.read.Clear()
}

// Intake bounds its vault wait (intakeOpen); review, final reads and recovery keep a synchronous open.
func (h *gmailHandler) readGmail(ctx context.Context, meter *budget, intake bool, f func(context.Context, gmailAPI) error) error {
	leave, err := meter.enter()
	if err != nil {
		return err
	}
	defer leave()
	if ctx.Err() != nil {
		return refusal("unavailable")
	}
	release := func() {}
	if intake {
		if release, err = meter.reserveOpen(); err != nil {
			return err
		}
	}
	if err := meter.take(h.now()); err != nil {
		release()
		return err
	}
	open := func() (gmailReadGrant, error) {
		client, read, _, err := h.openRead()
		return gmailReadGrant{client, read}, err
	}
	var grant gmailReadGrant
	if intake {
		grant, err = intakeOpen(ctx, release, open, gmailReadGrant.clear)
	} else {
		grant, err = open()
	}
	client, read := grant.client, grant.read
	defer client.Clear()
	defer read.Clear()
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return refusal("unavailable")
	}
	err = h.g.withAccess(ctx, client, read, googleReadScopes(), func(ctx context.Context, token keychain.Secret) error {
		return f(ctx, gmailAPI{h, token, meter})
	})
	if err == refusal(googleUnauthorized) || err == refusal(googleScopeMismatch) {
		return refusal("sender_not_enrolled")
	}
	return err
}

func (h *gmailHandler) place(ctx context.Context, req approval.Request) (approval.GmailPlacement, error) {
	d, err := gmailDraftFrom(req.Params)
	p := approval.GmailPlacement{Account: h.g.Account(), Owner: true}
	if req.Type != approval.GmailSend || err != nil {
		return p, approval.Invalid("/params")
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	// Snapshot policy conservatively. If unavailable, seal to owner rather than exposing drafts.
	err = h.readGmail(ctx, h.intake, true, func(ctx context.Context, a gmailAPI) error {
		if _, err := a.profile(ctx); err != nil {
			return err
		}
		var reply gmailReply
		if d.thread != "" {
			reply, err = a.thread(ctx, d, "")
			if err != nil {
				return err
			}
			p.Latest, p.Parent = reply.latest.ID, reply.parent.ID
		}
		p.Owner = h.ownerOnly(ctx, a, d, reply)
		return nil
	})
	return p, err
}

func (h *gmailHandler) ownerOnly(ctx context.Context, a gmailAPI, d gmailDraft, reply gmailReply) bool {
	list, ok := h.private()
	if !ok {
		return true
	}
	l := &source.Local{Text: map[string]string{"subject": d.subject, "body": d.body, "reply subject": reply.subject},
		Addresses: map[string][]string{"recipients": d.addresses(), "thread participants": slices.Collect(maps.Keys(reply.participants))}}
	if list.Match(l) != "" {
		return true
	}
	if len(list.Labels) == 0 || len(reply.labels) == 0 {
		return false
	}
	var catalog struct{ Labels []struct{ ID, Name string } }
	if _, err := a.get(ctx, "/labels", url.Values{"fields": {"labels(id,name)"}}, &catalog); err != nil {
		return true
	}
	labels := map[string]string{}
	for _, label := range catalog.Labels {
		labels[label.ID] = label.Name
	}
	for id := range reply.labels {
		if labels[id] == "" {
			return true
		}
		l.Labels = append(l.Labels, labels[id])
	}
	return list.Match(l) != ""
}

func (h *gmailHandler) Resolve(ctx context.Context, p approval.Proposal) (approval.Resolved, error) {
	d, err := gmailDraftFrom(p.Params)
	if err != nil {
		return approval.Resolved{}, approval.Refusal{Code: "invalid", Detail: "This draft does not meet the current Gmail address or message requirements."}
	}
	if p.Type != approval.GmailSend || p.Gmail == nil || p.Gmail.Account != h.g.Account() {
		return approval.Resolved{}, refusal("sender_not_enrolled")
	}
	var reply gmailReply
	err = h.readGmail(ctx, h.preflight, false, func(ctx context.Context, a gmailAPI) error {
		if _, err := a.profile(ctx); err != nil || d.thread == "" {
			return err
		}
		reply, err = a.thread(ctx, d, p.Gmail.Latest)
		return err
	})
	if err != nil {
		return approval.Resolved{}, err
	}
	return approval.Resolved{Binding: approval.Binding{Origin: approval.GmailOrigin, Account: h.g.Account(), Destination: p.Gmail.Destination(p.Params)},
		GmailReview: d.review(h.g.Account(), reply)}, nil
}

// BeginDispatch holds the grant generation from unseal through the one-shot send.
// Disconnect and replacement share this same mutex; the dispatcher owns release.
func (h *gmailHandler) BeginDispatch() (func(), error) {
	if !h.g.mu.TryLock() {
		return nil, refusal("busy")
	}
	return h.g.mu.Unlock, nil
}

func (h *gmailHandler) Unlock(f *approval.Frozen, key []byte) (keychain.Secret, error) {
	if !h.bound(f) || len(key) != 32 {
		return keychain.Secret{}, refusal("sender_not_enrolled")
	}
	client, read, id, err := h.openRead()
	defer client.Clear()
	defer read.Clear()
	if err != nil {
		return keychain.Secret{}, err
	}
	write, err := h.unseal(h.g.writeBinding(id, read), key)
	if err != nil || !keychain.ActionToken(write) || write.Same(read) {
		write.Clear()
		return keychain.Secret{}, refusal("credential_unavailable")
	}
	return write, nil
}

func (h *gmailHandler) snapshot(v approval.View) (gmailDraft, error) {
	if v.Type != approval.GmailSend || v.WindowSequence != 0 || !h.bound(v.Frozen) || v.Gmail == nil || v.Gmail.Account != h.g.Account() ||
		!maps.Equal(v.Frozen.Destination, v.Gmail.Destination(v.Params)) {
		return gmailDraft{}, refusal("sender_not_enrolled")
	}
	return gmailDraftFrom(v.Frozen.Params)
}

func (h *gmailHandler) Run(ctx context.Context, j *approval.Journal, v approval.View, write keychain.Secret) error {
	defer write.Clear()
	if !j.MayDispatch(v.ID) {
		return stopBeforeDispatch(j, v.ID, h.now())
	}
	d, err := h.snapshot(v)
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	client, read, _, err := h.openRead()
	defer client.Clear()
	defer read.Clear()
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	leave, err := h.final.enter()
	if err != nil {
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	defer leave()
	var op [16]byte
	rand.Read(op[:])
	messageID := "<beacon." + hex.EncodeToString(op[:]) + "@beacon.invalid>"
	var response answer
	var sendErr error
	claimed := false
	err = h.g.withAccess(ctx, client, write, h.g.writeScopes(), func(prep context.Context, access keychain.Secret) error {
		write.Clear()
		var history string
		var reply gmailReply
		err := h.g.withAccess(prep, client, read, googleReadScopes(), func(ctx context.Context, reader keychain.Secret) error {
			a := gmailAPI{h, reader, h.final}
			var err error
			history, err = a.profile(ctx)
			if err != nil {
				return err
			}
			if !approval.ValidGmailHistoryID(history) {
				return refusal("unavailable")
			}
			if d.thread != "" {
				reply, err = a.thread(ctx, d, v.Gmail.Latest)
			}
			return err
		})
		read.Clear()
		if err != nil {
			return err
		}
		at := h.now()
		message := d.message(h.g.Account(), reply, messageID, at)
		body := struct {
			Raw    string `json:"raw"`
			Thread string `json:"threadId,omitempty"`
		}{
			base64.RawURLEncoding.EncodeToString(message), d.thread,
		}
		clear(message)
		if prep.Err() != nil {
			return refusal("unavailable")
		}
		if err := j.ClaimGmailDispatch(v.ID, history, messageID, at); err != nil {
			return err
		}
		claimed = true
		// Preparation must finish within its original allowance. The one POST
		// then gets its own bounded context, still tied to the service lifetime.
		send, cancel := context.WithTimeout(ctx, gmailSendDeadline)
		defer cancel()
		response, sendErr = h.call(send, access, nil, http.MethodPost, gmailMe+"/messages/send",
			url.Values{"fields": {"id,threadId"}}, body)
		return nil
	})
	write.Clear()
	defer clear(response.body)
	if !claimed {
		if errors.Is(err, approval.ErrJournalIO) {
			return err
		}
		if ctx.Err() != nil || errors.Is(err, approval.ErrTransition) {
			return stopBeforeDispatch(j, v.ID, h.now())
		}
		return h.fail(j, v.ID, "pre_dispatch", err)
	}
	var sent gmailMessage
	if sendErr == nil && response.decode(&sent) == nil && approval.ValidGmailID(sent.ID) && (d.thread == "" || sent.ThreadID == d.thread) {
		return h.sent(j, v.ID, sent.ID, "reply")
	}
	if response.status >= 400 && response.status < 500 && response.status != http.StatusRequestTimeout {
		return h.fail(j, v.ID, "reply", refusal("send_refused"))
	}
	if err := j.Unknown(v.ID, "gmail_reply_unconfirmed", h.now()); err != nil {
		return err
	}
	return h.Reconcile(ctx, j, v.ID)
}

func (h *gmailHandler) sent(j *approval.Journal, id, native, by string) error {
	return j.SetResult(id, approval.Result{Native: "gmail:message:" + native, ConfirmedBy: by, Text: "Sent through Gmail."}, h.now())
}
