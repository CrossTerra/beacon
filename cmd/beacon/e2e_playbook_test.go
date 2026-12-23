package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/approvalserve"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/testfixture/webauthntest"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

func confirmE2EPlaybook(t *testing.T, ctx context.Context, env e2eContract, state string, appKey keychain.Secret) int64 {
	t.Helper()
	const scope = approval.PlaybookOrg
	pb, err := approval.NewSignalPlaybook(env.origin, env.person, appKey.Authorize)
	must(t, err)
	defer pb.Close()

	// Open the staged FYI before publishing anything that advances the release.
	inbox, err := pb.Inbox(ctx)
	must(t, err)
	i := slices.IndexFunc(inbox.FYIs, func(f approval.ReleaseFYI) bool { return f.ID == env.fyi && f.Scope == scope })
	if i < 0 {
		t.Fatal("staged release missing from the unread FYIs")
	}
	receipt, err := pb.OpenFYI(ctx, env.fyi)
	must(t, err)
	if receipt.ReleaseFYI != inbox.FYIs[i] || receipt.ReadAt.IsZero() {
		t.Fatal("FYI receipt did not match the unread release")
	}
	inbox, err = pb.Inbox(ctx)
	must(t, err)
	if slices.ContainsFunc(inbox.FYIs, func(f approval.ReleaseFYI) bool { return f.ID == env.fyi }) {
		t.Fatal("opened FYI is still unread")
	}
	must(t, pb.RecheckRestoreBase(ctx, approval.PlaybookRestoreReview{Scope: scope, Base: env.fyi}))

	ids := []string{env.draft, env.provenanceDraft}
	for _, id := range ids {
		if !slices.ContainsFunc(inbox.Asks, func(a approval.PlaybookAsk) bool { return a.Scope == scope && a.ID == id }) {
			t.Fatal("staged draft missing from the owner inbox")
		}
	}
	drafts, err := pb.Drafts(ctx, scope, ids, make(chan struct{}, 2))
	must(t, err)
	if len(drafts) != 2 || drafts[0].Provenance != nil || drafts[0].OutsideDerived() || drafts[1].Provenance == nil || !drafts[1].OutsideDerived() {
		t.Fatal("did not read both the plain and the outside-derived provenance draft")
	}
	if _, err := approval.FreezePlaybookBatch(scope, drafts, nil); err == nil {
		t.Fatal("a draft with outside sources did not require acknowledgement")
	}
	batch, err := approval.FreezePlaybookBatch(scope, drafts, map[string]bool{env.provenanceDraft: true})
	must(t, err)
	wantRefs := []approval.PlaybookRef{drafts[0].Ref(), drafts[1].Ref()}
	slices.SortFunc(wantRefs, func(a, b approval.PlaybookRef) int { return strings.Compare(a.ID, b.ID) })
	if batch.Scope() != scope || !batch.SourcesRead() || !slices.Equal(batch.Refs(), wantRefs) ||
		batch.Hash() != fmt.Sprintf("sha256:%x", sha256.Sum256(e2eBatchWire(t, wantRefs))) {
		t.Fatal("prepared batch did not bind the staged drafts and source acknowledgement")
	}

	b := startE2EReview(t, ctx, state)
	if env.declineDraft != "" {
		if !slices.ContainsFunc(inbox.Asks, func(a approval.PlaybookAsk) bool { return a.Scope == scope && a.ID == env.declineDraft }) {
			t.Fatal("staged decline draft missing from the owner inbox")
		}
		toDecline, err := pb.Drafts(ctx, scope, []string{env.declineDraft}, make(chan struct{}, 2))
		must(t, err)
		if len(toDecline) != 1 {
			t.Fatal("could not read the exact staged decline draft")
		}
		b.confirm(t, "/playbook/decline/prepare", url.Values{
			"scope": {scope}, "selected": {toDecline[0].ID + "/" + toDecline[0].Hash}, "reason": {"Superseded fixture draft."},
		}, "The server declined the selected drafts.")
		after, err := pb.Inbox(ctx)
		must(t, err)
		if slices.ContainsFunc(after.Asks, func(a approval.PlaybookAsk) bool { return a.ID == env.declineDraft }) {
			t.Fatal("declined draft is still in the owner inbox")
		}
		must(t, pb.RecheckRestoreBase(ctx, approval.PlaybookRestoreReview{Scope: scope, Base: env.fyi}))
	}
	b.confirm(t, "/playbook/prepare", url.Values{
		"scope": {scope}, "read": {env.provenanceDraft},
		"selected": {drafts[0].ID + "/" + drafts[0].Hash, drafts[1].ID + "/" + drafts[1].Hash},
	}, "Signal published the selected drafts in one release.")
	inbox, err = pb.Inbox(ctx)
	must(t, err)
	if slices.ContainsFunc(inbox.Asks, func(a approval.PlaybookAsk) bool { return slices.Contains(ids, a.ID) }) {
		t.Fatal("published drafts are still open in the owner inbox")
	}

	// Review against the new batch release, not the now-stale staged FYI base.
	restore, err := pb.RestoreReview(ctx, scope, env.restoreRelease, "", env.restoreEvent, time.Now(), false)
	must(t, err)
	claim, err := restore.Freeze(true)
	must(t, err)
	if restore.Current != receipt.Release+1 || restore.Base == env.fyi || len(restore.Changes) == 0 ||
		claim.Scope() != scope || claim.Kind() != "playbook.restored" || claim.SourcesRead() != restore.NeedsSources {
		t.Fatal("expected a restore with reviewed changes based on the batch release")
	}
	assertE2EBinding(t, claim.Hash(), approval.Object{
		"subject": approval.PlaybookSubject(scope), "op": "restore", "target": env.restoreEvent, "base": restore.Base,
	})
	form := url.Values{"scope": {scope}, "release": {strconv.FormatInt(env.restoreRelease, 10)},
		"base": {restore.Base}, "target": {env.restoreEvent}, "hash": {claim.Hash()}}
	if restore.NeedsSources {
		form.Set("read", "yes")
	}
	b.confirm(t, "/playbook/restore/prepare", form, "Signal restored the selected version of the playbook as a new release.")

	owners, err := pb.OwnerReview(ctx, scope, "add", env.ownerToAdd, env.ownerBase, time.Now(), true)
	must(t, err)
	claim = owners.Freeze()
	want := append(slices.Clone(owners.Owners), env.ownerToAdd)
	slices.Sort(want)
	if claim.Scope() != scope || claim.Kind() != "org.owners.set" || claim.SourcesRead() || !slices.Equal(want, owners.After) {
		t.Fatal("prepared owner change did not bind the new list")
	}
	ownerIDs := make([]any, 0, len(want))
	for _, id := range want {
		ownerIDs = append(ownerIDs, id)
	}
	assertE2EBinding(t, claim.Hash(), approval.Object{
		"subject": approval.PlaybookSubject(scope), "type": "org.owners.set", "base": env.ownerBase, "owners": ownerIDs,
	})
	b.confirm(t, "/playbook/owners/prepare", url.Values{
		"scope": {scope}, "op": {"add"}, "person": {env.ownerToAdd}, "base": {env.ownerBase}, "hash": {claim.Hash()},
	}, "Signal changed the owner list and notified the previous owners.")
	updated, err := pb.OwnerReview(ctx, scope, "", "", "", time.Now(), false)
	must(t, err)
	if updated.Base == env.ownerBase || !slices.Equal(updated.Owners, want) {
		t.Fatal("Signal did not report the confirmed owner list")
	}
	return restore.Current + 1 // the release the restore published
}

type e2eReviewBrowser struct {
	client        *http.Client
	address, csrf string
	key           *webauthntest.Key
}

func enrollE2EPasskey(t *testing.T, state string, origin approval.Origin) *webauthntest.Key {
	t.Helper()
	now := time.Now()
	code, err := passkey.Issue(state, now)
	must(t, err)
	rp := webauthn.RelyingParty{ID: "localhost", Origin: origin.URL()}
	create, get, _, err := passkey.Begin(state, rp, code, now)
	must(t, err)
	key, err := webauthntest.Generate(webauthntest.AlgES256)
	must(t, err)
	reg, err := key.Register(rp.ID, rp.Origin, create)
	must(t, err)
	proof, err := key.Assert(rp.ID, rp.Origin, get, false)
	must(t, err)
	j, err := approval.OpenJournal(state, now, "")
	must(t, err)
	defer func() { must(t, j.Close()) }()
	must(t, passkey.Finish(state, rp, passkey.Ceremony{
		ClientDataJSON: reg.ClientDataJSON, AttestationObject: reg.AttestationObject, PRFEnabled: true,
	}, passkey.Ceremony{
		ClientDataJSON: proof.ClientDataJSON, AuthenticatorData: proof.AuthenticatorData, CredentialID: proof.CredentialID,
		Signature: proof.Signature, PRFOutput: make([]byte, 32), // Synthetic PRF used only during enrollment.
	}, now))
	return key
}

func startE2EReview(t *testing.T, ctx context.Context, state string) e2eReviewBrowser {
	t.Helper()
	origin, err := localstate.Load(state)
	must(t, err)
	key := enrollE2EPasskey(t, state, origin)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { l.Close() })
	work, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- approvalserve.Run(work, approvalserve.Options{StateDir: state, Origin: origin, CheckOrigin: true,
			ListenReview: func() ([]net.Listener, error) { return []net.Listener{l}, nil }})
	}()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-done:
			must(t, err)
		case <-time.After(10 * time.Second):
			t.Error("fixture review service did not stop")
		}
	})
	untilFixture(t, "fixture review service's owner inbox", func() bool {
		b, err := actsocket.Call(ctx, state, approval.Object{"op": "playbook-inbox"}, 0)
		if err != nil {
			return false
		}
		reply, err := approval.ParseObject(b)
		return err == nil && reply["error"] == nil && reply["review_origin"] == origin.URL()
	})
	jar, err := cookiejar.New(nil)
	must(t, err)
	b := e2eReviewBrowser{address: "http://" + l.Addr().String(), key: key, client: &http.Client{
		Jar: jar, Transport: &http.Transport{}, Timeout: 90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	t.Cleanup(b.client.CloseIdleConnections)
	page := b.request(t, http.MethodGet, "/sign-in", nil, http.StatusOK)
	b.request(t, http.MethodPost, "/sign-in", b.assertion(t, page, "sign-in"), http.StatusSeeOther)
	page = b.request(t, http.MethodGet, "/settings", nil, http.StatusOK)
	b.csrf = e2ePageValue(t, page, `name="csrf" value="`, `"`)
	return b
}

func (b e2eReviewBrowser) confirm(t *testing.T, path string, form url.Values, success string) {
	t.Helper()
	form.Set("csrf", b.csrf)
	page := b.request(t, http.MethodPost, path, form, http.StatusOK)
	proof := b.assertion(t, page, "playbook")
	proof.Set("csrf", b.csrf)
	// The review handler maps the real Signal client's result, not a receipt
	// body parsed by the test. In particular, a replayed 200 is not success.
	page = b.request(t, http.MethodPost, "/playbook/confirm", proof, http.StatusOK)
	if !strings.Contains(page, `<p role="status">`+success+`</p>`) {
		t.Fatalf("%s: expected Beacon's confirmed result", path)
	}
}

func (b e2eReviewBrowser) assertion(t *testing.T, page, kind string) url.Values {
	t.Helper()
	var options struct{ Nonce, ID, Challenge, RPID string }
	must(t, json.Unmarshal([]byte(e2ePageValue(t, page, `id="`+kind+`-options">`, `</script>`)), &options))
	enc := base64.RawURLEncoding
	if options.Nonce == "" || options.ID != enc.EncodeToString(b.key.ID) || options.RPID != "localhost" {
		t.Fatal("review challenge did not select the enrolled test passkey")
	}
	challenge, err := enc.DecodeString(options.Challenge)
	must(t, err)
	a, err := b.key.Assert(options.RPID, approval.LocalOrigin, challenge, true)
	must(t, err)
	return url.Values{"nonce": {options.Nonce}, "credential_id": {enc.EncodeToString(a.CredentialID)},
		"client_data_json": {enc.EncodeToString(a.ClientDataJSON)}, "authenticator_data": {enc.EncodeToString(a.AuthenticatorData)},
		"signature": {enc.EncodeToString(a.Signature)}}
}

func e2ePageValue(t *testing.T, page, start, end string) string {
	t.Helper()
	_, rest, found := strings.Cut(page, start)
	value, _, closed := strings.Cut(rest, end)
	if !found || !closed || value == "" {
		t.Fatalf("review page is missing %s", start)
	}
	return value
}

func (b e2eReviewBrowser) request(t *testing.T, method, path string, form url.Values, status int) string {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, b.address+path, strings.NewReader(form.Encode()))
	must(t, err)
	r.Host = approval.LocalHost
	if method == http.MethodPost {
		r.Header.Set("Origin", approval.LocalOrigin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	res, err := b.client.Do(r)
	must(t, err)
	defer res.Body.Close()
	if res.StatusCode != status {
		t.Fatalf("%s %s returned HTTP %d, want %d", method, path, res.StatusCode, status)
	}
	page, err := io.ReadAll(res.Body)
	must(t, err)
	return string(page)
}
