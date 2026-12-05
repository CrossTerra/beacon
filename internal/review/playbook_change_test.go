package review

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestPlaybookChangeHoldStartsAfterReadAndNeverUsesWindow(t *testing.T) {
	const owner = "act_01m6a6ft00e40r2081040g2081"
	const other = "act_01m6a6ft00e40r2081040g2082"
	const base = "evt_01m0000000e008000000000001"
	at := start
	s, open, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	windowMerge(t, j)
	state := approval.PlaybookOwnerList{Base: base, Owners: []string{owner, other}}
	restore := approval.PlaybookRestoreReview{Scope: "org", Current: 1, Base: base, Hash: "sha256:" + strings.Repeat("1", 64)}
	advance := func() { at = at.Add(approval.PlaybookDraftTimeout - time.Second); s.ExpireChallenges(at) }
	var sends []string
	s.SetPlaybook(Playbook{
		Restore: func(_ context.Context, _ string, _ int64, _, _ string, fresh bool) (approval.PlaybookRestoreReview, error) {
			if !fresh {
				t.Error("expected fresh restore review")
			}
			advance()
			return restore, nil
		},
		Owners: func(_ context.Context, scope, op, person, _ string, fresh bool) (approval.PlaybookOwnerReview, error) {
			if !fresh {
				t.Error("expected fresh owner list")
			}
			advance()
			return state.Change(scope, op, person)
		},
		ConfirmChange: func(f approval.FrozenPlaybookChange, _ []byte, _ time.Time) approval.PlaybookChangeResult {
			sends = append(sends, f.Kind())
			return approval.PlaybookChangeResult{Result: approval.PlaybookPublished}
		},
	})
	page := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	assertOutputOmits(t, page, "Restore release", "Add owner", "Remove owner", "mark as read")
	window := ceremonyOptions(t, page)
	postAssertion(t, s, cookie, key, prf, "/window/approve", window.Nonce, window.Challenge, 200)
	for _, scope := range []string{"org", "role:engineering"} {
		for _, op := range []string{"add", "remove"} {
			id := other
			if op == "add" {
				id = "act_01m6a6ft00e40r2081040g2083"
			}
			change, err := state.Change(scope, op, id)
			must(t, err)
			form := url.Values{"scope": {scope}, "op": {op}, "person": {id}, "base": {base}, "hash": {change.Hash}}
			windowForm(t, s, open, playbookOwnersPath+"/prepare", form, http.StatusForbidden)
			opts := playbookPageOptions(t, windowForm(t, s, cookie, playbookOwnersPath+"/prepare", form, 200))
			windowProof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, window.Challenge, true)
			windowForm(t, s, cookie, "/playbook/confirm", windowProof, 401)
			windowForm(t, s, cookie, "/playbook/confirm", windowProof, 409)
		}
	}
	form := url.Values{"scope": {restore.Scope}, "release": {"0"}, "base": {base}, "hash": {restore.Hash}}
	windowForm(t, s, open, playbookRestorePath+"/prepare", form, http.StatusForbidden)
	opts := playbookPageOptions(t, windowForm(t, s, cookie, playbookRestorePath+"/prepare", form, 200))
	windowForm(t, s, cookie, "/playbook/confirm", signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, window.Challenge, true), 401)
	if len(sends) != 0 {
		t.Fatal(sends)
	}
	for _, check := range []struct {
		wait   time.Duration
		status int
	}{{playbookLife - time.Nanosecond, 200}, {playbookLife, 409}} {
		opts := playbookPageOptions(t, windowForm(t, s, cookie, playbookRestorePath+"/prepare", form, 200))
		at = at.Add(check.wait)
		proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
		windowForm(t, s, cookie, "/playbook/confirm", proof, check.status)
		windowForm(t, s, cookie, "/playbook/confirm", proof, 409)
	}
	if len(sends) != 1 || sends[0] != "playbook.restored" {
		t.Fatal(sends)
	}
}
