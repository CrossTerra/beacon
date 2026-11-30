package review

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const declineFormAction = `action="/decline"`

func reviewForm(s *Site, cookie *http.Cookie, path, id string, notes ...string) *httptest.ResponseRecorder {
	v := url.Values{"csrf": {s.sessions.active[cookie.Value].csrf}, "id": {id}, "note": notes}
	r := s.request(http.MethodPost, path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", s.origin.URL())
	r.AddCookie(cookie)
	return request(s, r)
}

func TestDeclineEnforcesTheUnicodeNoteLimit(t *testing.T) {
	s, j := site(t, false, nil)
	p := addPost(t, s)
	cookie := signIn(t, s)
	w := reviewForm(s, cookie, "/decline", p.ID, strings.Repeat("界", 4_001))
	expectStatus(t, w, http.StatusBadRequest)
	if !strings.Contains(w.Body.String(), "too long") {
		t.Fatal("no explanation for refusing the note")
	}
	v, changed, err := j.Get(p.ID, start)
	must(t, err)
	if v.Status != "pending" || v.Version != p.Version {
		t.Fatal("refused note changed the proposal")
	}
	expectStatus(t, reviewForm(s, cookie, "/decline", p.ID, strings.Repeat("界", 4_000)), http.StatusSeeOther)
	select {
	case <-changed:
	default:
		t.Fatal("decline did not notify registered waiters")
	}
}

func TestOnlyPendingProposalsCanBeDeclined(t *testing.T) {
	for _, status := range []string{"approved", "started", "executed", "withdrawn", "expired", "declined"} {
		t.Run(status, func(t *testing.T) {
			at := start
			s, j := site(t, false, func() time.Time { return at })
			p := addPost(t, s)
			switch status {
			case "withdrawn":
				_, err := j.Withdraw(p.ID, "", at)
				must(t, err)
			case "expired":
				at = p.ExpiresAt
			case "declined":
				must(t, j.Decline(p.ID, "original note", at))
			default:
				f, err := approval.Freeze(p, approval.Binding{Origin: "https://slack.com", Account: "slack:user:U1",
					Destination: approval.Object{"workspace": "T1", "channel": "C1", "thread_ts": nil}}, "")
				must(t, err)
				must(t, j.Approve(f, at))
				if status != "approved" {
					_, err = j.Start(p.ID, at)
					must(t, err)
				}
				if status == "executed" {
					must(t, j.SetResult(p.ID, approval.Result{ConfirmedBy: "reply", Native: "slack:message:C1:1.000000"}, at))
				}
			}
			before, _, err := j.Get(p.ID, at)
			must(t, err)
			if before.Status != status {
				t.Fatalf("fixture status = %s, want %s", before.Status, status)
			}
			cookie := signIn(t, s)
			r := s.request(http.MethodGet, "/p/"+p.ID, nil)
			r.AddCookie(cookie)
			w := request(s, r)
			expectStatus(t, w, http.StatusOK)
			if strings.Contains(w.Body.String(), declineFormAction) {
				t.Fatal("non-pending detail shows Decline")
			}
			w = reviewForm(s, cookie, "/decline", p.ID, "new note")
			expectStatus(t, w, http.StatusConflict)
			if !strings.Contains(w.Body.String(), "proposal is no longer pending") {
				t.Fatal("no explanation for refusing the decline")
			}
			after, _, err := j.Get(p.ID, at)
			must(t, err)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("refused decline changed the proposal")
			}
		})
	}
}

func TestDeclineReleasesFrozenReview(t *testing.T) {
	for _, duringResolve := range []bool{false, true} {
		name := "held"
		if duringResolve {
			name = "resolving"
		}
		t.Run(name, func(t *testing.T) {
			s, cookie, key, prf := registeredPreview(t)
			defer clear(prf)
			j := s.journal.(*approval.Journal)
			p, err := j.Add(approval.Request{Type: approval.Run, Agent: "fixture", Reason: "fixture", Params: approval.Object{
				"checkout": "test", "model": "test/model", "prompt": "fixture",
			}}, approval.PeerLabel{RunID: "run_01m7wyd4m0f858m2ga1850m2ga"}, s.now())
			must(t, err)
			other := signIn(t, s)
			pin := new(fixturePin)
			s.SetActions(Actions{Resolve: func(context.Context, approval.Proposal) (approval.Resolved, error) {
				if duringResolve {
					expectStatus(t, reviewForm(s, other, "/decline", p.ID), http.StatusSeeOther)
				}
				return approval.Resolved{Binding: approval.Binding{Account: "macos:user:fixture", Destination: approval.Object{
					"checkout_id": "vol:1/inode:2", "branch": "main",
				}}, Pin: pin}, nil
			}})
			w := reviewForm(s, cookie, "/freeze", p.ID)
			if duringResolve {
				expectStatus(t, w, http.StatusConflict)
				if strings.Contains(w.Body.String(), declineFormAction) {
					t.Fatal("refused review still shows Decline")
				}
			} else {
				expectStatus(t, w, http.StatusOK)
				page := w.Body.String()
				_, decline, found := strings.Cut(page, declineFormAction)
				if !found || !strings.Contains(decline, `value="`+p.ID+`"`) || !strings.Contains(page, "Approve with passkey") {
					t.Fatal("review does not offer both controls for the proposal")
				}
				opts := ceremonyOptions(t, page)
				expectStatus(t, reviewForm(s, other, "/decline", p.ID), http.StatusSeeOther)
				postApproval(t, s, cookie, key, prf, opts.Nonce, opts.Challenge, http.StatusConflict)
			}
			if pin.closed != 1 || len(s.held) != 0 {
				t.Fatal("decline left a frozen review or failed to release its pin")
			}
		})
	}
}
