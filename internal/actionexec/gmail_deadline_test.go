//go:build goexperiment.synctest

package actionexec

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestGmailSendDeadlineIndependentOfPreparation(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		finalRead, send, caller time.Duration
		want                    string
	}{
		{"full send allowance", 3 * time.Second, 13 * time.Second, 0, "executed"},
		{"preparation still bounded", 5 * time.Second, 0, 0, "failed"},
		{"send still bounded", 3 * time.Second, gmailSendDeadline + time.Second, 0, "outcome_unknown"},
		{"caller bounds send", 3 * time.Second, 5 * time.Second, 14 * time.Second, "outcome_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			noGoogleError(t, os.Chmod(dir, 0o700))
			synctest.Run(func() {
				f := &gmailFake{t: t, mode: "success", at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
				h := f.handler(t)
				j, err := approval.OpenJournal(dir, f.at, "")
				noGoogleError(t, err)
				defer j.Close()
				v := f.start(t, h, j)
				token, err := h.Unlock(v.Frozen, make([]byte, 32))
				noGoogleError(t, err)
				started := time.Now()
				var attempts int
				transport := h.g.http.Transport
				h.g.http.Transport = tripFunc(func(r *http.Request) (*http.Response, error) {
					var delay time.Duration
					switch {
					case r.URL.Host == "oauth2.googleapis.com" && attempts == 0:
						delay = 4 * time.Second // both refreshes together consume 8s
					case strings.HasSuffix(r.URL.Path, "/threads/ab"):
						delay = tc.finalRead
					case strings.HasSuffix(r.URL.Path, "/messages/send"):
						attempts++
						delay = tc.send
						deadline, ok := r.Context().Deadline()
						want := started.Add(8*time.Second + tc.finalRead + gmailSendDeadline)
						if tc.caller != 0 && started.Add(tc.caller).Before(want) {
							want = started.Add(tc.caller)
						}
						if !ok || !deadline.Equal(want) {
							t.Errorf("send deadline %v, want %v", deadline, want)
						}
					}
					if delay != 0 {
						select {
						case <-time.After(delay):
						case <-r.Context().Done():
							return nil, r.Context().Err()
						}
					}
					return transport.RoundTrip(r)
				})
				ctx := t.Context()
				if tc.caller != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.caller)
					defer cancel()
				}
				// A timed-out POST gets read-back. Give that fake an empty history.
				if tc.want == "outcome_unknown" {
					f.mode = "negative"
				}
				noGoogleError(t, h.Run(ctx, j, v, token))
				out, _, err := j.Get(v.ID, f.at)
				noGoogleError(t, err)
				if out.Status != tc.want || attempts > 1 || (attempts == 0) != (tc.want == "failed") || f.sends != map[string]int{"executed": 1}[tc.want] {
					t.Fatalf("got status %s, POST attempts %d, accepted by fake %d; want %s", out.Status, attempts, f.sends, tc.want)
				}
			})
		})
	}
}
