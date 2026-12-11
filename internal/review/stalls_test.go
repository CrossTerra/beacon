package review

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/service"
	"golang.org/x/sys/unix"
)

type recordAnswer approval.RecordAnswer

func (a recordAnswer) PostRecord(context.Context, []byte) approval.RecordAnswer {
	return approval.RecordAnswer(a)
}

func needsYouRow(t *testing.T, page, id string) string {
	t.Helper()
	_, row, ok := strings.Cut(page, `id="row-`+id+`"`)
	if !ok {
		return ""
	}
	row, _, _ = strings.Cut(row, "</details>")
	return row
}

func TestNeedsYouShowsBlockedRecordDeliveryUntilResumed(t *testing.T) {
	at := start.Add(time.Hour)
	s, j := site(t, false, func() time.Time { return at })
	cookie := signIn(t, s)
	proposeRun(t, j, "fixture-private-checkout", start)
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "record-delivery"); row != "" {
		t.Fatalf("delivery row before any stop: %s", row)
	}
	stoppedAt := start.Add(30 * time.Minute)
	j.SetWindowClock(func() time.Time { return stoppedAt })
	who := approval.SignalIdentity{Person: "act_01m6a6ft00e40r2081040g2081", Handle: "fixture"}
	out, err := j.Drain(t.Context(), who, recordAnswer{Stopped: "refused:400:/metadata/fixture-server-text"})
	must(t, err)
	if out.Stopped == "" {
		t.Fatal("fixture refusal did not stop delivery")
	}
	row := needsYouRow(t, getPage(t, s, cookie, "/"), "record-delivery")
	assertContains(t, row, "Record delivery to Signal is blocked", "at app.action.proposed · agent.run · refused with HTTP 4xx",
		stoppedAt.Format(time.RFC3339), "<code>beacon act resume-delivery</code>", "<strong>Blocked</strong>",
		"proxy", "only once the cause is understood", "<li>Record type: app.action.proposed</li>", "<li>Action: agent.run</li>",
		"<li>How it stopped: refused with HTTP 4xx</li>", "<li>Stopped at: "+stoppedAt.Format(time.RFC3339)+"</li>")
	assertOutputOmits(t, row, "Update Signal, then", "unsupported")
	assertOutputOmits(t, row, "fixture-server-text", "refused:", "400", "fixture-private-checkout", privatePrompt, "act_01m6a6ft00e40r2081040g2081")

	must(t, j.ResumeDelivery())
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "record-delivery"); row != "" {
		t.Fatalf("delivery row after resume: %s", row)
	}
	out, err = j.Drain(t.Context(), who, recordAnswer{EventID: "evt_01m6a6ft00e81840g2081040g3"})
	must(t, err)
	if out.Sent != 1 || out.Stopped != "" {
		t.Fatalf("accepted drain = %+v", out)
	}
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "record-delivery"); row != "" {
		t.Fatalf("delivery row after acceptance: %s", row)
	}
}

func TestDeliveryRowSaysHowItStopped(t *testing.T) {
	at := start.Add(time.Hour)
	for _, tc := range []struct {
		blocked approval.BlockedDelivery
		meta    string
		text    []string
		lines   []string
	}{
		{approval.BlockedDelivery{Type: "app.action.executed", Action: approval.Merge, StoppedBy: approval.StoppedByServer, StatusClass: "4xx", Since: start},
			"at app.action.executed · github.merge · refused with HTTP 4xx", []string{"proxy", "missing Signal capability"},
			[]string{"Record type: app.action.executed", "Action: github.merge", "How it stopped: refused with HTTP 4xx",
				"Stopped at: " + start.Format(time.RFC3339)}},
		{approval.BlockedDelivery{Type: "app.window.opened", StoppedBy: approval.StoppedLocally, Since: start},
			"at app.window.opened · Beacon stopped it before sending", []string{"beacon doctor"},
			[]string{"Record type: app.window.opened", "How it stopped: Beacon stopped it before sending", "Stopped at: " + start.Format(time.RFC3339)}},
		{approval.BlockedDelivery{Type: "app.runner.finished", Action: approval.Run, StoppedBy: approval.StoppedUnknown},
			"at app.runner.finished · agent.run · how it stopped is unknown · stop time unknown", []string{"was not recorded"},
			[]string{"Record type: app.runner.finished", "Action: agent.run", "How it stopped: unknown", "Stopped at: unknown"}},
	} {
		row := deliveryRow(tc.blocked, at)
		if row.Meta != tc.meta || (row.When.UTC != "") != !tc.blocked.Since.IsZero() {
			t.Errorf("meta %q (when %+v), want %q", row.Meta, row.When, tc.meta)
		}
		assertContains(t, row.Notice.Text, tc.text...)
		// The expanded body repeats every fact, since a narrow summary line can clip them.
		if !slices.Equal(row.Notice.Lines, tc.lines) {
			t.Errorf("expanded lines %q, want %q", row.Notice.Lines, tc.lines)
		}
	}
}

func TestNeedsYouCountsHeldItemsWithoutContent(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	collector := filepath.Join(t.TempDir(), "collector")
	s.SetSentSource(SentSource{Dir: collector})
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "held-items"); row != "" {
		t.Fatalf("held row without a pass record: %s", row)
	}
	held := service.NewHeld([]service.HeldCount{
		{Source: "calendar", Reason: service.WithheldBindingMissing, Items: 1},
		{Source: "drive", Reason: service.WithheldUnrestricted, Items: 2},
		{Source: "github", Reason: service.HeldRule, Items: 3},
		{Source: "gmail", Reason: service.HeldBodyNeedsSeal, Items: 4},
		{Source: "gmail", Reason: service.WithheldUnconfirmed, Items: 5},
		{Source: "slack", Reason: service.HeldSensitiveShared, Items: 6},
		{Source: "slack", Reason: service.HeldUnlabelled, Items: 7},
	})
	must(t, service.WritePass(collector, service.Pass{At: start, Outcome: "ok", Held: held}))
	row := needsYouRow(t, getPage(t, s, cookie, "/"), "held-items")
	assertContains(t, row, "Held items · 28 not sent", "calendar 1 · drive 2 · github 3 · gmail 9 · slack 13",
		"calendar: 1, Signal pairing not verified (binding_missing)", "drive: 2, prefix not restricted in Signal (prefix_unrestricted)",
		"github: 3, held by a hold rule (hold)", "gmail: 4, a body that would leave unsealed (body_needs_seal)",
		"gmail: 5, prefix not confirmed in Beacon (prefix_unconfirmed)", "slack: 6, a private-list match on a shared subject (sensitive_shared)",
		"slack: 7, no recorded reason (a failed projection, or an older row) (unlabelled)",
		"are not sent to Signal")

	must(t, service.WritePass(collector, service.Pass{At: start, Outcome: "ok", Held: &service.Held{By: []service.HeldCount{}}}))
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "held-items"); row != "" {
		t.Fatalf("held row for an empty queue: %s", row)
	}
	must(t, os.WriteFile(filepath.Join(collector, service.PassName), []byte("not a pass record\n"), 0o600))
	page := getPage(t, s, cookie, "/")
	if row := needsYouRow(t, page, "held-items"); row != "" || !strings.Contains(page, "held items") {
		t.Fatalf("unreadable pass record was not reported as unchecked: %s", row)
	}
}

func TestNeedsYouReadsHeldCountsOutsideTheSessionLease(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	reading, release := make(chan struct{}), make(chan struct{})
	s.readHeld = func() (*service.Held, error) {
		close(reading)
		<-release
		return service.NewHeld([]service.HeldCount{{Source: "github", Reason: service.HeldRule, Items: 2}}), nil
	}
	page := make(chan int, 1)
	go func() {
		r := s.request("GET", "/", nil)
		r.AddCookie(cookie)
		page <- request(s, r).Code
	}()
	<-reading
	signedOut := make(chan error, 1)
	go func() { signedOut <- s.SignOutAll() }()
	select {
	case err := <-signedOut:
		must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled held-count read blocked revocation")
	}
	close(release)
	if code := <-page; code != http.StatusUnauthorized {
		t.Fatalf("a revoked session still rendered Needs you: %d", code)
	}
}

func TestNeedsYouReadsOnlyAPrivatePassRecord(t *testing.T) {
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	collector := filepath.Join(t.TempDir(), "collector")
	must(t, os.MkdirAll(collector, 0o700))
	s.SetSentSource(SentSource{Dir: collector})
	elsewhere := t.TempDir()
	must(t, service.WritePass(elsewhere, service.Pass{At: start, Outcome: "ok",
		Held: service.NewHeld([]service.HeldCount{{Source: "github", Reason: service.HeldRule, Items: 2}})}))
	path := filepath.Join(collector, service.PassName)
	check := func(what string) {
		t.Helper()
		done := make(chan string, 1)
		go func() { done <- getPage(t, s, cookie, "/") }()
		select {
		case page := <-done:
			if row := needsYouRow(t, page, "held-items"); row != "" || !strings.Contains(page, "held items") {
				t.Fatalf("%s: held counts were read or not reported unchecked: %s", what, row)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: reading the pass record blocked Needs you", what)
		}
	}
	must(t, os.Symlink(filepath.Join(elsewhere, service.PassName), path))
	check("symlink")
	must(t, os.Remove(path))
	must(t, unix.Mkfifo(path, 0o600))
	check("FIFO")
	must(t, os.Remove(path))
	b, err := os.ReadFile(filepath.Join(elsewhere, service.PassName))
	must(t, err)
	must(t, os.WriteFile(path, b, 0o600))
	must(t, os.Chmod(path, 0o644)) // independent of the umask
	check("shared file")
	must(t, os.Chmod(path, 0o600))
	if row := needsYouRow(t, getPage(t, s, cookie, "/"), "held-items"); !strings.Contains(row, "Held items · 2 not sent") {
		t.Fatalf("a private pass record was not read: %s", row)
	}
}

// cappedHeld is a pass record whose 64-pair cap cuts the last source mid-way: gmail's hold pair is listed,
// its prefix_unconfirmed pair is not.
func cappedHeld() *service.Held {
	counts := make([]service.HeldCount, 0, service.MaxHeldCounts+1)
	for i := range service.MaxHeldCounts - 1 {
		counts = append(counts, service.HeldCount{Source: fmt.Sprintf("source_%02d", i), Reason: service.HeldRule, Items: 1})
	}
	counts = append(counts, service.HeldCount{Source: "gmail", Reason: service.HeldRule, Items: 2},
		service.HeldCount{Source: "gmail", Reason: service.WithheldUnconfirmed, Items: 5})
	return service.NewHeld(counts)
}

func TestNeedsYouMarksAnIncompleteHeldBreakdown(t *testing.T) {
	held := cappedHeld()
	if !held.Incomplete || held.Items != service.MaxHeldCounts-1+7 {
		t.Fatalf("fixture: %+v", held)
	}
	s, _ := site(t, false, nil)
	cookie := signIn(t, s)
	collector := filepath.Join(t.TempDir(), "collector")
	s.SetSentSource(SentSource{Dir: collector})
	must(t, service.WritePass(collector, service.Pass{At: start, Outcome: "ok", Held: held}))
	row := needsYouRow(t, getPage(t, s, cookie, "/"), "held-items")
	assertContains(t, row, "Held items · 70 not sent", "breakdown incomplete · source_00 at least 1",
		"gmail at least 2", "gmail: 2, held by a hold rule (hold)",
		"Breakdown incomplete: 5 held items are not listed by source and reason.")
	// A cut source's partial subtotal is never shown as complete.
	assertOutputOmits(t, row, "· gmail 2", "gmail: 5")

	complete := service.NewHeld([]service.HeldCount{{Source: "gmail", Reason: service.HeldRule, Items: 2}})
	must(t, service.WritePass(collector, service.Pass{At: start, Outcome: "ok", Held: complete}))
	row = needsYouRow(t, getPage(t, s, cookie, "/"), "held-items")
	assertContains(t, row, "Held items · 2 not sent", "gmail 2")
	assertOutputOmits(t, row, "incomplete", "at least")
}
