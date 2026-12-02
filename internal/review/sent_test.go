package review

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/outbox"
)

const sentEventID = "evt_01m6a6ft00e40r2081040g2083"

func sentFixture(t *testing.T, tailnet bool, now func() time.Time) (*Site, *outbox.Outbox) {
	t.Helper()
	s, _ := site(t, tailnet, now)
	dir := filepath.Join(privateTempDir(t), "collector")
	o, err := outbox.Open(dir, now)
	must(t, err)
	t.Cleanup(func() { must(t, o.Close()) })
	s.SetSentSource(SentSource{Dir: dir, SignalURL: "https://signal.example.test"})
	return s, o
}

func TestSentToSignalListAndExactDetail(t *testing.T) {
	at := start
	s, o := sentFixture(t, false, func() time.Time { return at })
	cookie := signIn(t, s)
	const body = ` {"type":"gmail.received", "open":{}, "to":["@person"], "sealed":{"level":"owner+agents","open":{"title":"<img src=x onerror=evil()> & Q4"},"title":"Reply received","body":"</code><script>evilBody()</script>\nsecond line"}} `
	must(t, o.AppendDecided(outbox.Event, "gmail:mail:1", "gmail:person:thread:1", `review"<rule>`, []byte(body), []byte(`{"local":"never-render-decision"}`)))
	at = at.Add(time.Minute)
	must(t, o.Mark("gmail:mail:1", outbox.Sent, sentEventID, 201, "", ""))
	must(t, o.Append(outbox.Event, "slack:message:1", "slack:channel:1", "forward-slack", []byte(`{"type":"slack.mention","open":{"title":"Slack topic"},"to":["@person"],"body":"refused body"}`)))
	at = at.Add(time.Minute)
	must(t, o.Mark("slack:message:1", outbox.Rejected, sentEventID, 409, "conflict", `<script>private refusal</script>`))
	must(t, o.Append(outbox.Event, "calendar:meeting:1", "calendar:person:1", "forward-calendar", []byte(`{"type":"calendar.created","sealed":{"level":"owner","open":{"title":"Private meeting"}},"body":"pending body"}`)))
	must(t, o.Append(outbox.Lease, "lease:1", "beacon:lease:person", "lease", []byte(`{"title":"maintenance only"}`)))

	home := getPage(t, s, cookie, "/")
	assertContains(t, home, `<a href="/#incoming" aria-current="page">Incoming</a>`, `<a href="/sent">Sent to Signal</a>`)
	if strings.Contains(home, "Private meeting") {
		t.Fatal("Incoming includes collector content")
	}
	list := getPage(t, s, cookie, "/sent")
	assertContains(t, list, `Private meeting`, `sealed: owner</strong>`, `sealed: owner&#43;agents`, `Slack topic`, `Refused`, `Pending`, `Sent`,
		`&lt;img src=x onerror=evil()&gt; &amp; Q4`, `Source: <bdi>Gmail</bdi>`, `review&#34;&lt;rule&gt;`,
		`Opened an ask: Yes`, `Ask requested: Yes`, `Ask requested: No`, `Delivery recorded: <time datetime="`+start.Add(time.Minute).Format(time.RFC3339)+`"`,
		`href="https://signal.example.test/e/`+sentEventID+`" rel="noreferrer"`)
	for _, hidden := range []string{"<img", "<rule>", "private refusal", "evilBody", "refused body", "pending body", "never-render-decision", "maintenance only"} {
		if strings.Contains(list, hidden) {
			t.Errorf("list unexpectedly contains %q", hidden)
		}
	}
	if strings.Count(list, `Open in Signal`) != 1 {
		t.Fatal("only the accepted request should link to Signal")
	}
	links := sentLinks.FindAllStringSubmatch(list, -1)
	if len(links) != 3 || strings.Index(list, "Private meeting") > strings.Index(list, "Slack topic") || strings.Index(list, "Slack topic") > strings.Index(list, "Q4") {
		t.Fatal("unexpected list order or number of items")
	}
	detail := getPage(t, s, cookie, links[2][1])
	assertOutputOmits(t, detail, refreshScript, `http-equiv="refresh"`)
	assertContains(t, detail, `This is exactly what Signal received`, `&lt;/code&gt;&lt;script&gt;evilBody()&lt;/script&gt;`)
	_, content, _ := strings.Cut(detail, "<pre><code>")
	got, _, _ := strings.Cut(content, "</code></pre>")
	if html.UnescapeString(got) != body || strings.Contains(detail, `<script>evilBody`) || strings.Contains(detail, "never-render-decision") {
		t.Fatal("detail changed the request or rendered unescaped/non-wire text")
	}
	refused := getPage(t, s, cookie, links[1][1])
	assertContains(t, refused, "Signal refused it", "refused body")
	if strings.Contains(refused, "private refusal") || strings.Contains(refused, "Opened an ask") || strings.Contains(refused, "Open in Signal") {
		t.Fatal("refusal detail includes private error text or implies acceptance")
	}
	pending := getPage(t, s, cookie, links[0][1])
	assertContains(t, pending, "Exact request queued for Signal", "may not have received", "pending body")
}

var sentLinks = regexp.MustCompile(`href="(/sent\?item=[0-9]+)"`)
var sentOlder = regexp.MustCompile(`href="(/sent\?end=[0-9]+&amp;before=[0-9]+)">Older items`)

func TestSentPagingPinsPrefixAcrossNewAppendsAndAnswers(t *testing.T) {
	s, o := sentFixture(t, false, func() time.Time { return start })
	cookie := signIn(t, s)
	for i := 1; i <= 27; i++ {
		must(t, o.Append(outbox.Event, fmt.Sprintf("item-%d", i), "github:fixture:1", "collect", []byte(fmt.Sprintf(`{"type":"github.review_requested","open":{"title":"item-%02d"}}`, i))))
	}
	p := getPage(t, s, cookie, "/sent")
	older := sentOlder.FindStringSubmatch(p)
	if len(older) != 2 || len(sentLinks.FindAllString(p, -1)) != sentPageSize || strings.Contains(p, "item-02") || strings.Index(p, "item-27") > strings.Index(p, "item-03") {
		t.Fatal("unexpected first page")
	}
	must(t, o.Mark("item-1", outbox.Sent, sentEventID, 201, "", ""))
	must(t, o.Append(outbox.Event, "item-28", "github:fixture:1", "collect", []byte(`{"type":"github.updated","title":"item-28"}`)))
	p = getPage(t, s, cookie, html.UnescapeString(older[1]))
	assertContains(t, p, "item-02", "item-01", "Most recent items")
	if len(sentLinks.FindAllString(p, -1)) != 2 || strings.Contains(p, "Open in Signal") || sentOlder.MatchString(p) {
		t.Fatal("older page did not preserve the recorded prefix")
	}
	for _, path := range []string{"/sent?item=0", "/sent?item=1&item=2", "/sent?item=2", "/sent?before=1&end=2", "/sent?before=1&end=99999999", "/sent?item=%3Cscript%3E"} {
		expectStatus(t, request(s, s.signedSentRequest(http.MethodGet, path, cookie)), http.StatusNotFound)
	}
}

func (s *Site) signedSentRequest(method, path string, cookie *http.Cookie) *http.Request {
	r := s.request(method, path, nil)
	r.AddCookie(cookie)
	return r
}

func TestSentRoutesRequireSameSessionAndOriginAsIncoming(t *testing.T) {
	for _, tail := range []bool{false, true} {
		s, o := sentFixture(t, tail, func() time.Time { return start })
		must(t, o.Append(outbox.Event, "one", "gmail:test:thread:1", "rule", []byte(`{"type":"gmail.received","sealed":{"level":"owner","open":{"title":"private secret"}}}`)))
		cookie := signIn(t, s)
		for _, path := range []string{"/sent", "/sent?item=1"} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := request(s, s.request(method, path, nil))
				expectStatus(t, w, http.StatusUnauthorized)
				if strings.Contains(w.Body.String(), "private secret") {
					t.Fatal("unsigned request leaked collector content")
				}
			}
			r := s.signedSentRequest(http.MethodGet, path, cookie)
			r.RemoteAddr = "192.0.2.1:4444"
			expectStatus(t, request(s, r), http.StatusForbidden)
			r = s.signedSentRequest(http.MethodGet, path, cookie)
			if tail {
				r.Header.Del(tailLogin)
			} else {
				r.Host = "attacker.example.test"
			}
			expectStatus(t, request(s, r), http.StatusForbidden)
			assertContains(t, getPage(t, s, cookie, path), "private secret")
		}
		must(t, s.SignOutAll())
		expectStatus(t, request(s, s.signedSentRequest(http.MethodGet, "/sent?item=1", cookie)), http.StatusUnauthorized)
	}
}

func TestSentLinksRequireTrustedOriginAndValidRecordedID(t *testing.T) {
	a := outbox.Attempt{State: outbox.Replayed, Body: `{"type":"github.opened","metadata":{"fields":{"url":"https://wrong.example.test"}}}`, EventID: sentEventID}
	for _, base := range []string{"", "http://localhost:1234", "https://user:pass@signal.example.test", "https://signal.example.test/?x=1", "javascript:evil()"} {
		if row := sentItem(a, start, base); row.SignalLink != "" || row.State != "Sent" {
			t.Errorf("unexpected link or state with base %q", base)
		}
	}
	a.EventID = "../../elsewhere?secret=1"
	if row := sentItem(a, start, "https://signal.example.test"); row.SignalLink != "" {
		t.Fatal("linked an invalid recorded event ID")
	}
}

func TestSentCapsListTitlesShowsInvisibleCharactersAndNoticesCorruptTail(t *testing.T) {
	s, o := sentFixture(t, false, func() time.Time { return start })
	cookie := signIn(t, s)
	title := strings.Repeat("é", 200)
	body := `{"type":"gmail.received","open":{"title":"` + title + `TAIL"},"body":"before` + "\u202e" + `after"}`
	must(t, o.Append(outbox.Event, "one", "gmail:test:thread:1", "rule", []byte(body)))
	f, err := os.OpenFile(filepath.Join(s.sentSource.Dir, outbox.FileName), os.O_WRONLY|os.O_APPEND, 0)
	must(t, err)
	_, err = f.WriteString("not a valid record\n")
	must(t, f.Close())
	must(t, err)
	list := getPage(t, s, cookie, "/sent")
	assertContains(t, list, title+"…", "The last outbox record could not be read and was skipped")
	if strings.Contains(list, "TAIL") || strings.Contains(list, "not a valid record") {
		t.Fatal("list showed the overlong title or corrupt record")
	}
	detail := html.UnescapeString(getPage(t, s, cookie, "/sent?item=1"))
	assertContains(t, detail, title+"TAIL", "before⟨U+202E⟩after")
	if strings.Contains(detail, "\u202e") {
		t.Fatal("raw bidi override in detail response")
	}
}

type pausedSentHistory struct {
	sentHistoryReader
	started, resume chan struct{}
}

func (p pausedSentHistory) Attempt(ctx context.Context, dir string, id int64) (outbox.Attempt, error) {
	close(p.started)
	select {
	case <-p.resume:
	case <-ctx.Done():
		return outbox.Attempt{}, ctx.Err()
	}
	return p.sentHistoryReader.Attempt(ctx, dir, id)
}

func TestSentRechecksRevocationAfterUnlockedRead(t *testing.T) {
	s, o := sentFixture(t, false, func() time.Time { return start })
	must(t, o.Append(outbox.Event, "one", "gmail:test:thread:1", "rule", []byte(`{"type":"gmail.received","sealed":{"level":"owner","body":"private request"}}`)))
	cookie := signIn(t, s)
	started, resume := make(chan struct{}), make(chan struct{}, 1)
	t.Cleanup(func() { close(resume) })
	s.sentHistory = pausedSentHistory{s.sentHistory, started, resume}
	path := "/sent?item=1"
	// An unsigned request must never enter the reader at all.
	expectStatus(t, request(s, s.request(http.MethodGet, path, nil)), http.StatusUnauthorized)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- request(s, s.signedSentRequest(http.MethodGet, path, cookie)) }()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("signed-in request never entered the reader")
	}
	revoked := make(chan error, 1)
	go func() { revoked <- s.SignOutAll() }()
	select {
	case err := <-revoked:
		must(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("revocation waited for the outbox read")
	}
	resume <- struct{}{}
	w := <-done
	expectStatus(t, w, http.StatusUnauthorized)
	if strings.Contains(w.Body.String(), "private request") {
		t.Fatal("in-flight read published a request after session revocation")
	}
}
