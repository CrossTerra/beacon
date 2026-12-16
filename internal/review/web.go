// Package review serves approval pages on the service's canonical loopback origin.
package review

import (
	"bytes"
	"context"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/personal"
	"github.com/CrossTerra/beacon/internal/service"
)

//go:embed templates/*.html static/beacon.css static/passkey.js static/approve-all.js static/sign-in.js
//go:embed static/refresh.js static/row-preview.js static/beacon.webmanifest static/beacon-192.png static/beacon-512.png
//go:embed static/playbook-selection.js static/row-review.js
var assets embed.FS

var pages = template.Must(template.New("review").Funcs(template.FuncMap{
	"visible": visibleText, "action": actionName, "proposalTitle": proposalTitle,
	"feedText":  approval.StripDisplayControls,
	"shownTime": func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"feedTime":  exactFeedTime, "timelineState": proposalStateLabel,
	"fyiCount":   func(inbox approval.PlaybookInbox) int { return len(inbox.FYIs) + inbox.MoreFYIs },
	"draftTitle": draftTitle, "draftControls": draftControls,
	"slotStatus": keychain.ActionSlotStatusLabel,
}).ParseFS(assets, "templates/*.html"))

// The journal can durably expire stale proposals as part of taking a view.
type proposals interface {
	Get(string, time.Time) (approval.View, <-chan struct{}, error)
	Pending(time.Time) ([]approval.Proposal, error)
	Incoming(time.Time) (approval.IncomingSnapshot, error)
	Decline(id, note string, at time.Time) error
}

type Site struct {
	origin             approval.Origin
	journal            proposals
	state              string
	actions            Actions
	mergeLabels        *approval.MergeLabels
	questions          func() ([]approval.OpenQuestion, bool) // background snapshot, not a provider call
	questionCapability approval.CapabilityGate
	releaseFYIs        func(context.Context) ([]approval.ReleaseFYI, error)
	sendAnswer         func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult
	removeQuestion     func(string)
	playbook           *Playbook
	personal           personal.Store
	playbookBusy       chan struct{} // preparation only; preview waiters share a service fetch
	sentSource         SentSource
	sentHistory        sentHistoryReader // serialized by sentScan
	sentScan           sync.Mutex
	now                func() time.Time
	sessions           sessions
	// Session-only handlers retain a read lease through their action/response.
	// Revocation takes the write lease, then sessions.mu. Resolvers release
	// the read lease after the initial check and recheck at publication.
	sessionRequests sync.RWMutex
	sessionLog      *log.Logger
	signIns         map[string]signInChallenge // guarded by sessions.mu; never an approval hold
	questionHolds   map[string]questionHold    // guarded by sessions.mu, at most one per session
	workLoopHolds   map[string]workLoopHold    // guarded by sessions.mu, at most one per session
	playbookHolds   map[string]playbookHold    // guarded by sessions.mu, at most one per session
	personalHolds   map[string]personalHold    // guarded by sessions.mu, at most one per session
	google          *GoogleSettings
	googleDevices   map[string]googleDevice // guarded by sessions.mu, at most one check per passkey session
	googlePending   *googleSetup            // guarded by sessions.mu, at most one across all sessions
	googleWorking   bool                    // guarded by sessions.mu; canceled vault work must finish before restarting
	googleOps       sync.Mutex              // serializes starting setup, saving, and disconnecting
	held            map[string]held
	readHeld        func() (*service.Held, error) // test seam; nil uses heldItems
	closing         bool                          // guarded by sessions.mu, alongside held
	diagnostics     passkeyDiagnostics
	mac             bool
	preparing       sync.Mutex
	confirming      sync.Mutex // one playbook confirmation, reserved before consuming its assertion
	prepareTimeout  time.Duration
}

func New(origin approval.Origin, j proposals, now func() time.Time) *Site {
	if now == nil {
		now = time.Now
	}
	return &Site{origin: origin, journal: j, now: now, mac: runtime.GOOS == "darwin", prepareTimeout: prepareDeadline, sessions: sessions{
		codes: make(map[string]time.Time), active: make(map[string]session),
	}}
}

// SetState loads the private state directory before serving. Set diagnostics first.
func (s *Site) SetState(dir string) {
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	s.state = dir
	clear(s.sessions.active)
	if dir != "" {
		s.loadSessions(dir)
	}
}

const tailLogin = "Tailscale-User-Login"

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.headers(w.Header())
	// Ignore forwarding headers. Only the kernel's remote address and the configured origin count.
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(peer).IsLoopback() || r.URL.IsAbs() || r.URL.Host != "" ||
		!strings.HasPrefix(r.URL.Path, "/") {
		http.Error(w, "request refused", http.StatusForbidden)
		return
	}
	login := r.Header.Values(tailLogin)
	if r.Host == googleDeviceHost && r.URL.Path == googleDevicePath && len(login) == 0 && s.origin.Secure() && s.google != nil {
		s.confirmGoogleDevice(w, r)
		return
	}
	if s.origin.Secure() && r.Host == approval.LocalHost && r.Method == http.MethodGet && len(login) == 0 {
		// Old bookmarks only. Do not inspect cookies or forward a query (which can contain a code).
		http.Redirect(w, r, s.origin.URL()+r.URL.EscapedPath(), http.StatusFound)
		return
	}
	if r.Host != s.origin.Host() || s.origin.Secure() && (len(login) != 1 || login[0] != s.origin.TailscaleLogin()) ||
		!s.origin.Secure() && len(login) != 0 {
		http.Error(w, "request refused", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/passkeys/new" || r.URL.Path == "/passkeys" || r.URL.Path == "/passkeys/report") {
		if !s.allowOrigin(r) {
			http.Error(w, "form refused", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/passkeys/report" {
			s.registrationReport(w, r)
		} else {
			s.register(w, r)
		}
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/sign-in" {
		s.finishSignIn(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/window/") && !s.canOpenWindow() {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost {
		if !s.allowForm(w, r) {
			http.Error(w, "form refused", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/sign-out" {
			s.signOut(w, r)
			return
		}
		// Peek before any session bookkeeping: a busy refusal changes nothing.
		if operation, ok := dispatcherRoutes[r.URL.Path]; ok && s.actions.DispatcherBusy != nil && s.actions.DispatcherBusy() {
			if err := s.peekSession(r); err != nil {
				http.Error(w, "form refused", sessionErrorStatus(err, http.StatusForbidden))
				return
			}
			dispatcherBusy(rowWriter(w, r, s.now), r, operation)
			return
		}
		// These routes make a second, locked session check before publishing
		// a challenge or committing approval. Do not lock around their preflights.
		var sess session
		var err error
		switch r.URL.Path {
		case "/freeze", "/window/prepare", "/settings/begin", "/approve", "/window/approve", "/questions/answer", "/work-loop/message/prepare", "/work-loop/message/send", "/playbook/prepare", "/playbook/confirm", playbookDeclinePath, playbookWithdrawPath, playbookRestorePath + "/prepare", playbookOwnersPath + "/prepare", releaseFYIDetailPath, "/settings/google/verify", "/settings/google/disconnect":
			sess, err = s.lookupSessionWithReadLease(r)
		default:
			s.sessionRequests.RLock()
			defer s.sessionRequests.RUnlock()
			sess, err = s.lookupSession(r)
		}
		if err != nil {
			http.Error(w, "form refused", sessionErrorStatus(err, http.StatusForbidden))
			return
		}
		w = rowWriter(w, r, s.now)
		switch r.URL.Path {
		case personalPrepare, personalConfirm:
			s.changePersonalRestriction(w, r, sess)
			return
		case "/questions/prepare":
			s.prepareAnswer(w, r, sess)
			return
		case "/questions/answer":
			s.finishAnswer(w, r, sess)
			return
		case "/playbook/prepare":
			s.preparePlaybook(w, r, sess)
			return
		case playbookDeclinePath, playbookWithdrawPath:
			s.preparePlaybookDecision(w, r, sess)
			return
		case "/playbook/confirm":
			s.finishPlaybook(w, r, sess)
			return
		case playbookRestorePath + "/prepare", playbookOwnersPath + "/prepare":
			s.preparePlaybookChange(w, r, sess)
			return
		case releaseFYIDetailPath:
			s.openReleaseFYI(w, r, sess)
			return
		case "/freeze":
			s.freeze(w, r, sess)
			return
		case "/decline":
			s.decline(w, r)
			return
		case "/approve":
			s.consume(w, r, approveOneOrBatch)
			return
		case "/window/prepare":
			s.prepareWindow(w, r)
			return
		case "/window/approve":
			s.consume(w, r, approveWindow)
			return
		case "/window/cancel":
			s.beginSelection(r)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		case "/window/retry":
			s.retryWindow(w, r, sess)
			return
		case "/window/end":
			s.endWindow(w, r)
			return
		case "/read-back":
			s.readBack(w, r, sess)
			return
		case "/stop-run":
			s.stopRun(w, r)
			return
		case "/settings/begin", "/settings/save":
			s.changeCredentials(w, r)
			return
		case "/work-loop/message/prepare":
			s.prepareWorkLoopMessage(w, r, sess)
			return
		case "/work-loop/message/send":
			s.sendWorkLoopMessage(w, r, sess)
			return
		case "/work-loop/start":
			s.startWorkLoop(w, r)
			return
		case "/work-loop/stop":
			s.stopWorkLoop(w, r)
			return
		case "/permit/allow":
			s.allowPermitByClick(w, r, sess)
			return
		case "/settings/command-rules/remove":
			s.removeCommandRule(w, r)
			return
		case "/settings/google/start", "/settings/google/verify", "/settings/google/save", "/settings/google/disconnect", "/settings/google/disconnect-confirm", "/settings/google/cancel":
			s.googlePost(w, r, sess)
			return
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	switch r.URL.Path {
	case "/static/passkey.js", "/static/approve-all.js", "/static/sign-in.js", "/static/refresh.js", "/static/row-preview.js", "/static/row-review.js", "/static/playbook-selection.js":
		serveAsset(w, r, "text/javascript; charset=utf-8")
		return
	case "/static/beacon.css":
		serveAsset(w, r, "text/css; charset=utf-8")
		return
	case "/static/beacon.webmanifest":
		serveAsset(w, r, "application/manifest+json")
		return
	case "/static/beacon-192.png", "/static/beacon-512.png":
		serveAsset(w, r, "image/png")
		return
	case "/sign-in":
		s.showSignIn(w, r, http.StatusOK, "/", false)
		return
	case "/passkeys/new":
		render(w, "register", http.StatusOK, nil)
		return
	case "/open":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.open(w, r)
		return
	case "/sent":
		s.sent(w, r)
		return
	case "/":
		s.homeRoute(w, r)
		return
	case approval.ReleaseFYIPath:
		s.showReleaseFYIs(w, r)
		return
	case "/playbook/" + approval.PlaybookOrg, "/playbook/" + approval.PlaybookEngineering:
		s.showPlaybook(w, r)
		return
	case "/playbook/mine":
		s.showOwnDrafts(w, r)
		return
	case playbookOwnersPath, playbookRestorePath:
		s.showPlaybookChange(w, r)
		return
	case "/settings":
		s.showSettings(w, r)
		return
	case "/work-loop":
		s.showWorkLoop(w, r)
		return
	}
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	sess, err := s.lookupSession(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	at := s.now()
	switch r.URL.Path {
	case releaseFYIDetailPath:
		s.showReleaseFYIDetail(w, r, sess)
		return
	case "/settings/google":
		s.googlePage(w, sess)
		return
	}
	s.detail(w, r, sess, at)
}

func serveAsset(w http.ResponseWriter, r *http.Request, mediaType string) {
	b, err := assets.ReadFile(strings.TrimPrefix(r.URL.Path, "/"))
	if err != nil {
		http.Error(w, "asset unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method == http.MethodGet {
		w.Write(b)
	}
}

func (s *Site) readSessionError(w http.ResponseWriter, r *http.Request, err error) {
	if err == errUnsignedSession {
		s.showSignIn(w, r, http.StatusUnauthorized, signInPath(r.URL), false)
	} else {
		http.Error(w, "session unavailable", http.StatusServiceUnavailable)
	}
}

func (s *Site) headers(h http.Header) {
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; manifest-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	// same-origin, not no-referrer: under no-referrer a browser sends `Origin: null` on a form POST, which
	// allowForm refuses. Referrers still never leave the origin.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	if s.origin.Secure() {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Site) allowOrigin(r *http.Request) bool {
	origin := r.Header.Values("Origin")
	return len(origin) == 1 && origin[0] == s.origin.URL()
}

// A present Origin must match exactly; Fetch Metadata is a fallback only for an absent Origin.
func (s *Site) allowForm(w http.ResponseWriter, r *http.Request) bool {
	if origin := r.Header.Values("Origin"); len(origin) != 0 {
		if len(origin) != 1 || origin[0] != s.origin.URL() {
			return false
		}
	} else if site := r.Header.Values("Sec-Fetch-Site"); len(site) != 1 || site[0] != "same-origin" {
		return false
	}
	value := sessionID(r, s.origin)
	if value == "" {
		return false
	}
	limit := int64(16 << 10)
	if r.URL.Path == "/decline" {
		// A 4,000-scalar note can take 48,000 bytes when form-encoded.
		limit = 64 << 10
	} else if r.URL.Path == "/questions/prepare" {
		limit = 160 << 10 // four 4,000-UTF-16-unit answers, URL-encoded
	} else if r.URL.Path == "/work-loop/message/prepare" {
		limit = 64 << 10 // a 4,000-character message, URL-encoded
	} else if r.URL.Path == "/questions/answer" || r.URL.Path == "/playbook/confirm" || r.URL.Path == personalConfirm || r.URL.Path == "/work-loop/message/send" {
		limit = 40 << 10 // same assertion fields as passkey sign-in, plus CSRF
	} else if r.URL.Path == "/settings/google/start" {
		limit = 32 << 10 // URL-encoded Desktop client JSON
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if r.ParseForm() != nil {
		return false
	}
	csrf := r.PostForm["csrf"]
	return len(csrf) == 1 && subtle.ConstantTimeCompare([]byte(csrf[0]), []byte(csrfToken(value))) == 1
}

func (s *Site) open(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	codes := q["code"]
	if err != nil || len(q) != 1 || len(codes) != 1 || len(codes[0]) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		s.showSignIn(w, r, http.StatusUnauthorized, "/", true)
		return
	}
	id, at, status := s.exchange(codes[0], browserLabel(r.UserAgent()))
	if status != http.StatusSeeOther {
		s.showSignIn(w, r, status, "/", true)
		return
	}
	s.redirectSession(w, id, "/", at, sessionLife) // remove the now-used code from the address bar
}

func render(w http.ResponseWriter, name string, status int, model any) bool {
	name, model = rowTemplate(w, name, status, model)
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, model); err != nil {
		http.Error(w, "page unavailable", http.StatusInternalServerError)
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	io.Copy(w, &buf)
	return true // Rendering succeeded; a client disconnect while writing does not change the decision.
}
