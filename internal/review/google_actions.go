package review

import (
	"context"
	"net/http"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/passkey"
	"github.com/CrossTerra/beacon/internal/vault"
)

const googleSetupLife = 5 * time.Minute

type GoogleGrant interface {
	Save(context.Context, []byte) error
	Close()
}

type GoogleSettings struct {
	Account, CalendarScope string
	Connect                func(context.Context, keychain.Secret, func(bool, string) error) (GoogleGrant, error)
	Disconnect             func(context.Context) error
}

func (s *Site) SetGoogleActions(settings GoogleSettings) { s.google = &settings }

type googleSetup struct {
	selection
	id      string
	expires time.Time
	ctx     context.Context
	cancel  context.CancelFunc
	link    string
	write   bool
	grant   GoogleGrant
	err     string
}

func (s *Site) closeGoogleLocked() {
	p := s.googlePending
	if p == nil {
		return
	}
	s.googlePending = nil
	p.cancel()
	if p.grant != nil {
		p.grant.Close()
		p.grant = nil
	}
	for nonce, h := range s.held {
		if h.google == p.id {
			s.dropHeldLocked(nonce)
		}
	}
}

func (s *Site) pruneGoogleLocked(at time.Time, sid string) {
	if p := s.googlePending; p != nil {
		if _, current := s.currentSelection(p.selection, at); !current || p.sid == sid || !at.Before(p.expires) || p.ctx.Err() != nil {
			s.closeGoogleLocked()
		}
	}
}

func (s *Site) googleAllowed(w http.ResponseWriter, sess session) bool {
	if s.google == nil || s.state == "" {
		http.Error(w, "Google actions are not configured for this review origin.", http.StatusNotFound)
		return false
	}
	if sess.Kind != viaPasskey {
		http.Error(w, "Sign in with your passkey at the configured review origin.", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Site) googlePage(w http.ResponseWriter, sess session) {
	if !s.googleAllowed(w, sess) {
		return
	}
	page := struct {
		Account, CalendarScope, CSRF, Link, Error, DeviceLink, DeviceHelp string
		Pending, Ready, Write, Busy, DeviceReady                          bool
	}{Account: s.google.Account, CalendarScope: s.google.CalendarScope, CSRF: sess.csrf, DeviceHelp: googleDeviceHelp}
	s.sessions.mu.Lock()
	s.pruneGoogleLocked(s.now(), "")
	if p := s.googlePending; p != nil {
		if p.sid == sess.Hash {
			page.Pending, page.Ready, page.Write, page.Link, page.Error = true, p.grant != nil, p.write, p.link, p.err
		} else {
			page.Busy = true
		}
	} else {
		page.DeviceReady, page.DeviceLink = s.googleDeviceLocked(sess, s.now())
	}
	s.sessions.mu.Unlock()
	render(w, "google-settings", http.StatusOK, page)
}

func (s *Site) googlePost(w http.ResponseWriter, r *http.Request, sess session) {
	if !s.googleAllowed(w, sess) {
		return
	}
	switch r.URL.Path {
	case "/settings/google/start":
		s.beginGoogle(w, r, sess)
	case "/settings/google/verify":
		s.verifyGoogle(w, sess)
	case "/settings/google/save":
		s.saveGoogle(w, r)
	case "/settings/google/cancel":
		s.sessions.mu.Lock()
		if p := s.googlePending; p != nil && p.sid == sess.Hash {
			s.closeGoogleLocked()
		}
		s.sessions.mu.Unlock()
		http.Redirect(w, r, "/settings/google", http.StatusSeeOther)
	case "/settings/google/disconnect":
		s.prepareGoogleDisconnect(w, r, sess)
	case "/settings/google/disconnect-confirm":
		s.finishGoogleDisconnect(w, r)
	}
}

func (s *Site) beginGoogle(w http.ResponseWriter, r *http.Request, sess session) {
	if !s.googleOps.TryLock() {
		refused(w, "Connect Google actions", approval.Refusal{Code: "busy"})
		return
	}
	defer s.googleOps.Unlock()
	s.sessions.mu.Lock()
	local, _ := s.googleDeviceLocked(sess, s.now())
	s.sessions.mu.Unlock()
	if !local {
		refused(w, "Connect Google actions", approval.Refusal{Code: "google_actions_use_beacon_device", Detail: googleDeviceHelp + " Reload Settings and check this browser first."})
		return
	}
	sel, ok := s.beginSelection(r)
	if !ok {
		http.Error(w, "session unavailable", http.StatusForbidden)
		return
	}
	input := r.PostForm["client"]
	delete(r.PostForm, "client")
	delete(r.Form, "client")
	if len(input) != 1 || len(input[0]) > 8<<10 {
		refused(w, "Connect Google actions", approval.Refusal{Code: "google_actions_unauthorized", Detail: "Use the Desktop app OAuth client JSON from the separate action project."})
		return
	}
	b := []byte(input[0])
	client, err := keychain.OAuthClient(b)
	clear(b)
	if err != nil {
		refused(w, "Connect Google actions", approval.Refusal{Code: "google_actions_unauthorized", Detail: "Use the Desktop app OAuth client JSON from the separate action project."})
		return
	}
	s.sessions.mu.Lock()
	at := s.now()
	s.pruneGoogleLocked(at, "")
	if _, ok := s.currentSelection(sel, at); !ok || s.googlePending != nil || s.googleWorking {
		s.sessions.mu.Unlock()
		client.Clear()
		refused(w, "Connect Google actions", approval.Refusal{Code: "busy"})
		return
	}
	if local, _ := s.googleDeviceLocked(sess, at); !local {
		s.sessions.mu.Unlock()
		client.Clear()
		refused(w, "Connect Google actions", approval.Refusal{Code: "google_actions_use_beacon_device", Detail: googleDeviceHelp})
		return
	}
	delete(s.googleDevices, sess.Hash)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), googleSetupLife)
	sel.csrf = ""
	p := &googleSetup{selection: sel, id: token(), expires: at.Add(googleSetupLife), ctx: ctx, cancel: cancel}
	s.googlePending = p
	s.googleWorking = true
	s.sessions.mu.Unlock()
	context.AfterFunc(ctx, func() {
		s.sessions.mu.Lock()
		defer s.sessions.mu.Unlock()
		if s.googlePending == p {
			s.closeGoogleLocked()
		}
	})
	go s.getGoogleGrants(p, client)
	http.Redirect(w, r, "/settings/google", http.StatusSeeOther)
}

func (s *Site) prepareGoogleDisconnect(w http.ResponseWriter, r *http.Request, sess session) {
	if s.google.Disconnect == nil {
		http.NotFound(w, r)
		return
	}
	if !s.googleOps.TryLock() {
		refused(w, "Disconnect Google actions", approval.Refusal{Code: "busy"})
		return
	}
	defer s.googleOps.Unlock() // do not publish a challenge across a concurrent save
	creds, err := passkey.List(s.state)
	if err != nil || len(creds) == 0 {
		refused(w, "Disconnect Google actions", approval.Refusal{Code: "no_passkey"})
		return
	}
	page := ceremonyPage{Action: "/settings/google/disconnect-confirm", Title: "Disconnect Google action grants", Button: "Disconnect with passkey",
		GoogleInfo: "Revoke both action grants for " + s.google.Account + " and remove their local slots. This does not disconnect the collector."}
	sel := selection{sid: sess.Hash, csrf: sess.csrf}
	s.challenge(w, creds[0], sel, held{disconnectGoogle: true}, page, func(instance string, nonce []byte) ([]byte, error) {
		return passkey.SettingsChallenge(s.origin.URL(), instance, nonce, "google-actions-disconnect", vault.GoogleOAuthOrigin, s.google.Account, "")
	})
}

func (s *Site) finishGoogleDisconnect(w http.ResponseWriter, r *http.Request) {
	if s.google.Disconnect == nil {
		http.NotFound(w, r)
		return
	}
	if !s.googleOps.TryLock() {
		refused(w, "Disconnect Google actions", approval.Refusal{Code: "busy"})
		return
	}
	defer s.googleOps.Unlock()
	h, ok := s.takeChallenge(r, disconnectGoogle)
	if !ok {
		http.Error(w, "Disconnect passkey challenge refused", http.StatusConflict)
		return
	}
	s.sessions.mu.Lock()
	verified := s.verifyPresenceAssertion(r, h.challenge, h.credential) && s.noteSessionAssertionLocked(w, r, h, h.credential)
	if verified {
		s.closeGoogleLocked()
		s.clearGoogleDisconnectsLocked()
	}
	s.sessions.mu.Unlock()
	if !verified {
		http.Error(w, "Disconnect passkey assertion refused", http.StatusUnauthorized)
		return
	}
	if err := s.google.Disconnect(r.Context()); err != nil {
		refused(w, "Disconnect Google actions", err)
		return
	}
	render(w, "google-result", http.StatusOK, "Google action slots are disconnected. Collector credentials were not changed.")
}

func (s *Site) clearGoogleDisconnectsLocked() {
	for nonce, h := range s.held {
		if h.disconnectGoogle {
			s.dropHeldLocked(nonce)
		}
	}
}

func (s *Site) getGoogleGrants(p *googleSetup, client keychain.Secret) {
	grant, err := s.google.Connect(p.ctx, client, func(write bool, link string) error {
		s.sessions.mu.Lock()
		defer s.sessions.mu.Unlock()
		s.pruneGoogleLocked(s.now(), "")
		if s.googlePending != p {
			return context.Canceled
		}
		p.link, p.write = link, write
		return nil
	})
	s.sessions.mu.Lock()
	defer s.sessions.mu.Unlock()
	s.googleWorking = false
	s.pruneGoogleLocked(s.now(), "")
	if s.googlePending != p {
		if grant != nil {
			grant.Close()
		}
		return
	}
	p.link, p.grant = "", grant
	if err != nil {
		p.err = reviewRefusal(err).Code
		if p.grant != nil {
			p.grant.Close()
			p.grant = nil
		}
	}
}

func (s *Site) verifyGoogle(w http.ResponseWriter, sess session) {
	s.sessions.mu.Lock()
	s.pruneGoogleLocked(s.now(), "")
	p := s.googlePending
	if p == nil || p.sid != sess.Hash || p.grant == nil {
		s.sessions.mu.Unlock()
		http.Error(w, "Google consents are not ready", http.StatusConflict)
		return
	}
	sel, id := p.selection, p.id
	s.sessions.mu.Unlock()
	sel.csrf = sess.csrf
	creds, err := passkey.List(s.state)
	if err != nil || len(creds) == 0 {
		refused(w, "Save Google grants", approval.Refusal{Code: "no_passkey"})
		return
	}
	page := ceremonyPage{Action: "/settings/google/save", Title: "Save Google action grants", Button: "Save with passkey",
		GoogleInfo: "Account: " + s.google.Account + ". Seal gmail.send and " + s.google.CalendarScope + "; store only the read grant for unattended use."}
	s.challenge(w, creds[0], sel, held{google: id}, page, func(instance string, nonce []byte) ([]byte, error) {
		return passkey.SettingsChallenge(s.origin.URL(), instance, nonce, "google-actions", vault.GoogleOAuthOrigin, s.google.Account, s.google.CalendarScope+"/"+id)
	})
}

func (s *Site) saveGoogle(w http.ResponseWriter, r *http.Request) {
	if !s.googleOps.TryLock() {
		refused(w, "Save Google grants", approval.Refusal{Code: "busy"})
		return
	}
	defer s.googleOps.Unlock()
	h, key := s.openAssertion(w, r, saveGoogle, windowSeen{})
	if key == nil {
		return
	}
	defer clear(key)
	s.sessions.mu.Lock()
	s.pruneGoogleLocked(s.now(), "")
	p := s.googlePending
	if p == nil || p.id != h.google || p.grant == nil {
		s.sessions.mu.Unlock()
		http.Error(w, "Google setup is no longer current", http.StatusConflict)
		return
	}
	grant := p.grant
	p.grant = nil
	s.googlePending = nil
	s.clearGoogleDisconnectsLocked() // no confirmations for the preceding slots
	s.sessions.mu.Unlock()
	defer p.cancel()
	defer grant.Close()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	if p.ctx.Err() != nil {
		cancel()
	}
	if err := grant.Save(ctx, key); err != nil {
		refused(w, "Save Google grants", err)
		return
	}
	render(w, "google-result", http.StatusOK, "Google action grants saved. This does not enable sending or responding in this version.")
}
