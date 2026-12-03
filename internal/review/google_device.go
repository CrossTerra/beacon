package review

import (
	"crypto/subtle"
	"net/http"
	"net/url"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const (
	googleDeviceHost = "127.0.0.1:" + approval.ReviewPort
	googleDevicePath = "/settings/google/loopback"
	googleDeviceLife = 2 * time.Minute
	googleDeviceHelp = "Open Settings in a browser on the Mac running Beacon. Google's consent tabs must finish there, because Google redirects to that Mac's loopback address."
)

type googleDevice struct {
	code    string // cleared when the loopback check succeeds
	expires time.Time
}

// Caller holds sessions.mu. This is a short-lived reachability check, not device
// identity or approval authority. The proxied TCP peer cannot tell us this.
func (s *Site) googleDeviceLocked(sess session, at time.Time) (ready bool, link string) {
	if !s.origin.Secure() {
		return true, ""
	}
	at = s.sessions.clock.at(at)
	s.pruneGoogleDevicesLocked(at)
	if s.closing {
		return false, ""
	}
	d, ok := s.googleDevices[sess.Hash]
	if ok && d.code == "" {
		return true, ""
	}
	if !ok {
		d = googleDevice{code: token(), expires: at.Add(googleDeviceLife)}
		if s.googleDevices == nil {
			s.googleDevices = make(map[string]googleDevice)
		}
		s.googleDevices[sess.Hash] = d
	}
	return false, "http://" + googleDeviceHost + googleDevicePath + "?code=" + d.code
}

func (s *Site) pruneGoogleDevicesLocked(at time.Time) {
	for sid, d := range s.googleDevices {
		sess, ok := s.sessions.active[sid]
		if s.closing || !ok || !at.Before(sess.deadline()) || !at.Before(d.expires) {
			delete(s.googleDevices, sid)
		}
	}
}

func (s *Site) confirmGoogleDevice(w http.ResponseWriter, r *http.Request) {
	// Only direct loopback requests get here. No cookies, credentials, CORS or
	// redirect; the owner returns to their signed-in tab and checks progress.
	w.Header().Set("Referrer-Policy", "no-referrer")
	q, err := url.ParseQuery(r.URL.RawQuery)
	code := q.Get("code")
	if r.Method != http.MethodGet || r.URL.EscapedPath() != googleDevicePath || err != nil || len(q) != 1 || len(q["code"]) != 1 || rawToken(code) == nil {
		http.NotFound(w, r)
		return
	}
	s.sessions.mu.Lock()
	at := s.sessions.clock.at(s.now())
	s.pruneGoogleDevicesLocked(at)
	confirmed := false
	for sid, d := range s.googleDevices {
		if subtle.ConstantTimeCompare([]byte(code), []byte(d.code)) == 1 {
			if sess, err := s.currentSessionLocked(sid, at); err == nil && sess.Kind == viaPasskey {
				s.googleDevices[sid] = googleDevice{expires: at.Add(googleDeviceLife)}
				confirmed = true
			}
			break
		}
	}
	s.sessions.mu.Unlock()
	if !confirmed {
		http.Error(w, "Device check expired or already used. Reload Google action grants on the Mac running Beacon.", http.StatusConflict)
		return
	}
	render(w, "google-device", http.StatusOK, nil)
}
