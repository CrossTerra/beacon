package review

import (
	"bytes"
	"encoding/json"
	"image/png"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

const refreshScript = `src="/static/refresh.js"`

func TestReviewAppAssets(t *testing.T) {
	for _, tail := range []bool{false, true} {
		s, _ := site(t, tail, nil)
		for _, asset := range []struct {
			path, contentType string
		}{
			{"/static/refresh.js", "text/javascript; charset=utf-8"},
			{"/static/row-preview.js", "text/javascript; charset=utf-8"},
			{"/static/beacon.webmanifest", "application/manifest+json"},
			{"/static/beacon-192.png", "image/png"},
			{"/static/beacon-512.png", "image/png"},
		} {
			// Like the existing stylesheet and passkey scripts, these have an
			// origin/peer guard but need no Beacon session cookie.
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := request(s, s.request(method, asset.path, nil))
				expectStatus(t, w, http.StatusOK)
				securityHeaders(t, w, tail)
				if w.Header().Get("Content-Type") != asset.contentType || w.Header().Get("Set-Cookie") != "" ||
					(w.Body.Len() != 0) != (method == http.MethodGet) {
					t.Fatalf("%s %s: unexpected response headers or body", method, asset.path)
				}
			}
			for _, change := range []func(*http.Request){
				func(r *http.Request) { r.RemoteAddr = "192.0.2.1:40000" },
				func(r *http.Request) { r.Host = "other.example.test" },
				func(r *http.Request) { r.Header.Set(tailLogin, "other@example.test") },
			} {
				r := s.request(http.MethodGet, asset.path, nil)
				change(r)
				expectStatus(t, request(s, r), http.StatusForbidden)
			}
			expectStatus(t, request(s, s.request(http.MethodPut, asset.path, nil)), http.StatusMethodNotAllowed)
		}
		w := request(s, s.request(http.MethodGet, "/static/beacon.webmanifest", nil))
		var app struct {
			Name, Display string
			StartURL      string `json:"start_url"`
			Theme         string `json:"theme_color"`
			Icons         []struct{ Src, Sizes, Type string }
		}
		must(t, json.Unmarshal(w.Body.Bytes(), &app))
		if app.Name != "Beacon" || app.Display != "standalone" || app.StartURL != "/" || app.Theme != "#2a7763" || len(app.Icons) != 2 {
			t.Fatalf("unexpected manifest: %+v", app)
		}
		for i, size := range []int{192, 512} {
			icon := app.Icons[i]
			w := request(s, s.request(http.MethodGet, icon.Src, nil))
			expectStatus(t, w, http.StatusOK)
			cfg, err := png.DecodeConfig(bytes.NewReader(w.Body.Bytes()))
			must(t, err)
			pixels := strconv.Itoa(size)
			if cfg.Width != size || cfg.Height != size || icon.Sizes != pixels+"x"+pixels || icon.Type != "image/png" {
				t.Fatalf("unexpected icon: %+v, %+v", icon, cfg)
			}
		}
	}
}

func TestReviewRefreshListPages(t *testing.T) {
	at := start
	s, _ := site(t, true, func() time.Time { return at })
	cookie := signIn(t, s)
	for path, manual := range map[string]string{"/": "/", "/sent": "/sent"} {
		page := getPage(t, s, cookie, path)
		assertContains(t, page, refreshScript+` data-refresh="list" defer`, `href="`+manual+`">Refresh</a>`,
			`name="apple-mobile-web-app-capable" content="yes"`, `name="apple-mobile-web-app-title" content="Beacon"`,
			`name="apple-mobile-web-app-status-bar-style"`,
			`name="theme-color" content="#2a7763" media="(prefers-color-scheme: light)"`,
			`name="theme-color" content="#214c42" media="(prefers-color-scheme: dark)"`,
			`rel="manifest" href="/static/beacon.webmanifest"`, `rel="apple-touch-icon" href="/static/beacon-192.png"`)
		if path == "/" && strings.Count(page, `href="/">Refresh</a>`) != 1 {
			t.Fatal("home should offer exactly one manual refresh")
		}
		assertOutputOmits(t, page, `http-equiv="refresh"`)
	}
	assertOutputOmits(t, getPage(t, s, cookie, "/settings"), refreshScript)
	for _, path := range []string{"/", "/sent"} {
		at = start.Add(sessionLife - time.Minute)
		r := s.request(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusOK)
		if w.Header().Get("Set-Cookie") != "" {
			t.Fatal("list GET reset the session cookie")
		}
	}
	at = start.Add(sessionLife + time.Second)
	for _, path := range []string{"/", "/sent"} {
		r := s.request(http.MethodGet, path, nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, http.StatusUnauthorized)
		assertOutputOmits(t, w.Body.String(), refreshScript, `http-equiv="refresh"`)
	}
}
