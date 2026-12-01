package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestSignOutAllLiveAndOffline(t *testing.T) {
	for _, live := range []bool{true, false} {
		name := "offline"
		if live {
			name = "live"
		}
		t.Run(name, func(t *testing.T) {
			dir := previewTemp(t)
			client, stop := startPreview(t, dir)
			previewGET(t, client, approval.LocalOrigin+"/sign-in", http.StatusOK, nil)
			a, out, stderr := previewCLI()
			run := func(cmd string, flags ...string) string {
				t.Helper()
				out.Reset()
				stderr.Reset()
				if code := a.main(t.Context(), append([]string{cmd, "--state-dir", dir}, flags...)); code != 0 {
					t.Fatalf("%s exited %d: %s", cmd, code, stderr)
				}
				return strings.TrimSpace(out.String())
			}
			home := approval.LocalOrigin + "/"
			var browsers []*http.Cookie
			for i := 0; i < 2; i++ {
				_, cookies := previewGET(t, client, run("open"), http.StatusSeeOther, nil)
				if len(cookies) != 1 {
					t.Fatal("missing browser session")
				}
				browsers = append(browsers, cookies[0])
				previewGET(t, client, home, http.StatusOK, cookies[0])
			}
			unused := run("open")
			if !live {
				stop()
			}
			if got := run("sign-out", "--all"); got != "Signed out all browsers." {
				t.Fatal("expected confirmation of durable sign-out")
			}
			if live {
				for _, cookie := range browsers {
					previewGET(t, client, home, http.StatusUnauthorized, cookie)
				}
				previewGET(t, client, unused, http.StatusUnauthorized, nil)
				stop()
			}
			client, _ = startPreview(t, dir)
			for _, cookie := range browsers {
				previewGET(t, client, home, http.StatusUnauthorized, cookie)
			}
			_, cookies := previewGET(t, client, run("open"), http.StatusSeeOther, nil)
			previewGET(t, client, home, http.StatusOK, cookies[0])
		})
	}
}
