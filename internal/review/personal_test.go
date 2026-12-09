package review

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/personal"
)

func TestPersonalRestrictionNeedsItsOwnPasskey(t *testing.T) {
	at := start
	s, open, key, prf := registeredPreviewAt(t, makeOrigin(t, approval.LocalOrigin, ""), func() time.Time { return at })
	cookie := softSignIn(t, s, key)
	j := windowPreview(t, s)
	store := personal.Store{Dir: s.state, Binding: personal.Binding{
		Origin: "https://signal.example", Person: "act_01m0000000e008000000000001", Handle: "fixture",
	}}
	s.SetPersonalRestrictions(store)
	get := func(c *http.Cookie) string {
		r := s.request("GET", "/", nil)
		r.AddCookie(c)
		w := request(s, r)
		expectStatus(t, w, 200)
		return w.Body.String()
	}
	const card = "Signal reports <code>gmail:*</code> as the governing restriction"
	assertOutputOmits(t, get(cookie), card)
	const subject = "gmail:fixture:thread:one"
	subjects := slices.Values([]string{subject, "unrecognized:fixture:one"})
	must(t, store.Observe(personal.NewRestrictions([]string{"gmail:*", "unrecognized:*"}), subjects))
	assertContains(t, get(cookie), card, "Review local confirmation", "Confirm to allow future sends", "Items already in the hold queue stay held.")
	assertContains(t, get(open), card, "Sign in with your passkey to confirm")
	assertOutputOmits(t, get(open), "Review local confirmation", "unrecognized:")
	selection := func(op string) url.Values { return url.Values{"op": {op}, "stem": {"gmail:"}} }
	allowed := func(want bool) {
		t.Helper()
		if store.Allows("gmail:") != want {
			t.Fatalf("local confirmation present: want %v", want)
		}
	}
	allowed(false)
	windowForm(t, s, open, personalPrepare, selection("confirm"), 403)
	badForm := s.request("POST", personalPrepare, strings.NewReader(selection("confirm").Encode()))
	badForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badForm.Header.Set("Origin", s.origin.URL())
	badForm.AddCookie(cookie)
	expectStatus(t, request(s, badForm), 403) // no CSRF token
	allPage := windowForm(t, s, cookie, "/window/prepare", nil, 200)
	assertOutputOmits(t, allPage, "gmail:*", personalConfirm)
	all := ceremonyOptions(t, allPage)
	postAssertion(t, s, cookie, key, prf, "/window/approve", all.Nonce, all.Challenge, 200)
	window, err := j.Window(at)
	must(t, err)
	if window == nil {
		t.Fatal("fixture did not open the window")
	}
	allowed(false)
	prepare := func(op string) playbookOptions {
		t.Helper()
		page := windowForm(t, s, cookie, personalPrepare, selection(op), 200)
		assertContains(t, page, "https://signal.example", "@fixture", `src="/static/passkey.js"`)
		assertOutputOmits(t, page, refreshScript)
		return personalPageOptions(t, page)
	}
	proof := func(o playbookOptions, ch string) url.Values {
		return signInValues(t, key, o.RPID, s.origin.URL(), o.Nonce, ch, true)
	}
	o := prepare("confirm")
	windowForm(t, s, cookie, personalConfirm, proof(o, all.Challenge), 401)
	allowed(false)
	o = prepare("confirm")
	valid := proof(o, o.Challenge)
	windowForm(t, s, open, personalConfirm, valid, 403)
	windowForm(t, s, cookie, personalConfirm, valid, 303)
	windowForm(t, s, cookie, personalConfirm, valid, 409)
	allowed(true)
	assertOutputOmits(t, get(cookie), card)
	// Removal stays available even if Signal no longer reports the stem.
	must(t, store.Observe(nil, nil))
	assertContains(t, get(cookie), "Locally confirmed personal restrictions", "Review removal")
	o = prepare("remove")
	windowForm(t, s, cookie, personalConfirm, proof(o, o.Challenge), 303)
	allowed(false)
	windowForm(t, s, cookie, personalPrepare, selection("confirm"), 409)
	must(t, store.Observe(personal.NewRestrictions([]string{"gmail:*"}), subjects))
	o = prepare("confirm")
	at = at.Add(personalLife)
	windowForm(t, s, cookie, personalConfirm, proof(o, o.Challenge), 409)
	allowed(false)
}

func personalPageOptions(t *testing.T, page string) playbookOptions {
	t.Helper()
	m := regexp.MustCompile(`id="personal-options">([^<]+)</script>`).FindStringSubmatch(page)
	if len(m) != 2 {
		t.Fatal("missing restriction challenge")
	}
	var opts playbookOptions
	must(t, json.Unmarshal([]byte(m[1]), &opts))
	return opts
}

func TestPersonalCardsFollowGoverningStems(t *testing.T) {
	s, _, key, _ := registeredPreview(t)
	cookie := softSignIn(t, s, key)
	store := personal.Store{Dir: s.state, Binding: personal.Binding{Origin: "https://signal.example", Handle: "winton"}}
	s.SetPersonalRestrictions(store)
	const broad, narrow, branch = "gmail:", "gmail:winton:", "gmail:winton:branch:"
	const ordinary, underNarrow, underBranch = "gmail:winton:thread:one", "gmail:winton:winton:two", "gmail:winton:branch:winton:three"
	observe := func(prefixes []string, subjects ...string) {
		t.Helper()
		must(t, store.Observe(personal.NewRestrictions(prefixes), slices.Values(subjects)))
	}
	cards := func(waiting ...string) {
		t.Helper()
		r := s.request("GET", "/", nil)
		r.AddCookie(cookie)
		w := request(s, r)
		expectStatus(t, w, 200)
		for _, stem := range []string{broad, narrow, branch} {
			needle := "Signal reports <code>" + stem + "*</code> as the governing restriction"
			if slices.Contains(waiting, stem) {
				assertContains(t, w.Body.String(), needle)
			} else {
				assertOutputOmits(t, w.Body.String(), needle)
			}
		}
	}
	form := func(stem string) url.Values { return url.Values{"op": {"confirm"}, "stem": {stem}} }
	confirm := func(stem string) {
		t.Helper()
		opts := personalPageOptions(t, windowForm(t, s, cookie, personalPrepare, form(stem), 200))
		proof := signInValues(t, key, opts.RPID, s.origin.URL(), opts.Nonce, opts.Challenge, true)
		windowForm(t, s, cookie, personalConfirm, proof, 303)
	}
	observe([]string{broad + "*"}, ordinary)
	cards(broad)
	observe([]string{narrow + "*"}, ordinary)
	cards()
	observe([]string{broad + "*", narrow + "*"}, ordinary, underNarrow)
	cards(narrow)
	windowForm(t, s, cookie, personalPrepare, form(broad), 409)
	confirm(narrow)
	cards()
	observe([]string{broad + "*", branch + "*"}, ordinary, underBranch)
	cards(broad, branch)
	confirm(broad)
	cards(branch)
	confirm(branch)
	cards()
}
