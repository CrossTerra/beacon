package review

import (
	"net/http"
	"strings"
	"testing"

	"github.com/CrossTerra/beacon/internal/approval"
)

func TestQuestionCardsRefuseWrongTailscaleLogin(t *testing.T) {
	s, _ := site(t, true, nil)
	const asker = "question-fixture-asker"
	const link = "https://signal.example.test/e/evt_01m6a6ft00e40r2081040g2081"
	reads := 0
	s.SetQuestions(func() ([]approval.OpenQuestion, bool) {
		reads++
		return []approval.OpenQuestion{{Asker: asker, URL: link, OpenedAt: start}}, true
	})
	cookie := signIn(t, s)
	get := func(login string) *http.Request {
		r := s.request(http.MethodGet, "/", nil)
		r.Header.Set(tailLogin, login)
		r.AddCookie(cookie)
		return r
	}
	denied := request(s, get("other@example.test"))
	expectStatus(t, denied, http.StatusForbidden)
	if reads != 0 {
		t.Fatal("wrong Tailscale login reached the question snapshot")
	}
	for _, text := range []string{asker, link, "Agent questions", "1 question waiting", "Answer in Signal"} {
		if strings.Contains(denied.Body.String(), text) {
			t.Errorf("wrong Tailscale login saw question data: %q", text)
		}
	}
	allowed := request(s, get(login))
	expectStatus(t, allowed, http.StatusOK)
	if reads != 1 || !strings.Contains(allowed.Body.String(), asker) || !strings.Contains(allowed.Body.String(), link) {
		t.Fatal("matching login with the same session did not see the question card")
	}
}
