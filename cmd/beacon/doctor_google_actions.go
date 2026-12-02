package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
)

func (r *doctorReport) inspectGoogleActions(ctx context.Context, dir string, transport func([]string) http.RoundTripper) {
	s, err := actionexec.LoadSettings(dir)
	if err != nil || s.Google == nil {
		return // inspectSignal already reports unreadable provider settings
	}
	p, err := actionexec.New(actionexec.Settings{Google: s.Google}, dir, nil, transport)
	if err == nil {
		err = p.GoogleActions().CheckRead(ctx)
	}
	if err != nil {
		r.googleActionsFinding(err)
	}
}

func (r *doctorReport) googleActionsFinding(err error) {
	var refused approval.Refusal
	_ = errors.As(err, &refused)
	const settings = "Use Settings → Google action grants at the localhost review origin. "
	switch refused.Code {
	case "google_actions_read_missing":
		r.finding(refused.Code, "person", settings+"Connect the action grants if wanted.", false)
	case "google_actions_unauthorized":
		r.finding(refused.Code, "person", settings+"Check Google access and reconnect if needed. Refresh tokens for External apps in Testing usually expire after seven days.", false)
	case "google_actions_scope_mismatch":
		r.finding(refused.Code, "person", settings+"Disconnect and reconnect with exactly the requested scopes.", false)
	case "google_actions_same_client":
		r.finding(refused.Code, "person", settings+"Use a Desktop client from a separate Google Cloud project, not the collector's client or project.", false)
	case "google_actions_account_mismatch":
		r.finding(refused.Code, "person", settings+"Use the enrolled Gmail address and select that same account in Google.", false)
	default:
		r.finding("google_actions_unauthorized", "person", "Ask the Beacon maintainer to check the Google action read credential. Leave the collector in place.", true)
	}
}
