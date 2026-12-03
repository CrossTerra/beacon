package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/vault"
)

func (r *doctorReport) inspectGoogleActions(ctx context.Context, dir string, google *actionexec.GoogleSettings, probe bool, transport func([]string) http.RoundTripper) {
	if google == nil {
		r.GoogleActions = "not_configured" // intentionally off is not a finding
		return
	}
	if !probe {
		r.GoogleActions = "not_checked"
		return
	}
	p, err := actionexec.New(actionexec.Settings{Google: google}, dir, nil, transport)
	if err == nil {
		err = p.GoogleActions().CheckRead(ctx)
	}
	if err != nil {
		r.GoogleActions = "read_refused"
		r.googleActionsFinding(err)
	} else {
		r.GoogleActions = "read_verified"
	}
}

func (r *doctorReport) googleActionsFinding(err error) {
	const vaultHelp = "Ask the Beacon maintainer to check the unattended vault. Do not replace it or change collector credentials."
	for _, problem := range []struct {
		err           error
		code, message string
	}{
		{vault.ErrAmbiguous, "vault_ambiguous", "The Google action read slot is ambiguous. "},
		{vault.ErrUnreadable, "vault_unreadable", "The unattended vault could not be read. "},
		{vault.ErrLocked, "vault_locked", "The unattended vault is locked. "},
		{vault.ErrKeyMissing, "vault_key_missing", "The unattended vault key is missing. "},
		{vault.ErrPartial, "vault_incomplete", "The unattended vault is incomplete. "},
	} {
		if errors.Is(err, problem.err) {
			r.finding(problem.code, "person", problem.message+vaultHelp, true)
			return
		}
	}
	var refused approval.Refusal
	_ = errors.As(err, &refused)
	const settings = "Open Settings → Google action grants in a browser on the Mac running Beacon. "
	switch refused.Code {
	case "google_actions_read_missing":
		r.finding(refused.Code, "person", settings+"Connect the action grants if wanted.", false)
	case "google_actions_read_invalid":
		r.finding(refused.Code, "person", "The saved Google action read slot is invalid. "+vaultHelp, true)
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
