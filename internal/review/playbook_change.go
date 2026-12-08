package review

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

const playbookChangeReadBudget = approval.PlaybookDraftTimeout + 2*time.Second

type playbookChangePage struct {
	Scope, CSRF, Button string
	CanConfirm          bool
	Restore             *approval.PlaybookRestoreReview
	ConfirmAfter        time.Time
	Owners              *approval.PlaybookOwnerReview
	Options             template.JS
}

func onlyPlaybookFields(values url.Values, keys ...string) bool {
	for key, val := range values {
		if len(val) != 1 || !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

func (s *Site) playbookChangePage(w http.ResponseWriter, r *http.Request, owners, fresh bool, fields url.Values, sess session) (*playbookChangePage, error) {
	scope := fields.Get("scope")
	if s.playbook == nil || approval.PlaybookSubject(scope) == "" ||
		owners && s.playbook.Owners == nil || !owners && s.playbook.Restore == nil {
		return nil, approval.ErrPlaybookNotFound
	}
	deadline, err := reviewWorkDeadline(w, playbookChangeReadBudget)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	page := &playbookChangePage{Scope: scope, CSRF: sess.csrf, CanConfirm: sess.Kind == viaPasskey, Button: "Confirm with passkey"}
	if owners {
		if !onlyPlaybookFields(fields, "scope", "op", "person", "base", "hash", "csrf") {
			return nil, approval.ErrPlaybookNotFound
		}
		review, err := s.playbook.Owners(ctx, scope, fields.Get("op"), fields.Get("person"), fields.Get("base"), fresh)
		if err != nil {
			return nil, err
		}
		page.Owners = &review
		page.ConfirmAfter = review.ConfirmAfter
		page.CanConfirm = page.CanConfirm && !review.InactiveAfter
	} else {
		base, target := fields.Get("base"), fields.Get("target")
		pin, err := strconv.ParseInt(fields.Get("release"), 10, 64)
		if err != nil || pin < 0 || strconv.FormatInt(pin, 10) != fields.Get("release") ||
			!onlyPlaybookFields(fields, "scope", "release", "base", "target", "hash", "read", "csrf") ||
			(base != "" && !approval.ValidID(base, "evt")) || (target != "" && !approval.ValidID(target, "evt")) || (fresh && base == "") {
			return nil, approval.ErrPlaybookNotFound
		}
		restore, err := s.playbook.Restore(ctx, scope, pin, base, target, fresh)
		if err != nil {
			return nil, err
		}
		page.Restore = &restore
		page.ConfirmAfter = restore.ConfirmAfter
	}
	if !page.ConfirmAfter.IsZero() {
		if fresh {
			return nil, approval.PlaybookCoolingOff{Until: page.ConfirmAfter}
		}
		page.CanConfirm = false
	}
	return page, nil
}

const playbookOwnersPath = "/playbook/owners"
const playbookRestorePath = "/playbook/restore"

func (s *Site) showPlaybookChange(w http.ResponseWriter, r *http.Request) {
	sess, err := s.lookupSessionWithReadLease(r)
	if err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	page, err := s.playbookChangePage(w, r, r.URL.Path == playbookOwnersPath, false, q, sess)
	s.sessionRequests.RLock()
	defer s.sessionRequests.RUnlock()
	if _, err := s.lookupSession(r); err != nil {
		s.readSessionError(w, r, err)
		return
	}
	if err != nil {
		playbookChangeError(w, err)
		return
	}
	render(w, "playbook-change-review", http.StatusOK, page)
}

func (s *Site) preparePlaybookChange(w http.ResponseWriter, r *http.Request, sess session) {
	j, ok := s.journal.(playbookJournal)
	if !ok || s.playbook == nil || s.playbook.ConfirmChange == nil || sess.Kind != viaPasskey {
		playbookResult(w, http.StatusForbidden, "Sign in with your passkey to confirm playbook changes.")
		return
	}
	hold, cleanup, err := s.beginPlaybookHold(sess)
	if err != nil {
		playbookResult(w, http.StatusForbidden, "Session unavailable.")
		return
	}
	defer cleanup()
	if r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	page, err := s.playbookChangePage(w, r, r.URL.Path == playbookOwnersPath+"/prepare", true, r.PostForm, sess)
	if err == nil {
		if page.Owners != nil {
			hold.change = page.Owners.Freeze()
		} else {
			hold.change, err = page.Restore.Freeze(r.PostForm.Get("read") == "yes")
		}
	}
	if err == nil && (hold.change.Hash() == "" || hold.change.Hash() != r.PostForm.Get("hash")) {
		err = approval.ErrPlaybookBaseMoved
	}
	if err != nil {
		playbookChangeError(w, err)
		return
	}
	s.publishPlaybookHold(w, r, sess, j, hold, playbookPage{}, page, nil)
}

func playbookChangeError(w http.ResponseWriter, err error) {
	var cooling approval.PlaybookCoolingOff
	var missing approval.MissingCapability
	switch {
	case errors.As(err, &missing):
		playbookResult(w, http.StatusServiceUnavailable, missing.Error())
	case errors.As(err, &cooling):
		playbookResult(w, http.StatusForbidden, "You are cooling off and cannot confirm until "+cooling.Until.UTC().Format(time.RFC3339)+".")
	case errors.Is(err, approval.ErrPlaybookNotOwner):
		playbookResult(w, http.StatusForbidden, "Only a current owner of this scope can make this change.")
	case errors.Is(err, approval.ErrPlaybookBaseMoved):
		playbookResult(w, http.StatusConflict, "The base moved or the review no longer matches. Review the current playbook before trying again.")
	case errors.Is(err, approval.ErrPlaybookCurrent):
		playbookResult(w, http.StatusConflict, "The target is already the current release.")
	case errors.Is(err, approval.ErrPlaybookLastOwner):
		playbookResult(w, http.StatusConflict, "You cannot remove the last owner.")
	case errors.Is(err, approval.ErrPlaybookActor):
		playbookResult(w, http.StatusConflict, "Beacon could not resolve every owner in the resulting list to an active Signal person. Check the actor IDs and remove inactive owners before adding anyone.")
	case errors.Is(err, approval.ErrPlaybookOwners):
		playbookResult(w, http.StatusConflict, "The owner list would not change or already has 50 owners.")
	case errors.Is(err, approval.ErrPlaybookSources):
		playbookResult(w, http.StatusBadRequest, "Read the original sources and acknowledge them before confirming a restore.")
	case errors.Is(err, approval.ErrPlaybookNotFound):
		playbookResult(w, http.StatusNotFound, "No such playbook review in this scope.")
	default:
		playbookResult(w, http.StatusServiceUnavailable, "Could not finish reading the playbook change. No claim sent. Try again from Needs you.")
	}
}

func (s *Site) finishPlaybookChange(w http.ResponseWriter, claim approval.FrozenPlaybookChange, credential []byte, at time.Time) {
	result := s.playbook.ConfirmChange(claim, credential, at)
	switch result.Result {
	case approval.PlaybookPublished:
		if claim.Kind() == "playbook.restored" {
			playbookResult(w, http.StatusOK, "Signal restored the selected version of the playbook as a new release.")
		} else {
			playbookResult(w, http.StatusOK, "Signal changed the owner list and notified the previous owners.")
		}
	case approval.PlaybookNotSent:
		playbookResult(w, http.StatusServiceUnavailable, "No claim sent. Start again from Needs you and use a fresh passkey assertion.")
	case approval.PlaybookUnconfirmed:
		playbookResult(w, http.StatusServiceUnavailable, "Beacon did not get confirmation. Check Signal before trying again: it may already have recorded the change.")
	default:
		status, message := http.StatusBadGateway, "Signal refused the change. Check ownership and review the current playbook in Signal."
		switch result.Code {
		case "base_moved":
			status, message = http.StatusConflict, "Signal refused the change because the base moved. Review the current playbook again."
		case "release_current":
			status, message = http.StatusConflict, "The target is already the current release."
		case "owner_cooling_off":
			status, message = http.StatusForbidden, "Signal refused the change because you are cooling off."
		case "owners_unchanged":
			status, message = http.StatusConflict, "The owner list did not change."
		case "playbook_budget":
			status, message = http.StatusBadRequest, "Signal refused the restore because the combined playbook exceeds its current budget."
		case "name_taken":
			status, message = http.StatusConflict, "Signal refused the restore because a document name is taken."
		case "invalid":
			status, message = http.StatusBadRequest, "Signal refused the restore under its current item or release limits."
			if claim.Kind() != "playbook.restored" {
				message = "Signal refused this owner-list change. Every owner must be an active person."
			}
		case "sources_not_read":
			status, message = http.StatusConflict, "Signal requires acknowledgement of the original sources. Review them before starting a fresh confirmation."
		case "not_found":
			status, message = http.StatusNotFound, "Signal could not find the target in this scope."
		case "forbidden":
			status, message = http.StatusForbidden, "Signal refused the change. Confirm that you still own this scope and that Beacon is paired."
		}
		playbookResult(w, status, message)
	}
}
