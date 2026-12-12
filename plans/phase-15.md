# Phase 15 — HubSpot marketing email drafts

## Goal

Prepare a weekly HubSpot marketing email draft from an existing draft template. The owner reviews the proposed changes with an individual passkey assertion and sends only from HubSpot.

## Scope

- A configured portal and account, with separate action read and sealed action write service keys.
- Bounded name, subject and plain-text bracket substitutions; a review of the exact changes and a warning for remaining placeholders.
- A durable hourly cap and a one-shot clone followed by at most one update to the new draft. Local status and read-only recovery.

## Out of scope

Sending, publishing, scheduling, choosing recipients or lists, changing the sender, preview text, HTML or image edits, modifying an existing email, deletion, other providers and collector changes. Signal delivery is a follow-up that needs a contract change.

## Design

Use the unattended action key to check the draft template and pin `updatedAt`, then check it again at review and immediately before cloning. Clone with a unique name suffix, verify the clone before updating it, and send only the subject and edited opaque content. The provider does not specify the content structure: count literal matches across the whole email, edit only an unambiguous `html` value under `content`, and verify the exact expected content by reading the draft back. An incomplete draft stays in HubSpot for the owner to fix or delete. A lost clone reply permits only a bounded list read for the exact suffixed name. No window or batch can open the write slot.

## Tests

Use synthetic HubSpot replies for parameter bounds, duplicate and unsupported locations, stale templates, escaped review, credential custody, the rolling cap, draft-only egress, clone/update/read-back, partial and uncertain outcomes, restart, and scoped discovery and status. Verify that the action cannot queue a Signal record.

## Exit gate

The changed-package checks and fixture guard pass. First use in the owner's portal verifies the provider's content behavior; no live account is used in development.
