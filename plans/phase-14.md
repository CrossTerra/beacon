# Phase 14: HubSpot CRM ingestion

## Goal

Collect HubSpot changes that concern the person without sending credentials or unfiltered CRM data to Signal.

## Scope

Ordinary collector enrollment with a read-scoped HubSpot service key and verified portal and owner. Read open
deals, tickets and tasks on the first pass; poll for ownership changes, deal stages, ticket statuses, task changes
and note mentions. Use date-versioned `2026-09` read endpoints. No starter rules.

## Out of scope

Webhooks, OAuth, private apps, writes and actions, comments, emails, calls, meetings, amounts or bodies leaving
Beacon, resolution sweeps and paired-collector enrollment.

## Design notes

- DEC-91 to DEC-94 describe the broad key, shared subjects, local note body read and title opt-in.
- Check portal and owner every pass; use the first server `Date` and lookback. Separate ownership candidate
  reads from detailed reads. Re-read history in batches of up to 50, using timestamp keys. Skip conflicting
  history events only for the affected property and millisecond; skip first-run items without a usable owner
  marker. Keep the old cursor on request failure.
- Page searches in ascending modified order and partition capped searches, including ties at a timestamp.
- **Unverified:** task `hubspot_owner_assigneddate` searchability. Fall back to current task ownership;
  task removals are not reliably visible.
- **Unverified:** the exact mention markup and whether a `CONTAINS_TOKEN` filter reliably finds an owner ID
  in note HTML. Match only explicit numeric mention markup locally; do not send that filter.
- **Open:** custom source names. Shared validation requires every key to begin with the configured source name.
  Keep the fixed `hubspot:` key prefix and refuse other names rather than silently dropping collected items.

## Tests

Synthetic responses cover first state, changes and attribution, paging and search caps, retries, authorization,
identity and interrupted passes. Exercise default deny, field projection, credential scope and the content boundary.

## Exit gate

Local format, vet (including Linux), staticcheck and changed-package race tests pass; CI runs the full suite.
Live provider behavior and Signal delivery remain unverified until a separate operator dry run.
