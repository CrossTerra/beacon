# Phase 14: HubSpot CRM ingestion

## Goal

Collect HubSpot changes that concern the person without sending credentials or unfiltered CRM data to Signal.

## Scope

Ordinary collector enrollment with a read-scoped HubSpot service key and verified portal and owner. Read open
deals, tickets and tasks on the first pass; poll for ownership changes, deal stages, ticket statuses, task changes
and note mentions. Use date-versioned `2026-09` read endpoints. No starter rules.
Track configured contact and company lifecycle and date properties. Collect opt-in marketing email schedule,
send and statistics status; no recipient-level data.

## Out of scope

Webhooks, OAuth, private apps, writes and actions, comments, sales and engagement emails, lists and segments,
calls, meetings, amounts or bodies leaving Beacon, resolution sweeps and paired-collector enrollment.

## Design notes

- DEC-91 to DEC-94 describe the broad key, shared subjects, local note body read and title opt-in.
- Check portal and owner every pass; use the first server `Date` and lookback. Separate ownership candidate
  reads from detailed reads. Re-read history in batches of up to 50, using timestamp keys. Skip conflicting
  history events only for the affected property and millisecond; skip first-run items without a usable owner
  marker. Keep the old cursor on request failure.
- Page searches in ascending modified order and partition capped searches, including ties at a timestamp.
- DEC-95 adds per-pass schema reads for up to ten configured enumeration, date or datetime properties.
  Filter by current owner, keep history reads to 50 IDs, and use the property name and history millisecond in the
  key. First run reads only upcoming dates (inclusive of today and the configured horizon).
- Marketing email list reads use the modified window; checkpoint detail reads use only due cursor IDs.
  `publishDate` is the scheduled time; `publishedAt` is actual publication. Never infer a publication timestamp.
  The bounded local cursor has no email names, subjects, content or counters.
- **Unverified:** task `hubspot_owner_assigneddate` searchability. Fall back to current task ownership;
  task removals are not reliably visible.
- **Unverified:** the exact mention markup and whether a `CONTAINS_TOKEN` filter reliably finds an owner ID
  in note HTML. Match only explicit numeric mention markup locally; do not send that filter.
- **Unverified live:** custom date search bounds, which of the documented schema/object scope alternatives
  a property read accepts for a given service key, and which counters the email detail route returns by tier.
  The 2026-09 marketing email read routes document the Free tier and `marketing.email.read`.
- **Open:** custom source names. Shared validation requires every key to begin with the configured source name.
  Keep the fixed `hubspot:` key prefix and refuse other names rather than silently dropping collected items.

## Tests

Synthetic responses cover first state, changes and attribution, paging and search caps, retries, authorization,
identity and interrupted passes. Exercise default deny, field projection, credential scope and the content boundary.
Cover unsupported property types before any value read, property history ties, attribution, date clearing and
first-run bounds in the portal zone. Cover paginated email transitions, missing publication time, unchanged
emails at checkpoints, committed-cursor deduplication and pruning, 404s, the cursor cap, the title gate and egress.

## Exit gate

Local format, vet (including Linux), staticcheck and changed-package race tests pass; CI runs the full suite.
Live provider behavior and Signal delivery remain unverified until a separate operator dry run.
