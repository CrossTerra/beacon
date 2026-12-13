# Phase 16 — Start with what matters, and follow many proposals at once

**Status:** proposed · **Depends on:** 13 · Decisions DEC-97 to DEC-99

## Goal

An assistant that calls `start_session` should see the person's working rules and the routines it needs before it
delegates, and an assistant following several proposals should not loop on one status call per proposal.

1. **Runner and machine instructions first.** The person's `runner` and `machine` instructions (which models to use,
   where suites run, how to keep work moving) are the ones an engineering assistant most needs. Today the person section
   keeps instructions in Signal's order within 1,000 bytes and reports only `instructions_truncated`, so a person with
   many instructions loses those categories first.
2. **Routines up front.** An engineering session is told which routines to read before delegating, and Beacon's
   initialize text says that code changes go through `agent.run`, not the client's own subagents.
3. **One call follows many proposals.** `beacon_action_status` can wait on up to 20 proposals and return when any of
   them changes.

## Scope

1. **Instructions by category (DEC-97).** The person section fills `runner` instructions first, then `machine`, then
   the rest in Signal's order. When anything is left out or clipped it reports which categories, as
   `instructions_clipped: ["…"]` with `read: "get_instructions"`, alongside the existing `instructions_truncated`.
   The section may use up to 2,000 bytes when the whole session still fits its 12,000-byte limit; otherwise it keeps
   1,000 bytes. DEC-82's `scope_unknown` withholding is unchanged.
2. **Routines up front (DEC-98).** When the released playbook Beacon serves includes the engineering role,
   `start_session` adds `read_before_delegating: ["delegate", "builder-limits", "review", "merge"]`, listing only names
   that exist in that release, with no routine text. Beacon's MCP initialize text adds one sentence: code changes go
   through `agent.run`; a client's own subagent or task tool is not delegation.
3. **Wait on many (DEC-99).** `beacon_action_status` also accepts `proposals: [{ "proposal_id": "apr_…", "after": N }]`,
   1 to 20 entries with distinct ids. It returns as soon as any listed proposal's version is newer than its `after`,
   or when the existing 40-second wait ends. The reply lists every requested proposal in the order given, each with the
   same fields the single-proposal reply has today, so no change is lost between calls. Ownership and visibility are
   checked per proposal exactly as for a single call (DEC-74); a proposal the caller may not see is reported as
   `not_found` without revealing anything. The single-proposal form is unchanged.

## Out of scope

- Approve-all windows limited to chosen action types, the review loop, wakes and the public-repository check. They
  come in later phases.
- Any change to what a passkey or window authorizes, or to what leaves the machine. Instruction text still comes only
  from the verified Signal reads `start_session` already makes.

## Decisions

| ID | Decision |
| --- | --- |
| DEC-97 | `start_session`'s person section fills `runner` then `machine` instructions before the rest, reports clipped categories with a pointer to `get_instructions`, and may use up to 2,000 bytes when the session still fits 12,000 bytes. |
| DEC-98 | An engineering session lists the delegation routines to read before delegating, by name only, and Beacon's initialize text says a client's own subagent or task tool is not delegation. |
| DEC-99 | `beacon_action_status` waits on up to 20 proposals with per-proposal versions and returns every listed proposal, checking ownership per proposal as for a single call. |

## Tests

- A person with more instructions than fit: every `runner` and `machine` instruction appears before any other; clipped
  categories are named; the 12,000-byte session limit and the per-section limits hold, including when other sections
  are full.
- `scope_unknown` still withholds the person section.
- With and without the engineering role in the release: `read_before_delegating` lists only routines that exist, and
  carries no routine text. The initialize text carries the new sentence.
- Status with several proposals: returns on the first change to any of them and lists all; an unchanged set waits the
  full 40 seconds; 21 ids, duplicates or a malformed entry are refused; a proposal owned by another peer is `not_found`
  and does not end the wait; the single-proposal form behaves as before.

## Exit gate

The changed-package checks and the fixture guard pass. On the owner's machine, a fresh `start_session` shows the
owner's runner and machine instructions and the routine names, and one status call follows three running proposals
to their ends.
