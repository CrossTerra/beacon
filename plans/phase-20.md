# Phase 20 — The work grant: one approval per piece of work

Status: proposed. No code yet. DEC-116 to DEC-119. Depends on phase 19 (the work loop), agent runs (DEC-59),
pull request creation (DEC-76), review loops (DEC-100 to DEC-109) and when-ready merges.

## Goal

The person approves a piece of work once. That one passkey covers its coder run, pushing its branch and opening
its pull request (gated commands), a review loop on that pull request, and the merge once the loop approves a
head, within a budget and a deadline. Nothing outside that one repository, branch and pull request is covered.

## Why

Under phase 19, a typical piece of work asks four times: the coder run, the pull request, the review loop and
the merge. Approve-all cannot cover them: proposals from runs Beacon started are never covered (DEC-51), and a
review loop always takes its own assertion (DEC-100). Widening approve-all would let anything any run proposes
in those types through for three hours. The person chose a narrower grant (Winton, 15 Dec 2026): one approval
per piece of work, scoped to what that work needs. Review loops already approve their children this way inside
one pull request; this extends the same shape one step earlier and one step later.

## The statement

`agent.work` is proposed by the work loop (or any assistant) with `approval_required` implied. Its frozen
statement names:

| Field | Meaning |
| --- | --- |
| `ask` | The Signal subject the work answers (display and records only) |
| `checkout`, `worktree` | Where the coder runs (DEC-59) |
| `repo`, `base`, `branch` | The repository, the base branch, and the new branch the coder pushes |
| `brief`, `model` | The coder run's exact prompt and model |
| `steps` | Which follow-up steps the grant covers: any of `push`, `pr`, `review_loop`, `merge` |
| `review` | The review loop's builder and reviewer models, caps and limits, as an `agent.review_loop` statement would name them |
| `merge_method` | The when-ready merge's method |
| `budget_usd`, `deadline` | The spending cap across every run under the grant, and an end time at most 24 hours away |

Review shows the whole statement: the brief, the branch and base, each step with what it will be allowed to do,
the budget and the deadline.

## Scope

1. **Approval (DEC-116).** One individual passkey assertion with PRF approves the statement and starts the
   coder run. It never joins a batch, window or standing dispatch. If `merge` is in `steps`, the assertion unseals
   the GitHub write credential, held in page-locked memory as when-ready merges hold it, used only for this
   grant's merge, and erased when the grant ends.
2. **Gated commands become temporary rules (DEC-117).** Pushing the branch and opening the pull request are
   ordinary commands through the gate (16 Dec 2026: the list of Beacon actions is frozen; `gh pr create` is not a
   Beacon action under a grant). While the grant is live, Beacon adds command rules bound to it, matched only for
   the grant's own runs:
   - `push`: `git push` with arguments pinned to the grant's remote and `branch`, no `--force`;
   - `pr`: `gh pr create` with `--repo`, `--head` and `--base` pinned, any title and body.

   This needs rules that can pin positional arguments, which phase 18's rules do not (they ignore arguments), and
   rules scoped to a run. Grant rules are removed when the grant ends.
3. **Beacon steps are bound to the grant (DEC-117).** A proposal carries `params.grant` naming the grant. Intake
   accepts it only if it matches the statement exactly, whoever proposes it:
   - `agent.run` continuations of the grant's coder run, in the same checkout and worktree;
   - `agent.review_loop` on the pull request from `branch`, with the statement's review fields;
   - a when-ready `github.merge` of that pull request, pinned to a head the grant's review loop approved, with
     `merge_method`.

   Matching steps are approved by the grant while it is live, with the same journal mark pattern as loop children
   (DEC-100). They never join batches, windows or standing dispatch. Anything that does not match is an ordinary
   proposal or a held command, and asks.
4. **Budget and deadline.** Spending reported by every run under the grant (`step_finish` cost, as runs report
   it today) counts toward `budget_usd`. At the budget or the deadline the grant stops approving children,
   erases the credential, and records why. Running children finish under their own approvals.
5. **Restart (DEC-118).** A restart erases the credential and moves a live grant to `needs_reapproval`. One fresh
   assertion resumes it without extending its budget or deadline, as for review loops (DEC-108).
6. **The person can end it.** **End grant** on its page (a session; it only removes authority) stops new
   children and erases the credential.
7. **Records.** Local only in this phase, like the work loop.
8. **The work loop uses it (DEC-119).** The work loop proposes `agent.work` for new coding work instead of a
   bare `agent.run`, and children under the grant instead of separate approvals.

## Trust model

- **What the grant delegates.** For up to 24 hours, the grant's runs may push its branch and open one pull request
  from it, and Beacon may run one review loop on it and merge it at an approved green head. Nothing else in
  GitHub, and nothing in other repositories, branches or pull requests.
- **Credential custody** is the largest change: for a grant with `merge`, the GitHub write token stays unsealed for
  the grant's life. It is bound to the statement's repository and pull request by Beacon's checks before the
  write (the same final checks merges use), held in locked memory, never written to disk or sent, erased at the
  end, on restart, or when the person ends the grant.
- **Steering.** A child can be steered by text it reads, but only within the statement: a different branch,
  repository, pull request, base or method is an ordinary proposal and asks.

## Out of scope

- Grants that span several pull requests or repositories.
- Deploys and production commands (`command` templates).
- Signal records for grants.

## Tests

- Intake: every Beacon step, matched and mismatched by repository, base, branch, pull request, head, method and
  models.
- Grant rules: `git push` to the grant's branch allowed, to any other branch or with `--force` held; `gh pr create`
  with the pinned repository, head and base allowed, any other held; nothing allowed for another run or after the
  grant ends.
- Approval: one assertion approves and starts the coder run; children are approved by the grant only while it is
  live; budget and deadline stop it; restart moves it to `needs_reapproval` and erases the credential.
- Credential: used only for this grant's merge; refused for any other target; erased at each end.
- Replay: the grant, its children and their marks survive a restart without authority.

## Exit gate

In a fixture environment: the work loop proposes `agent.work` for a test repository; one synthetic passkey
approves it; the coder pushes; the pull request opens, the review loop runs and the merge happens with no further
assertion; a child that names another branch asks; the budget stops the grant.
