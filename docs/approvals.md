# Local approvals

Use [`beacon serve`](commands.md#approval-service) under launchd or systemd. It replaces Beacon.app's approval
window. The browser runs on one canonical origin: `http://localhost:7317`, or the machine's `https://…ts.net`
name via private Tailscale Serve. The listener stays on loopback. There is no menu bar item or shortcut.

## Propose and review

`beacon act` uses the proposal socket at `run/act.sock` in Beacon's private state directory. The client checks
file ownership and the kernel peer user ID; no signature or `act.json` is used. The server admits only your user.
It records the PID and executable as unverified labels. A proposal from a verified supervised run belongs to
that run. `get`, `wait` and `withdraw` do not cross run ownership. The personal status read lists only pending
review metadata. There is no operation to approve, quit, or issue a passkey enrollment code. `beacon open` uses
the socket for a sign-in link only.

`types` lists the configured types and their schemas. `propose` answers with an ID, version, status, parameter
hash, and `review_url` on the canonical origin. A run proposal also returns `runner_id` for routing its report.
Forward the review URL, not a re-created URL. If Beacon is unavailable
or the type is disabled, stop. Never go directly to the provider or automatically submit an old proposal again.
[Approval desktop notices](go-approvals.md#work-waiting-on-your-passkey) carry only pending counts, fixed action
types and Beacon wording, not proposal contents.

Open the review link, or run `beacon open` to print a one-time session link. The homepage lists pending requests
under **Needs you**, followed by **Incoming**, a feed of requests and their outcomes. Open a request for review
or details. A session can read, decline and stop runs; it cannot approve. Resolve the selected proposal to
freeze the exact action. A [command permit](opencode-gate.md#answering-a-permit) takes a fresh, user-verified
passkey assertion over its hash without PRF; it opens no vault. Any other approval requires a fresh passkey assertion binding the approved hash, with user
verification and PRF to open the write vault. In ordinary review, GitHub merges and Slack posts can share a batch
assertion (up to 10 explicitly selected actions); a run cannot join that batch, and neither can a merge or post
that a supervised run (the work loop or an agent run) proposed. A passkey-approved macOS
[approve-all window](go-approvals.md#approval-windows) can cover eligible writes and runs without per-request review.
Only the model of a run can be changed at review. An assertion on a stale, consumed, withdrawn or expired
snapshot approves nothing.

Expand a **Needs you** row to review and decide there, or use the proposal's detail page. Choose **Decline**
before or after freezing a pending proposal. You can add a short
note; no passkey assertion is needed. The proposal becomes `declined` without being executed, and any frozen
review containing it is released. The proposer sees `declined` in `beacon act get` and `beacon act wait`,
and configured Signal delivery sends the decline record, including any note in sealed metadata.

If an existing GitHub read shows that a pending merge's pull request was merged elsewhere or closed without
merging, Beacon retires the proposal and shows what happened on its page. It was not approved or attempted.

A run that approving cannot help is not left waiting on a passkey. `propose` refuses a `continue` it can already
tell is final, such as one naming a run that used another checkout or worktree, before recording anything. A
final refusal found later by review or approve-all closes the proposal as `refused` with the code; it is
delivered like other outcomes and has no Approve control. A run whose checkout another run holds is queued:
once approved with a queue notice in review, or while approve-all covers it, it starts when the checkout is free
and its authority is still live. A queued passkey approval expires if it can't start within ten minutes or before
the proposal expires; trying again needs a fresh proposal and approval. See
[queued runs](go-approvals.md#queued-runs) and [refused runs](go-approvals.md#refused-runs).

## Writes, recovery and delivery

Each handler checks the account and destination after a durable start. Most actions make one write or launch;
[HubSpot drafts](go-approvals.md#hubspot-email-drafts) make at most one clone and one update to the new draft.
Losing a write reply permits read-back, not another write. A restart lapses any grant that did not start.
A started action without a result is unknown until confirmed. The user service stops the collector and its
runs on shutdown. See [Go approval implementation](go-approvals.md) for exact checks, scopes, Slack previews,
and [how Beacon queues and delivers records to Signal](go-approvals.md#journal-and-record-delivery).

- [GitHub: which credentials and what is checked](go-approvals.md#provider-credentials-and-github)
- [Slack: scopes, destination and read-back](go-approvals.md#slack-posts)
- [Agent runs](go-approvals.md#agent-runs-and-checkouts) and [supervision](supervision.md)
- [Install, register, and migrate a previous Swift installation](install.md)
