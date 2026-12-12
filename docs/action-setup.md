# Set up actions for your own organisation

Install Beacon and register a passkey first. [Pair with your Signal](install.md#connect-signal-offline-on-a-new-installation)
if you want a paired installation. The action settings are separate from collector sources and rules. There are
no bundled repositories, workflows or credentials. This change is provider settings only. It stages offline workflow
policy; workflow dispatch and workflow window eligibility are separate work.

## Bind GitHub

```sh
beacon provider add github --origin https://api.github.com --user-id 123456
```

Replace the example ID with your numeric GitHub user ID. Use one API host per installation. For Enterprise Server,
use `--origin https://code.example.test/api/v3 --web-origin https://code.example.test` with your own host.
Enterprise Server setup in this build supports credential and metadata checks only. Switching to an `/api/v3` address
disables GitHub merges and pull request creation on restart. The optional web origin is a link destination, not a
token destination. GitHub.com's normal web address is implied. Other hosts without an explicit web origin get a
warning from the live check.

The settings file is `action-providers.json` (owner-only `0600`, at most 65,536 bytes) in the service state directory.
`beacon provider schema` prints the [published schema](schema/action-providers.schema.json). `beacon provider check`
lists offline problems by JSON pointer; some cross-field and canonical address constraints require the binary.
`beacon provider show` lists the configured binding, staged workflow entries and the credential slots. The commands
never take credential values. Use `--yes` for a non-interactive save, and separately `--manage-service` to allow
restarting a verified running installed service without a terminal. Otherwise restart it yourself when ready.
`beacon provider remove github` removes the binding and its allow-lists, not vault entries or granted tokens. Revoke
unneeded tokens at the provider.

## Save personal credentials

Restart after adding the binding. In the review site, open **Settings → Provider credentials** and save `github-read`
and `github-write` separately with a passkey each. These are the existing credentials under named slots; there is no
migration. A valid GitHub `/user` reply must identify your configured account as a user. Use distinct personal access
tokens, not GitHub App or OAuth app credentials, and do not reuse collector tokens. The first release targets one GitHub
host and personal tokens; Jira support, when available, is for Jira Cloud rather than Data Center or Server.

Only the merge write token should have merge authority. Choose access to the repositories you actually intend to use.
For when-ready merges on private repositories, the write slot can hold a classic token with exactly the `repo`
scope listed, which Beacon checks on save; see
[provider credentials](go-approvals.md#provider-credentials-and-github) for its account-wide reach and expiry.
GitHub's identity reply does not prove a token is read-only. Settings and `provider show` also list every staged
workflow's distinct read and Actions slots, including the default `github-actions` when selected. Each named slot
saves with its own passkey assertion. Actions slots require a fine-grained personal token by default; `--allow-classic`
permits a classic personal token there. Saving a staged slot does not give Beacon authority to dispatch a workflow.

Settings and `beacon provider show` check read-slot receipts against the matching entries in one local unattended
vault read. `saved` means the slot still holds the credential Beacon recorded on save. Saving another slot or
updating a collector credential does not invalidate that receipt. A credential imported or changed outside Beacon,
or one with an older receipt, may show as **stored, not confirmed** (`unconfirmed` in `provider show --json`).
Save the slot again to refresh its receipt. After a save, Settings shows its receipt result and each other slot's
last checked status, without reopening the vault. If a check is already in progress, Settings uses the last
available statuses; an unchecked slot shows **not checked**.
Write-slot receipts still check only the sealed file, without unlocking it. Neither receipt is evidence of permission.

```sh
beacon provider check --live
```

The live check uses the read slot only. It checks the account, and for an Enterprise Server address it also reads
`/api/v3/meta`. The metadata fixture minimum is Enterprise Server 3.17.0. Unknown or lower versions warn; this is not
workflow API certification. Exit status is 0 for no findings, 1 for problems, or 2 for warnings only. `beacon egress
--state-dir DIR` shows the configured API address and routes. Config checks never follow redirects or use proxy
environment variables.

## Bind HubSpot

```sh
beacon provider add hubspot --portal 123456 --account owner@example.test
```

Use your numeric Hub ID and lowercase HubSpot account email. In HubSpot **Development → Keys → Service keys**,
create two new service keys (not the collector key). Grant **only** these scopes:

| Beacon slot | HubSpot scopes |
| --- | --- |
| `hubspot-read` | `marketing.email.read` |
| `hubspot-write` | `marketing.email.read`, `marketing.email.write` |

After restarting Beacon with the new binding, save each key separately under **Settings → Provider credentials**
with a passkey. Save the read slot first. Beacon checks the portal and email-list access without making a write
request. These are portal-level keys, not credentials for an individual email address. The read key goes into
the unattended vault; the write key is sealed separately. The write scope also permits editing other emails
in the portal. Beacon itself can only clone and edit the new draft; it never sends or publishes.

`beacon provider remove hubspot` removes the binding, not the keys. Revoke unused keys in HubSpot.
See [HubSpot email drafts](go-approvals.md#hubspot-email-drafts) for template limits and recovery.

## Stage a workflow policy

Start with a non-production workflow you control. These commands stage and validate settings only:

```sh
beacon provider add workflow --repo orchard/catalog --workflow refresh-preview.yml \
  --non-production --no-window --branch main --input 'region=one_of:eu,us' \
  --input 'rebuild=boolean' --warn rebuild=true --follow 60m
beacon provider check
beacon provider show
```

The [neutral example](../examples/action-providers.json) names two owners. Copy it only into your own private state
and replace every target. For offline inspection of a copied file use `beacon provider check --file PATH` after setting
it to `0600`. An invalid workflow section is discarded as a whole; it does not disable a valid merge or Slack binding.
A broken file or shared binding prevents service startup; run `beacon provider check` to see what to fix.
You can replace or remove a broken entry by repository and workflow file when those fields still identify it.
The edit must leave a valid section and preserves other entries. Use `beacon provider remove workflow --all`
to explicitly clear the entire workflow section if it cannot be repaired by key. Pairing preserves isolated
workflow errors for you to fix; it does not activate or discard that section.

Use one rule per input: `one_of:`, `list:`, `boolean`, or `pattern:` (anchored RE2, matched against the entire value).
List elements must be distinct, and each `warn` value must be allowed by its input rule.
No free text is accepted. A character allow-list is not proof that a workflow handles a value safely: use trusted
workflows, keep shell data separate from code, and never list a branch, tag, commit, or any input that changes
which revision actually runs. In this build no workflow is eligible for a window or batch, regardless of these settings.

## Additional diagnostics

| Code | Meaning |
| --- | --- |
| `invalid_value` | A boolean rule selector was not `true`, or a warning value is not allowed by its input rule. |
| `invalid_binding` | A provider binding could not be loaded or used for the check; verify the provider and account settings. |
| `file_unreadable` | The settings file could not be read as a regular, owner-only `0600` file. Links are refused. |
| `web_origin_missing` | The live check cannot build links for this GitHub API address without a separate web origin. |
| `not_fine_grained_token` | The Actions slot requires a fine-grained personal token. |
| `missing_scope` | A classic token in `github-write` must list the `repo` scope. |
