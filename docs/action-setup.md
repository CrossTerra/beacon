# Set up actions for your own organisation

Install Beacon and register a passkey first. [Pair with your Signal](install.md#connect-signal-offline-on-a-new-installation)
if you want a paired installation. The action settings are separate from collector sources and rules. There are
no bundled repositories, workflows or credentials. This release includes provider setup and offline workflow policy
validation; it does not dispatch workflows or add any new action to an approval window.

## Bind GitHub

```sh
beacon provider add github --origin https://api.github.com --user-id 123456
```

Replace the example ID with your numeric GitHub user ID. Use one API host per installation. For Enterprise Server,
use `--origin https://code.example.test/api/v3 --web-origin https://code.example.test` with your own host.
Enterprise Server setup in this build supports credential and metadata checks, not merge, pull request creation or
workflow dispatch. The optional web origin is a link destination, not a token destination. GitHub.com's normal web
address is implied. Other hosts without an explicit web origin get a warning from the live check.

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

Only the write token should have merge authority. Choose access to the repositories you actually intend to use.
GitHub's identity reply does not prove the token is read-only. `show` checks file metadata and save receipts without
opening a vault. An imported token or a database edited outside Beacon can be reported as `unknown`.

```sh
beacon provider check --live
```

The live check uses the read slot only. It checks the account, and for an Enterprise Server address it also reads
`/api/v3/meta`. The metadata fixture minimum is Enterprise Server 3.17.0. Unknown or lower versions warn; this is not
workflow API certification. Exit status is 0 for no findings, 1 for problems, or 2 for warnings only. `beacon egress
--state-dir DIR` shows the configured API address and routes. Config checks never follow redirects or use proxy
environment variables.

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
A broken file or shared binding disables everything configured by that file. The service keeps local review available.

Use one rule per input: `one_of:`, `list:`, `boolean`, or `pattern:` (anchored RE2). List elements must be distinct.
No free text is accepted. A character allow-list is not proof that a workflow handles a value safely: use trusted
workflows, keep shell data separate from code, and never list a branch, tag, commit, or any input that changes
which revision actually runs. In this build no workflow is eligible for a window or batch, regardless of these settings.
