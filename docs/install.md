# Install Beacon on macOS or Linux

For help from an assistant with an installed Beacon, see [Assistant setup and troubleshooting](assistant-setup.md).

## OpenCode requirement

Install **OpenCode 2.2.6 or newer** yourself before using Beacon's agent runs. Run OpenCode's official installer
in your terminal, or use Homebrew if you already use it:

```sh
curl -fsSL https://opencode.ai/v2/install | bash
```

```sh
brew install anomalyco/tap/opencode-v2
```

Open OpenCode and run `/connect` to sign in to your model provider before running agents. Use your chosen
OpenCode installation method for updates; Beacon does not install, update, or sign in to OpenCode.

Both Beacon installers check `PATH`, `~/.opencode/bin`, `/opt/homebrew/bin`, and `/usr/local/bin`. If they
cannot find a supported, safe executable, they warn and continue installing Beacon. Agent runs use the same
search in the service's environment unless you set an explicit `opencode` path. If the service cannot find
your installation, set the absolute path in [agent-run settings](go-approvals.md#agent-runs-and-checkouts).
The binary and each directory along its path must be owned by you or root, and none may be world-writable.
The binary must not be group-writable. On macOS, directories you own may be writable by `admin` (GID 80),
as in the standard Homebrew layout. Directories writable by other groups, such as a `staff`-writable
`/usr/local/bin`, are refused; use a trusted location instead.

## Install from a release (pilot)

### With Git: clone and run

Invited pilot participants with Git (on macOS, the Xcode Command Line Tools are enough): use the exact
repository URL below, not a fork or a similar-looking link. This example sets up review on your private
tailnet; see [Origin and passkeys](#origin-and-passkeys) for prerequisites, or use `--origin localhost`
to review only on this computer.

```sh
git clone --branch release https://github.com/CrossTerra/beacon ~/beacon
cd ~/beacon && ./scripts/install-release.sh --origin tailscale
```

To upgrade, rerun `~/beacon/scripts/install-release.sh` without `--origin` to keep your current address.
The installer fetches the latest maintainer-published `release` tip and only advances a clean checkout of
that branch from that exact origin by fast-forward. It runs the new installer if the checkout advances.
Its Git commands read only the clone's own configuration, ignoring your global and system Git configuration
(`GIT_CONFIG_NOSYSTEM=1`, and `GIT_CONFIG_GLOBAL=/dev/null`, which needs Git 2.32 or newer). A global rewrite such as
`url.ssh://git@github.com/.insteadOf https://github.com/` therefore does not apply: the update still fetches
over HTTPS from the exact origin. A `url.<base>.insteadOf` rule in the clone's own `.git/config` that rewrites
that origin is refused with `install_release_origin_rewritten`. Global proxy or certificate settings do not
apply either; set them for this run with environment variables such as `https_proxy` or `GIT_SSL_CAINFO`.
Run `scripts/install-release.sh` directly, not through a symlink. A renamed copy or a script run from
standard input uses its pinned release without updating the clone and prints a notice.
Don't edit this clone. If it has local changes, move them aside; if you have local commits or the branch
cannot fast-forward, keep that checkout and clone again into an unused directory. There are no background updates.

### Without Git: use the one-line installer

Paste the line sent directly by your pilot maintainer from an account you know. This example uses
`INSTALLER_COMMIT` in place of the full commit ID from that message. It sets up review on this computer
(`localhost`), so you don't have to choose an address.

```sh
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && trap 'exit 1' HUP INT TERM && curl -qfsSL --proto '=https' --proto-redir '=https' -o "$d/install.sh" 'https://raw.githubusercontent.com/CrossTerra/beacon/INSTALLER_COMMIT/scripts/install-release.sh' && sh "$d/install.sh" --origin localhost)
```

### What you will see

- On macOS, a **Background Items Added** notification is expected. Look for `beacon`, the login background
  item whose service label is `dev.beacon.serve`. It lets Beacon start when you log in.
- If you haven't registered a passkey yet, Terminal prints a registration link and a new one-time code last,
  once Beacon is running. If an install attempt failed, rerun the installer. Open the link in
  Safari or Chrome within 10 minutes, enter the code, and follow your browser's passkey prompt. Do not share the code.
- Nothing asks for an administrator password. Neither path needs Go, Homebrew or `sudo`. Use macOS 14+ or Linux
  with a systemd user manager (arm64 or x86-64). For Terminal commands, use `~/.local/bin/beacon`; no profile edit is needed.

If using the one-line installer, paste the **new** line for an upgrade. Omit `--origin localhost` if you
already use Tailscale to keep your current address. Both paths use the same stop, wait and rollback process
described below, keep your origin, state, passkeys and Signal pairing, and refuse unrecognized binaries.
For a deliberate downgrade or replacement of a checkout build whose version cannot be ordered, add
`--allow-downgrade` to the installer arguments (inside the final `)` for the one-liner). This only permits
the selected installer version; use the trusted older pinned line if you need an older release. This is not
a state rollback; check compatibility first.

### Upgrade notes

**Personal collector bodies stay local until you confirm the prefixes once.** After upgrading from a build
without local confirmations, Beacon starts with none; a Signal restriction is not imported as consent. Open
**Needs you**, verify each reported restriction you want to rely on, and confirm it with your enrolled passkey.
This applies to Gmail, Calendar, Drive, and Slack DMs, group DMs and private channels. Items already held are
not sent, then or later: held items stay on this Mac until Phase 5 adds a way to release them. Pending sends
may resume when both checks pass; unrelated sends are unchanged. Older builds do not enforce this local check.

**MCP tool hints.** Known Signal reads keep their read-only hint, but their arguments still go to Signal.
Do not put private text in free-text arguments, such as a search query, an autonomy scope or a routine name.
Other forwarded Signal tools no longer get to claim read-only status; clients that prompt for non-read-only
tools may ask before running them.

### Get a new code or uninstall

If the code expired before you registered a passkey, run `~/beacon/scripts/install-release.sh --reissue-code`
from the release clone or paste the line below into Terminal. It briefly restarts a running Beacon, but won't
reissue a code if you already registered a passkey. If using the one-liner, use the same `INSTALLER_COMMIT`
from the trusted message; no checkout is needed. Neither path downloads a release binary to reissue a code.
If Beacon is stopped, rerun the normal installer to start it and get a fresh code.

```sh
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && trap 'exit 1' HUP INT TERM && curl -qfsSL --proto '=https' --proto-redir '=https' -o "$d/install.sh" 'https://raw.githubusercontent.com/CrossTerra/beacon/INSTALLER_COMMIT/scripts/install-release.sh' && sh "$d/install.sh" --reissue-code)
```

To uninstall the login service and the installer-managed binary, run
`~/beacon/scripts/install-release.sh --uninstall` or paste the line below. It keeps your saved data,
configuration and credentials. Commands from a release clone still check the branch for an update.

```sh
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && trap 'exit 1' HUP INT TERM && curl -qfsSL --proto '=https' --proto-redir '=https' -o "$d/install.sh" 'https://raw.githubusercontent.com/CrossTerra/beacon/INSTALLER_COMMIT/scripts/install-release.sh' && sh "$d/install.sh" --uninstall)
```

Both paths verify the matching service installer and the CI-built binary against SHA-256 digests embedded
in the rendered script, not against a checksum file downloaded from the release. The clone trusts the
protected branch at the exact URL in this guide. The one-liner downloads the whole commit-pinned script
over HTTPS before running it. For the one-liner, **trust the direct message, not the raw URL.** A commit on
any public fork can be served under `raw.githubusercontent.com/CrossTerra/beacon/<sha>`, so anyone can make a
lookalike line without compromising CrossTerra. A compromised GitHub or messaging account can also offer a
replacement pin and matching binary. Binaries are not
Developer ID signed or notarized; [Apple confirms that `curl` does not add quarantine](https://developer.apple.com/forums/thread/788787).
No quarantine attributes or Gatekeeper settings are changed.

### For the pilot maintainer

**One-time setup (repository owner only).** Keep **immutable releases** enabled and a **tag ruleset**
protecting `v0.*-pilot.*` from updates and deletion. Create `release` at `206cbe1`, the verified publication
commit for `pilot-install-2`. Set a branch ruleset targeting `refs/heads/release` that blocks deletion and
force pushes, with **no bypass**, including for admins. Use a separate ruleset to restrict updates, allowing
only repository admins to bypass that update restriction. This lets admins publish by fast-forward without
letting them bypass the deletion or force-push rules. These are repository settings, not workflow steps.
Before recommending clone-and-run, publish a tag that includes the self-updating installer using the steps
below. The seed installer does not update itself; anyone who cloned only the seed should make a fresh clone
after that first publication.

0. Merge the reviewed changes. Before tagging in `CrossTerra/beacon`, confirm that CrossTerra's private
   integration check passed for the exact full commit ID you intend to tag. CrossTerra runs this check against
   public Beacon in its server's private CI. No other check satisfies this gate for `CrossTerra/beacon` tags.
   A pass on an earlier commit or a run still in progress does not count.

   If you are publishing a tag in your own fork, run Beacon's
   [opt-in end-to-end suite](development.md#signal-end-to-end-test) with `BEACON_E2E_ENV` from a clean checkout
   of the exact full commit ID you intend to tag. Use the default full mode (not `collector`) and a fresh,
   disposable loopback fixture of your own server. Before tagging, confirm the `-v` output shows that
   `TestE2E` passed, not skipped.
1. Tag the checked build commit `v0.x.y-pilot.N` once; never move or reuse the tag.
2. Download the tag run's `pilot-build` artifact and the published prerelease assets separately. The workflow
   publishes four binaries, `SHA256SUMS` and an SPDX SBOM. Manual dispatch only builds; don't distribute its installer.
3. Rebuild locally from the checked-out tag with `scripts/build-release.sh TAG NEW_OUTPUT_DIR` (Go 1.24.3,
   Syft 1.33.0, same as CI). Use `cmp` to compare all four binaries, `install-release.sh`, and `build-commit`
   byte for byte with the CI artifact. Confirm `build-commit` is the tag's commit. The SBOM source identifies
   the tag; Syft may label the Go main module `UNKNOWN` because Go does not encode its module version in this build.
4. In the directory with the published assets, verify the four binaries against the local manifest:
   `grep -E '  beacon-(darwin|linux)-(arm64|amd64)$' /path/to/local/release/SHA256SUMS | shasum -a 256 -c`.
   Compare the CI and published manifests with `cmp`, check their binary entries against the local ones, and
   run `shasum -a 256 -c SHA256SUMS` on the published assets. Syft records the scan time, so compare the
   published SBOM byte for byte with the CI artifact, not the locally rebuilt SBOM.
5. In a clean maintainer clone with `origin` pointing to `CrossTerra/beacon`, make a publication commit with
   the last publication as its first parent and the verified build tag's commit as its second parent. Its tree
   is the tagged tree plus the verified rendered installer. Replace `v0.1.0-pilot.N` throughout with your tag
   and use your local rendered file's path:

   ```sh
   git fetch origin && git switch --detach v0.1.0-pilot.N
   cp /path/to/local/install-release.sh scripts/install-release.sh && git add scripts/install-release.sh
   pub=$(git commit-tree "$(git write-tree)" -p origin/release -p 'v0.1.0-pilot.N^{commit}' -m "Publish v0.1.0-pilot.N")
   if changed=$(git diff --name-only 'v0.1.0-pilot.N^{commit}' "$pub") &&
      [ "$changed" = scripts/install-release.sh ]; then
       git push origin "$pub:refs/heads/release"
   else
       printf '%s\n' 'Stop: the publication must differ from the tag only at scripts/install-release.sh.' >&2
   fi
   ```

   Stop if any command fails or the diff does not list exactly `scripts/install-release.sh`. Switching to the
   tag can carry staged changes into the publication. Never force the push. If another maintainer published
   first, reconcile which release is current before retrying. `release` advances by fast-forward; `main` keeps
   the unfilled template, and the binary's digest stays out of the build commit whose ID it embeds. The tip
   is the latest release a maintainer checked, not simply the newest tag CI built.
6. Set `INSTALLER_COMMIT` to the full publication commit ID (`$pub`). Download the raw installer
   URL at that ID and `cmp` it with the local rendered file. Then confirm that commit is on CrossTerra's
   `release` branch (`git branch -r --contains SHA` in a fresh clone of `CrossTerra/beacon`). A working raw
   URL isn't proof of this.
7. Run the exact line in a spare macOS account. Only then send it by direct message from the known maintainer
   account; don't ask participants to trust a link from a public post or an unfamiliar sender.

## Install from an audited checkout

Use macOS 14 or newer, or Linux with a systemd user manager, on arm64 or x86-64. Put **Go 1.21 or newer** on
`PATH`; a newer Go you already have is fine. The installer builds with **Go 1.24.3**. Go downloads that exact
toolchain if needed and verifies it through its checksum database (`sum.golang.org` by default). If the
download is unavailable (for example offline or with `GOPROXY=off`), install **Go 1.24.3** from
[go.dev/dl](https://go.dev/dl/) and put it on `PATH`. An offline build also needs the module dependencies cached.
Clone your fork and check out the full audited commit in Terminal. No signing, Homebrew, or `sudo` is required.

```sh
./scripts/install.sh --origin localhost
```

The installer refuses tracked edits, builds from `git archive`, and checks `beacon version` for that commit.
It installs `~/.local/bin/beacon`. Use that path for Terminal commands; neither installer prompts to edit your
shell profile. On macOS it bootstraps `~/Library/LaunchAgents/dev.beacon.serve.plist` in your GUI domain. On Linux it
enables `beacon.service` in `${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user` with `KillMode=control-group`.
Both start at login. An update builds first, requests a stop, and waits up to 60 seconds for the manager to
report the job stopped, the service PID to exit, and the approval instance lock to become free. A stop command
error (such as launchd's “Operation now in progress”) or a failed status check does not end the wait. If the
installer cannot confirm shutdown, it leaves the installed files unchanged. It checks the Go socket after
starting the new job. If the replacement fails, rollback waits for the same checks before restoring and
restarting the previous Go service. On macOS, bootstrap error 5 gets up to two retries with a short backoff.

### Origin and passkeys

On first install, choose `--origin localhost` or `--origin tailscale`. Install and connect Tailscale on both
devices, enable MagicDNS and HTTPS certificates in your own tailnet, and confirm the Serve command in setup.
On macOS, if `tailscale` is not on `PATH`, the installer and `beacon setup` look for the app's executable at
`/Applications/Tailscale.app/Contents/MacOS/Tailscale`, then `~/Applications/Tailscale.app/Contents/MacOS/Tailscale`.
The standalone or App Store app in either location needs no separate CLI installation. On Linux, put `tailscale`
on `PATH`.

Setup reads the local device's login and name, rejects tags and Funnel, and requires the canonical
origin to serve Beacon exclusively: no other paths on that origin, even if `/` points at Beacon. It does not
overwrite an unrelated proxy on port 443 and verifies the Serve configuration before saving it. There is no fallback to
localhost for credentials registered on the tailnet name. Run `beacon status --review` to check Serve. Do not use
Funnel. Limit access to the machine's port 443 to your devices in a shared tailnet.

Use the printed code at `/passkeys/new` within ten minutes. For approval from a phone over Tailscale,
use the same PRF-capable passkey synced to both devices. If the setup code expired or was already used
and no passkey is enrolled, run this from the audited Beacon checkout in a terminal on the host:

```sh
./scripts/install.sh --reissue-code
```

This is recovery only: it requires a matching, unmodified installer-managed service and a binary that supports
offline reissue. It refuses an enrolled installation. It briefly stops and restarts a running, enabled service;
open review sessions end. It does not start or enable a previously stopped service. Enter the replacement code
at the printed address; do not redirect or log it. If the restart cannot be confirmed, the helper reports the
failure and does not display the code. For an expired **sign-in link**, run `beacon open` instead.

If the helper cannot verify a custom unit but the binary supports reissue, use
`beacon setup --reissue-code` only after deliberately stopping that service (see [Service controls](#service-controls)).
Start it again when ready to register.

When passkey registration fails, the page shows the browser's error name and message, PRF status, and browser
user agent. Only a fixed reason code is logged to `serve.log` on macOS (the systemd user journal on Linux).

Updates don't repeat initial setup. If no passkey is registered, either installer uses offline reissue after
checking that Beacon started, then prints a fresh code only after confirming it restarted. An enrolled install
does not reissue a code. If Beacon installs successfully but the registration step cannot finish (for example,
the install ran with redirected input or output), the installer keeps the new version, prints recovery
instructions, and exits with status 2.

To change your review address, stop Beacon (see [Service controls](#service-controls)) and run
`beacon setup --origin tailscale` or `beacon setup --origin localhost`. Beacon holds the instance lock and
asks you to confirm `[y/N]`. Confirming signs out every browser, removes every passkey, destroys the write
vault, and records `origin_changed` in the existing journal. The unattended vault, Signal keys and Signal
origin and person pins stay in place. A completed pairing does not need to be repeated. If pairing was
interrupted, finish pairing before changing the address or resetting passkeys, even on the same origin.
A reset changes the journal and enrollment state needed to resume pairing. After restarting, register at
the new address and re-enter the write credentials. Changing to localhost does not delete Tailscale routes.
If a confirmed switch is interrupted after the reset but before the new address is saved, the old address
can still be configured with no passkeys. Keep the service stopped and retry the switch.

`beacon open` prints a temporary sign-in link; open it yourself. The collector's `beacon init` and
`beacon source add` commands store credentials in `unattended.kdbx`. The key file is `unattended.keyx` on
macOS (with a Time Machine exclusion). On Linux, setup uses an available Secret Service over a local Unix socket,
otherwise it uses a private key file. Cancellation during key-store selection does not trigger fallback. Before
linking a staged and synced key file, first setup checks for cancellation again. Once the key is linked or Secret
Service confirms storage, setup finishes publishing the matching vault despite cancellation.
Back up the key separately. `beacon vault key-file PATH` writes an exclusive `0600` copy for KeePassXC.
Delete that copy when done. See [the vault instructions](go-approvals.md#unattended-vault).
If setup reports an incomplete vault, restore the matching database or key before continuing; setup will not
generate a replacement beside the remaining file.

### Verify Signal credentials for localhost Beacon

Before first setup or on an existing localhost installation, run this in a terminal:

```sh
beacon setup verify-signal --signal-origin https://signal.example.com --person @your-handle
```

Use the HTTPS origin and your own Signal handle (or `act_…` person ID) from your trusted Signal account,
not from either credential. Paste the `beacon-setup:v1:` code from Signal’s `/beacon` page and then the
separately provisioned collector key at the hidden prompts. The raw collector key contains no origin; only
paste one provisioned for the origin you supplied. If the setup code names a different origin, neither key
is sent. Both keys must match Signal’s API-key format and be different before Beacon makes any request.
Format alone does not verify ownership or scopes. Existing approval and collector settings must agree with
the supplied origin and person.
Use `--state-dir DIR` or `--config PATH` if this installation uses nondefault paths.

These are the grants for a collector set up from Signal's Beacon page: checked here, applied with a v1 code, or
issued by [pairing](#connect-signal-offline-on-a-new-installation) (DEC-44). An administrator-made collector set up
with `beacon init` keeps its identity-prefix grant ([configuration](configuration.md#the-signal-key)).
The approval-app integration must hold exactly `read` and `write`. The collector must be a different
integration for the same active person with exactly `read`, `write`, and `relay`. `read` lets Beacon find
the supplied key’s grant in Signal’s key list. The relay grant must list exact identities attached to that
person (`github:user:`, `jira:account:`, `slack:user:`, or `email:`), not wildcard prefixes. Neither
integration may be an executor, reconciler, or directory integration. Beacon reads only the pinned Signal
origin; `beacon egress --signal-origin https://signal.example.com` lists those reads without contacting it.

The grant must cover each nonempty `person.identities` binding for an enabled provider source, keyed by
the source’s configured name. Unused entries and test fixtures are not checked. With no such bindings,
success verifies ownership and the grant only, not readiness for an unconfigured data source.

This command **only verifies the credentials you enter**. It does not open the vault, save credentials,
create a collector config, change a passkey, or activate delivery. You can repeat the check without stopping
the service. `beacon init` and `beacon setup --signal` remain separate configuration commands; the verifier
does not run either one.

### Connect Signal offline on a new installation

After the installer has initialized Beacon on localhost or your private Tailscale origin, sign in to Signal
and choose **Pair Beacon** on its Beacon page. The review address is separate from the trusted Signal origin.
The code lasts ten minutes and works once. Close any vault editor and run `~/.local/bin/beacon setup --pair`
in your terminal. If Beacon's installer-managed service is running, answer `y` when asked to briefly stop it.
Wait for the hidden prompt, then paste the code. Never put the code on the command line. Confirm the Signal
origin before Beacon sends anything, then confirm the verified `@handle`.

Beacon waits for the service to stop before asking for the code. It starts the service again and checks that it
answers after a successful pairing or a refusal that saved nothing on this computer. It checks the installed
binary against the install receipt before stopping and again before starting the service. If pairing stops after
publishing files, Beacon leaves the service stopped and prints the command to start it after you finish pairing.
If stopping times out, no pairing changes are made and Beacon does not attempt a restart; the requested stop
may still finish. A service that was already stopped stays stopped. For a custom job or state directory, use
[Service controls](#service-controls) to stop and start your service yourself.

You can supply `--signal-origin ORIGIN` to pin the origin independently, and `--person @handle` (or an
`act_…` ID) to require a specific person. A bound installation cannot change its Signal origin or person by pairing.
The code's origin must be ASCII. Signal accepts `http://localhost` in a code, but Beacon accepts HTTP only
with a literal loopback IP. Bare `beacon setup` still issues a passkey setup code.

Beacon reads [server capabilities](protocol.md#server-capabilities) before exchanging the code. If the check fails,
the format is incompatible, or the server reports that pairing support is missing, Beacon stops with the reason
and leaves the code usable within its original ten-minute window. Older servers
without a capabilities route still use the existing pairing checks. Beacon exchanges the code once, then verifies the approval app, the assistant agent and the collector's
exact relay grant. It saves all three keys together in separate slots in the unattended vault. On the same
Mac, a new code rotates those keys only for the same actors. Signal issues and rotates keys before the final
confirmation, so declining the `@handle` or failing a person check does not undo the exchange. Use **Disconnect**
on that account's Beacon page to revoke the issued keys; a previously paired Mac must be paired again. If
the exchange outcome is unknown, Signal may have issued keys and the Mac may need to be paired again.
A refusal that reports nothing changed leaves existing keys in place; do not disconnect for that refusal.
Pairing on another Mac replaces the requested keys on Signal; use one Mac per account. If a code is refused as
expired, used or disconnected, get a new one from the Beacon page. If Signal reports a collector made by an
administrator, use the existing installation as described below or ask the administrator for help.

After pairing, your AI app can launch [`beacon mcp`](commands.md#beacon-mcp) without a Signal URL or key in its config.

For the older `beacon-setup:v1:` code, use:

```sh
beacon setup apply-signal --signal-origin https://signal.example.com --person @your-handle
```

For v1, use the same independent origin and person selection and the same two hidden prompts as above. There is
no need to run `verify-signal` first. Apply repeats the ownership, role and exact-grant checks while it
holds the offline instance lock. With v1 it reads Signal but does not create, rotate or revoke a key there.

This path requires an initialized, previously unbound instance on localhost or Tailscale with an accessible unattended
vault, no existing collector config or Signal binding, and no Swift cutover. A passkey is optional. The
journal must contain only its header, optionally followed by one intact initial passkey enrollment. Apply
refuses any action history (even if delivered), other journal entries, incomplete enrollment or an unavailable
instance lock. It does not repair or reset anything. Use the normal installer paths; `--state-dir DIR` can
select another initialized instance, but custom collector configs are not supported by this command.

Beacon prepares private, nonsecret files in `signal-onboarding/` inside the state directory, then saves the
bound keys together in the existing `unattended.kdbx`. The connection is unavailable until the matching vault
commit. The collector starter is `signal-onboarding/config.yaml`: read-only,
dry-run, with empty rules and no sources. Apply does not import credentials, copy rules or cursors, read
Slack, or start a service or collector. A later explicit service start enables approval record delivery
for this journal. The starter is never supervised; to check it separately, use
`beacon run --once --config /path/to/state/signal-onboarding/config.yaml`.

If interrupted, leave the files in place and the service stopped. For v2, get a new code for the same account
and rerun `beacon setup --pair`. For v1, rerun `apply-signal` with the same origin, person and keys; it does not rotate keys.
Beacon verifies the keys again and refuses edited or inconsistent preparations and partial vault commits.
After a review origin switch, rerunning v1 `apply-signal` returns `setup_state_conflict`: it requires the
original setup state. This does not disconnect the committed pair; do not rerun v1 to verify the switch.
Until an interrupted preparation is completed, approval startup and the collector starter refuse to use it.
If the service was already stopped when you retried pairing, use [Service controls](#service-controls)
to start it after pairing succeeds.

After preparation, `beacon init` (including `--force`) cannot overwrite that instance, and `beacon setup --signal`
does not enroll or rotate a single approval-app key there. `beacon init` cannot run concurrently with apply on
the same state directory.
Independent legacy instances can still initialize with their own config and vault.
An origin switch cannot take over an incomplete pair: it refuses before replaying the journal, discovering
a new Tailscale origin or resetting passkeys. Use the same setup path to finish an interrupted connection
before [changing the review address](#origin-and-passkeys).

### Start collecting after pairing

Run `beacon source add github --repo OWNER/REPO --new-read-token`. Open the token link it prints, choose
its resource owner and repositories, and verify the permissions are read-only. Paste the token at the hidden
prompt. If Signal does not allow that GitHub identity, ask an admin to attach it to you, then pair again.
Beacon shows counts from an in-memory dry run. The starter rules send GitHub titles, repository names and
actors to Signal unsealed. Only Gmail and Calendar content is sealed at rest by these starter rules.
Answer `y` to `Send these to Signal? [y/N]` to save and accept the source. The preview itself posts nothing.

Some rules hold items instead of sending them. Held items are not sent: they stay on this Mac in the local
queue, and nothing can release them until Phase 5 adds that step. `beacon status` and **Needs you** show how
many are held, by source and reason. Do not change a rule to `hold` to try it out. To send a kind of item,
check what it would send and change its rule to `send` with a [rules proposal](go-approvals.md#paired-collector-rules).

After saving, in a terminal Beacon asks `Restart Beacon now to use the accepted collector configuration? [y/N]`
if the installed service is running for the default state directory. Without a terminal, pass `--manage-service`
to authorize that restart; it does not skip `Send these to Signal?`. Beacon waits for the service to stop,
starts it again, and checks that its approval socket answers. If it was already stopped, Beacon leaves it stopped
and prints the start command. If you decline or Beacon cannot restart it, follow the printed service commands
when ready. Your source stays accepted.

For Google, get the company's Desktop OAuth client JSON. Run
`beacon source add google --client-file /path/to/client.json --open` and approve read-only access in the browser.
Use the company email attached to your Signal person. If your grant has multiple email identities, also pass
`--account EMAIL`. Common public email domains such as `gmail.com` and `outlook.com` are refused: a shared
public domain does not identify colleagues.
In Terminal, Beacon asks `Also send each email's text, sealed, so your assistant can read and act on it? [y/N]`
before opening Google consent. The default (or `--no-email-text`) uses `gmail.metadata`. Answer `y` or use
`--email-text` in Terminal to request `gmail.readonly` instead. The starter sends plain-text bodies only for
addressed, non-bulk mail from the account's domain, sealed for you and your agents. Your assistant may pass this
text to its model provider. The local [private list](configuration.md#seal) can raise matching items to owner-only.
The first paired source enrollment (GitHub or Google) initializes the list if empty, as does enabling email text
on an older collector with no list. In Terminal, you can add private domains such as your law firm's, bank's or
accountant's; press Enter to skip. The domains stay local.

Beacon verifies the Gmail profile and previews matching items by count, not by showing message text. Add `--gmail`
for Gmail only; this path does not enable Drive. At the send prompt, Beacon refuses to save if Signal does not restrict
`gmail:*` and (if using Calendar) `calendar:*`. It prints the `signal admin restrict 'PREFIX:*'` command for each
missing prefix. Ask the admin, then rerun enrollment. After accepting, the same restart flow applies.

To add text later, run `beacon source add google --email-text --reconsent --open` in Terminal. Beacon uses the
stored OAuth client, asks Google for fresh consent, and verifies the new grant against your enrolled Gmail profile.
Google's browser consent is the human gate for the grant. The terminal check is a heuristic for an interactive
session, not proof of human presence.
Then answer `y` in Terminal to save the grant and update the starter colleague rule and its pin. It refuses an edited rules file
without overwriting it. If the private list is empty, reconsent offers the same optional domain prompt and shows
the built-in list before asking to save it. A nonempty list is preserved. Reconsent does not reset cursors or backfill
events already sent. The separate restart prompt still applies.
If you decline the local change after granting access in Google, you can revoke access in Google Account permissions,
but that also revokes the earlier headers-only grant for the same OAuth client.

The service uses the separate private `signal-collector/` directory once its config is in send mode. Do not
edit its `config.yaml` or `rules.yaml`. Use a consented source enrollment, the terminal reconsent path above, or a
[passkey-approved rules change](go-approvals.md#paired-collector-rules).
Older paired configs without a rules pin still load; the next approved publication adds it. If you see
`rules.yaml changed outside an approved change`, restore the last approved exact file from a trusted copy;
do not remove the pin or try to bypass it. Beacon finishes an interrupted change only if the staged rules match
the committed pin. It checks at service startup, when a sending collector starts (including a supervisor
reload), and during approval read-back. `an approved rules change is still being applied` means there is a
matching stage; leave the files in place for recovery. If Beacon cannot verify the collector configuration,
it runs approvals without it.
An approved rules change reloads the supervised collector on its next pass without restarting the approval service.
Do not downgrade to a build that predates DEC-66 after using rules approvals; it does not understand their journal records or enforce the pin.
`beacon source review github` (or `gmail` or `calendar`) repeats the open-state review. Existing installations with an ordinary collector
keep their ordinary source setup.

### Pair an existing administrator-made collector installation

On localhost or Tailscale, run `beacon setup --pair` as above, paste a new v2 code at the hidden prompt,
and confirm the handle. Beacon recognizes the existing collector from its config and matching unattended vault entry
(or the committed v1 starter). It requests only the approval app and assistant and verifies them against the
existing origin, person and any approval-app actor pin, including the Swift archive pin. It does not send,
replace or recheck the collector key's grant. If the installation needs new approval-app settings, Beacon
saves them only after the role keys are committed. The passkey, rules, collector configuration and cursors stay as
they were. After the service starts, `beacon doctor` reports the installation as paired if startup confirmed
both local bindings. It still reports the existing collector, not a new managed collector. The legacy v1
approval-app code still works with `beacon setup --signal` on an ordinary legacy install, but does not pair an assistant.

### Use Signal in your AI app after pairing

From your terminal, run one of these for the app you already use:

```sh
beacon connect opencode        # OpenCode 2 or later
beacon connect claude          # Claude Code
beacon connect claude-desktop  # Claude Desktop on macOS
beacon connect codex           # Codex CLI or the ChatGPT app's Codex configuration
```

Open a new session in your project, then say **Start Signal**. Before saying **Start Signal** in Claude Desktop,
fully quit and reopen the app, then paste the line printed by `beacon connect claude-desktop` into your Project
instructions:

> When I say "Start Signal", and at the start of each conversation, call the signal start_session tool.

Look for `signal` under `/mcps` in OpenCode or `/mcp` in Claude Code or Codex. The app starts `beacon mcp`
and never needs a Signal key or URL in its MCP entry. If a different `signal` entry already exists, review it
before using `--replace` in OpenCode, Claude Code or Codex. Claude Desktop requires a manual edit instead.
See [the connect command](commands.md#beacon-connect) for details.

### Service controls

On macOS, from Terminal:

```sh
launchctl print "gui/$(id -u)/dev.beacon.serve"
launchctl bootout "gui/$(id -u)/dev.beacon.serve"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.beacon.serve.plist"
```

On Linux use `systemctl --user status beacon`, `systemctl --user stop beacon`, and `systemctl --user start beacon`.

Stop Beacon before running an offline setup command other than managed pairing. For the normal installed
instance, if launchd has unloaded the job or systemd reports it deactivating but the instance lock is still
held, setup waits up to 60 seconds for the lock. If the job is still running and can't be managed by `--pair`,
or its status can't be confirmed, setup refuses and shows the stop command. On timeout, check for a manually
started `beacon serve`, another setup command at its prompt, or a running migration before retrying setup.
A custom state directory does not use the installed job's status. Pairing without terminal input and output
will not stop a job unless you pass `--manage-service` with `--pair`. That flag skips
only the service prompt; it does not bypass hidden terminal input for the code or the identity checks.
Pairing does not ask for or use the code while waiting or if it refuses the lock.
`beacon setup --check-stopped` checks the lock immediately without waiting.

`beacon doctor` reports local setup problems without opening credentials. `beacon status --coverage` shows
collector progress, `beacon logs` prints the collector summary, and `beacon logs --service` reads the approval service log. Rerun
`scripts/install.sh` at the next audited commit without changing the origin. `scripts/install.sh --uninstall`
stops the job by its service identity, even if its unit file was removed. It removes the unit and the binary
recorded by this installer; an unrecognized binary or symlink stays in place. It keeps state, credentials,
configuration and Tailscale settings.

### Approval handler inventory

The Go service has these handlers. `beacon act types` lists the types enabled by the running service.

See [set up actions for your own organisation](action-setup.md) for the settings schema, provider CLI and named slots.

| Type | How to enable it |
| --- | --- |
| `github.merge` | Configure the GitHub account in `action-providers.json` and save separate read and write credentials in [Settings](go-approvals.md#provider-credentials-and-github). |
| `github.pr.create` | Configure the GitHub account as for `github.merge` and list the allowed repositories in `github.pr_create_repositories` in `action-providers.json`; omitted or empty disables it. It uses the same read and write credentials as merge (both need Contents and Pull requests read; only the write token gets Pull requests write). See [Open a GitHub pull request](go-approvals.md#open-a-github-pull-request). |
| `slack.post` | Configure the Slack workspace and user in `action-providers.json` and save separate read and write credentials in [Settings](go-approvals.md#slack-posts). The read token does not need `metadata.message:read`. |
| `agent.run` | With the service stopped, create `agent-runs.json` (`0600`) in the service state directory with the allowed models and named checkouts. Optionally override OpenCode discovery with an absolute `opencode` path. Restart the service to enable it. See the [example configuration](go-approvals.md#agent-runs-and-checkouts). Runs are approved by passkey, individually or under approve-all (never in an ordinary batch), not with a provider token. |
| `beacon.rules` | Available on a paired service. Review requires an accepted collector in send mode. Each [local rules change](go-approvals.md#paired-collector-rules) needs its own passkey assertion, not a provider token. |
| `gmail.send` | Configure `google.account` (the enrolled Gmail address) in `action-providers.json`, then connect the separate action read and write grants in [Settings → Google action grants](go-approvals.md#gmail-and-calendar-grants) from a browser on the Mac running Beacon. The two grants are checked at different steps. Intake and review need the action read grant: without it, proposals are refused as `not_configured`. Approval needs the sealed write grant: without it (for example after a passkey reset removes it), intake still succeeds and approval fails as `credential_unavailable`; disconnect and reconnect to restore it. Each [send](go-approvals.md#gmail-sends) needs its own passkey assertion and is never covered by approve-all. |

## One-time cutover from Beacon.app (D16)

Leave the old signed CLI and app in place while draining. Do not run these steps against live services from CI
or an agent session. Keep proposers paused until the last step.

If `~/Library/Application Support/beacon/act.json` remains but there is no Swift journal (`app/journal.sqlite`)
or unfinished tether session, use the ordinary installer without `--migrate-swift`. Go leaves this old client
trust file untouched; you can remove just `act.json` once the old CLI and app are retired. If a Swift journal is
missing unexpectedly, recover it before switching.

1. **Inventory the switched types while the old app and key still work.** Record the enabled types with the old
   `beacon act types` and check which of `github.merge`, `slack.post`, and `agent.run` Bosun routes to Beacon.
   Compare them with the audited Go build and the [handler inventory](#approval-handler-inventory); have the
   required account and checkout configuration ready before proceeding. Do not revoke the old Signal key if any
   required handler is missing. **Pause new proposals** without changing
   Bosun's route. Resolve or withdraw every pending request, finish
   started work and active runs, and reconcile unknown outcomes by reading back. Return final results to callers.
   Wait for Signal to acknowledge the last Swift record. If anything cannot drain, stay on Swift. Do not repeat
   the operation or copy an old approval into the Go journal.
2. **Quit Swift from its menu.** Do not use socket quit or SIGTERM against a build that predates deferred quit.
   Remove Beacon.app from Login Items and disable any custom startup job or other copy. If `launchctl print
   "gui/$(id -u)/dev.beacon.agent"` shows the retired collector job, run
   `launchctl bootout "gui/$(id -u)/dev.beacon.agent"`. Check `user/$(id -u)/dev.beacon.agent` too and boot it out
   there if loaded. Keep the collector configuration and state in place.
3. In the audited fork on the new version run:

   ```sh
   ./scripts/install.sh --migrate-swift --origin tailscale
   ```

   Use localhost instead if wanted. The installer does not quit or relaunch Swift. On macOS it checks both launchd
   domains even on an ordinary upgrade. Before snapshotting it moves the unloaded plist out of LaunchAgents to
   `~/Library/dev.beacon.agent.plist.disabled`. For a Swift cutover it also renames the stopped installed bundle's
   `Contents/MacOS/Beacon` executable to `Beacon.disabled`. It checks again before starting Go. The disabled
   paths stay parked even after a failed install. If draining failed before
   archiving, with Go stopped and the old key still valid you can move the executable back and finish in Swift.
   The journal must have no pending work, starts without results, unclosed runs or undelivered records.
   The installer archives an owner-only SQLite snapshot including committed WAL as
   `~/Library/Application Support/beacon/swift-archive/journal.sqlite`. The Go journal is strictly newer and
   starts with an empty outbox. No Swift proposal, approval, ID or action is imported or replayed. Before handoff
   and on retry the installer checks the archive checksum and compares it with the closed source including committed
    WAL. Verification is silent on success; the archive notice appears only when a snapshot is first saved.
    If either changed, stop and keep both copies; do not discard the archive to force a retry.
4. Register the passkey with the printed link and code. **Before rotating**, confirm the Go build covers the type
   inventory in step 1 and that the required configuration is ready. Then in Signal `/beacon`, **rotate the key of
   the same app actor**, revoking the previous key. Stop the Go job, connect the new code in hidden input, and import the
   existing collector items if you have a collector config:

   ```sh
   launchctl bootout "gui/$(id -u)/dev.beacon.serve"
   ~/.local/bin/beacon setup --signal
   ~/.local/bin/beacon vault import-keychain
   launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.beacon.serve.plist"
   ```

   The import refuses GitHub and Slack grants that are not demonstrably read-only. If denied, issue a new read
   token and use the [source setup commands](commands.md#beacon-source-add); for a new GitHub fine-grained PAT
   follow the `--new-read-token` instructions. The import reads only collector entries named by the config.
   macOS may ask once for each old item. Import does not read the Swift app's vault key or provider write
   credentials, replace a Go entry, or delete an old item. The old approval-app key is not imported; the new code
   is verified against the archived actor and person.
5. With the job stopped, configure the provider bindings in `action-providers.json` and, to enable `agent.run`, put
   `agent-runs.json` in the same state directory, as described in the [handler inventory](#approval-handler-inventory).
   Bootstrap the job again.
   Open Settings with `beacon open` and save distinct provider read and write tokens with an assertion. Importing
   collector credentials does not enable provider writes. The write tokens are re-entered after enrollment, not
   copied into the unattended vault.
6. Run `beacon act types` at the original socket path and confirm it covers every switched type. Check the
   collector still has its config and cursors. On **stage only**, with an old journal already acknowledged for
   this actor and no other proposals entering the new journal:

   - Submit one controlled `beacon act propose < stage-proposal.json` for a fixture PR you own. Do not approve it.
     Confirm Signal accepts the proposal as a new `201` record at `beacon:<new jrn_…>:1`.
   - Using the **rotated key for that same app actor**, submit a valid, synthetic `app.action.proposed` to stage's
     `POST /api/app-records` with the archived journal ID and its next unused sequence (last acknowledged plus one).
     Use a proposed record from [Beacon's checked-in journal fixture](../contracts/journal.json)
     as a shape example and recalculate the stage-specific fields:
     use a fresh proposal ID, current time with a valid expiry, matching stage person, valid target, correctly salted
     `params_hash`, and a fresh replay nonce. Expect `409 conflict` with `details.reason: "journal_order"`. An exact replay, a revoked
     key, or an invalid body does not test ordering. Keep the key out of shell history and command arguments.
   - Withdraw the controlled proposal. Do not launch Swift or make a provider write to test rejection.

   Once verified, remove Beacon.app, its old `app/` vault files and `act.json`, and remove the
   old items in Keychain Access. Keep `swift-archive/` and all collector state. Resume proposals without changing
   the routes. Rerunning the Go installer should require no Keychain prompt.
