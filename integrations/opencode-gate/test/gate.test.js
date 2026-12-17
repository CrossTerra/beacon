import assert from "node:assert/strict"
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { test } from "node:test"
import { fileURLToPath } from "node:url"
import { cli, createGate, protectedPaths } from "../index.js"
import { caught, parse, wire } from "../parse.js"

const here = dirname(fileURLToPath(import.meta.url))
const policy = JSON.parse(readFileSync(join(here, "..", "catch.json"), "utf8"))
const corpus = JSON.parse(readFileSync(join(here, "corpus.json"), "utf8"))
const held = (cmd) => parse(cmd, policy).filter((c) => caught(c, policy))

test("the corpus: side effects are held and normal work passes", () => {
  const missed = corpus.must_hold.filter((cmd) => held(cmd).length === 0)
  const falseHolds = corpus.must_pass.filter((cmd) => held(cmd).length > 0)
  assert.deepEqual(missed, [], "not held")
  assert.deepEqual(falseHolds, [], "held but should pass")
})

test("commands are parsed into program, subcommand, options and arguments", () => {
  assert.deepEqual(parse("gh pr merge 5439 --repo CrossTerra/monorepo --squash", policy), [
    { program: "gh", subcommand: ["pr", "merge"], options: [{ name: "--repo", value: "CrossTerra/monorepo" }, { name: "--squash", value: null }], arguments: ["5439"] },
  ])
  // options before the subcommand, --opt=value, and grouped short flags
  assert.deepEqual(parse("gh -R o/r pr view --json=title -wc 7", policy), [
    { program: "gh", subcommand: ["pr", "view"], options: [{ name: "-R", value: "o/r" }, { name: "--json", value: "title" }, { name: "-w", value: null }, { name: "-c", value: null }], arguments: ["7"] },
  ])
  assert.deepEqual(parse("aws --region us-east-1 ec2 describe-instances --output json", policy)[0].subcommand, ["ec2", "describe-instances"])
  assert.deepEqual(parse("acli jira workitem view CS-1", policy)[0].subcommand, ["jira", "workitem", "view"])
  // options the catch list names as flags never take the next word
  assert.deepEqual(parse("git push -u origin fix-add", policy), [
    { program: "git", subcommand: ["push"], options: [{ name: "-u", value: null }], arguments: ["origin", "fix-add"] },
  ])
  assert.deepEqual(parse("git push --force origin main", policy)[0].arguments, ["origin", "main"])
  assert.deepEqual(parse("git push --repo other origin main", policy)[0].options, [{ name: "--repo", value: "other" }])
})

test("wire marks anything shortened to fit as embedded", () => {
  const long = "x".repeat(4001)
  assert.equal(wire(parse(`gh pr view --repo ${long}`, policy)[0]).embedded, true)
  assert.equal(wire(parse(`gh pr view ${"a ".repeat(65)}`, policy)[0]).embedded, true)
  assert.equal(wire(parse("gh pr view 1", policy)[0]).embedded, undefined)
  assert.equal(wire({ program: "g h", subcommand: [], options: [], arguments: [] }).program, "unknown")
})

// fakeBeacon answers the CLI calls the gate makes, and records them.
function fakeBeacon({ rules = {}, outcomes = [], propose = null }) {
  const calls = []
  let n = 0
  const run = async (args, input) => {
    calls.push({ args, input: input ? JSON.parse(input) : undefined })
    const [, op] = args
    if (op === "command-check") {
      const c = JSON.parse(input)
      const key = [c.program, ...c.subcommand].join(" ")
      return { code: 0, out: { rule: rules[key] ?? null } }
    }
    if (op === "propose") return propose ?? { code: 0, out: { id: `act_${++n}`, status: "pending", version: 1 } }
    if (op === "wait") {
      const next = outcomes.shift() ?? { status: "pending" }
      if (next.error) return { code: 1, out: { error: next.error } }
      return { code: 0, out: { proposals: [{ proposal_id: args[2], version: 2, ended: next.status !== "pending", ...next }] } }
    }
    return { code: 2, out: null }
  }
  return { run, calls }
}

const shell = (command) => ({ action: "shell", resources: [command], sessionID: "ses_abc", agent: "build" })

test("a command no rule allows is held until the person allows it", async () => {
  const beacon = fakeBeacon({ outcomes: [{ status: "pending" }, { status: "executed" }] })
  const gate = createGate({ run: beacon.run, cwd: () => "/work", retryMs: 1 })
  const event = shell("gh pr merge 12 --repo o/r --squash")
  await gate.evaluate(event)
  assert.equal(event.effect, "allow")
  const proposal = beacon.calls.find((c) => c.args[1] === "propose").input
  assert.equal(proposal.type, "command.permit")
  assert.deepEqual(proposal.agent, { name: "opencode-build", session: "ses_abc" })
  assert.equal(proposal.params.as_written, "gh pr merge 12 --repo o/r --squash")
  assert.equal(proposal.params.cwd, "/work")
  assert.deepEqual(proposal.params.subcommand, ["pr", "merge"])
  assert.equal(beacon.calls.filter((c) => c.args[1] === "wait").length, 2)
  assert.equal(gate.pending.size, 0)
})

test("a rule lets a command through without a proposal, and other programs are not checked", async () => {
  const beacon = fakeBeacon({ rules: { "gh pr view": "seed-gh-pr-view" } })
  const gate = createGate({ run: beacon.run })
  for (const command of ["gh pr view 7 --json title", "ls -la", "git status"]) {
    const event = shell(command)
    await gate.evaluate(event)
    assert.equal(event.effect, undefined, command)
  }
  assert.deepEqual(beacon.calls.map((c) => c.args[1]), ["command-check"])
})

test("a decline reaches the agent with the person's note", async () => {
  const beacon = fakeBeacon({ outcomes: [{ status: "declined", note: "Merges go through Beacon." }] })
  const event = shell("gh pr merge 12")
  await createGate({ run: beacon.run }).evaluate(event)
  assert.equal(event.effect, "deny")
  assert.equal(event.message, "The person declined this command: Merges go through Beacon.")
})

test("every held command in one call must be allowed", async () => {
  const beacon = fakeBeacon({ rules: {}, outcomes: [{ status: "executed" }, { status: "declined" }] })
  const event = shell("gh pr merge 1 && gh pr close 2")
  await createGate({ run: beacon.run }).evaluate(event)
  assert.equal(event.effect, "deny")
  assert.equal(beacon.calls.filter((c) => c.args[1] === "propose").length, 2)
})

test("an expired request is proposed again, and a lost wait is retried", async () => {
  const beacon = fakeBeacon({ outcomes: [{ error: "unavailable" }, { status: "expired" }, { status: "executed" }] })
  const event = shell("gh pr merge 1")
  await createGate({ run: beacon.run, retryMs: 1 }).evaluate(event)
  assert.equal(event.effect, "allow")
  const proposals = beacon.calls.filter((c) => c.args[1] === "propose")
  assert.equal(proposals.length, 2)
})

test("it fails closed when Beacon cannot take the request", async () => {
  for (const [propose, why] of [
    [{ code: 1, out: { error: "invalid", field: "/type" } }, "(invalid /type)"],
    [{ code: 1, out: null, problem: "this state directory is not set up for Go Beacon" }, "(this state directory is not set up for Go Beacon)"],
    [{ code: -1, out: null }, "request for this command, so"],
  ]) {
    const beacon = fakeBeacon({ propose })
    const event = shell("gh pr merge 1")
    await createGate({ run: beacon.run }).evaluate(event)
    assert.equal(event.effect, "deny")
    assert.match(event.message, /did not run/)
    assert.ok(event.message.includes(why), event.message)
  }
  // An unusable rules check falls back to asking, never to running.
  const event = shell("gh pr view 1")
  const run = async (args) => (args[1] === "command-check" ? { code: 1, out: { error: "unavailable" } } : { code: 1, out: null })
  await createGate({ run }).evaluate(event)
  assert.equal(event.effect, "deny")
})

test("a withdrawn request is a refusal, and a failed one is asked again", async () => {
  const withdrawn = shell("gh pr merge 1")
  await createGate({ run: fakeBeacon({ outcomes: [{ status: "withdrawn" }] }).run }).evaluate(withdrawn)
  assert.equal(withdrawn.effect, "deny")
  const beacon = fakeBeacon({ outcomes: [{ status: "failed" }, { status: "executed" }] })
  const failed = shell("gh pr merge 1")
  await createGate({ run: beacon.run }).evaluate(failed)
  assert.equal(failed.effect, "allow")
  assert.equal(beacon.calls.filter((c) => c.args[1] === "propose").length, 2)
})

test("the gate's files and Beacon's state cannot be touched", async () => {
  const beacon = fakeBeacon({})
  const gate = createGate({ run: beacon.run })
  for (const path of protectedPaths()) {
    for (const action of ["read", "edit", "shell"]) {
      const event = { action, resources: [`cat ${path}/x`] }
      await gate.evaluate(event)
      assert.equal(event.effect, "deny", `${action} ${path}`)
    }
  }
  assert.equal(beacon.calls.length, 0)
})

test("cli names Beacon's state directory when Beacon started OpenCode", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gate-"))
  const bin = join(dir, "beacon")
  writeFileSync(bin, `#!/bin/sh\nprintf '{"args":"%s"}' "$*"\n`)
  chmodSync(bin, 0o755)
  const { out } = await cli(bin, "/state/beacon")(["act", "command-check"], "{}")
  assert.deepEqual(out, { args: "act --state-dir /state/beacon command-check" })
})

test("cli runs the Beacon binary with the command on standard input", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gate-"))
  const bin = join(dir, "beacon")
  writeFileSync(bin, `#!/bin/sh\ninput=$(cat)\nprintf '{"args":"%s","input":%s}' "$*" "$input"\necho "fixture problem" >&2\nexit 3\n`)
  chmodSync(bin, 0o755)
  const { code, out, problem } = await cli(bin, "")(["act", "command-check"], '{"program":"gh"}')
  assert.equal(code, 3)
  assert.equal(problem, "fixture problem")
  assert.deepEqual(out, { args: "act command-check", input: { program: "gh" } })
})

test("cli survives a Beacon that exits without reading its input", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gate-epipe-"))
  const bin = join(dir, "beacon")
  writeFileSync(bin, "#!/bin/sh\necho '{\"ok\":true}'\nexit 3\n")
  chmodSync(bin, 0o700)
  for (let i = 0; i < 5; i++) {
    const { code, out } = await cli(bin, "")(["act", "command-check"], "x".repeat(2 << 20))
    assert.equal(code, 3)
    assert.deepEqual(out, { ok: true })
  }
})
