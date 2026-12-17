// The Beacon gate for OpenCode (DEC-112). Before a shell command runs, it parses the command, and for
// each program on the catch list it asks Beacon whether one of the person's rules allows it. Without a
// rule, it proposes a `command.permit` and holds the tool call until the person answers in Beacon:
// allowed, the command runs; declined, the agent gets the person's note. It fails closed: when Beacon
// cannot take or answer the request, the command does not run.
//
// It also refuses any tool call that touches its own files or Beacon's private state, so an agent
// cannot change the rules or answer for the person.

import { execFile, spawnSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"
import { caught, parse, wire } from "./parse.js"

const here = dirname(fileURLToPath(import.meta.url))
const POLICY = JSON.parse(readFileSync(join(here, "catch.json"), "utf8"))
const MAX_WRITTEN = 32000
const WAIT_SECONDS = 24 * 60 * 60
const RETRY_MS = 10_000
const REASON = "The OpenCode gate is holding this command until you answer."
const NOT_RUN = "Do not try to run it another way; say in your report what you needed it for."

function stateDir() {
  if (process.env.BEACON_STATE_DIR?.startsWith("/")) return process.env.BEACON_STATE_DIR
  if (process.platform === "darwin") return join(homedir(), "Library", "Application Support", "beacon")
  const base = process.env.XDG_STATE_HOME?.startsWith("/") ? process.env.XDG_STATE_HOME : join(homedir(), ".local", "state")
  return join(base, "beacon")
}

function beaconPath() {
  if (process.env.BEACON_BIN) return process.env.BEACON_BIN
  const installed = join(homedir(), ".local", "bin", "beacon")
  return existsSync(installed) ? installed : "beacon"
}

export const protectedPaths = () => [here, stateDir(), "act.sock", "command-rules.json", "command-matches.jsonl"]

// cli calls the Beacon CLI and returns its exit code and parsed JSON output (null if unreadable). When
// Beacon started this OpenCode, BEACON_STATE_DIR names its state directory.
export function cli(bin = beaconPath(), state = process.env.BEACON_STATE_DIR) {
  return (args, input) =>
    new Promise((resolve) => {
      const full = state?.startsWith("/") && args[0] === "act" ? ["act", "--state-dir", state, ...args.slice(1)] : args
      const child = execFile(bin, full, { maxBuffer: 1 << 20 }, (error, stdout, stderr) => {
        let out = null
        try {
          out = JSON.parse(stdout)
        } catch {}
        // The first line of Beacon's own error output, to say why a request could not be taken.
        const problem = String(stderr || (error && !out ? error.message : "")).split("\n")[0].slice(0, 200)
        resolve({ code: error ? (typeof error.code === "number" ? error.code : -1) : 0, out, problem })
      })
      // A child that exits before reading its input closes the pipe: its exit status and output decide, so a
      // failed write (EPIPE) must not become an unhandled error that stops OpenCode.
      child.stdin.on("error", () => {})
      child.stdin.end(input ?? "")
    })
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function entryFor(out, id) {
  if (!out) return null
  const list = Array.isArray(out.proposals) ? out.proposals : [out]
  return list.find((e) => e && (e.proposal_id === id || e.id === id)) ?? null
}

export function createGate({ run = cli(), cwd = () => process.env.PWD || process.cwd(), retryMs = RETRY_MS, pending = new Set() } = {}) {
  // ask proposes one permit and waits for its end. It returns { allow, message }.
  async function ask(command, written, event) {
    const params = { ...wire(command), as_written: [...written].slice(0, MAX_WRITTEN).join(""), cwd: cwd().slice(0, 1024) }
    const request = {
      type: "command.permit",
      params,
      reason: REASON,
      agent: { name: `opencode-${event.agent || "agent"}`.replace(/[^A-Za-z0-9_.:@/-]/g, "-").slice(0, 200) },
    }
    if (/^[A-Za-z0-9_.:@/-]{1,200}$/.test(event.sessionID || "")) request.agent.session = event.sessionID
    for (;;) {
      const proposed = await run(["act", "propose"], JSON.stringify(request))
      const id = proposed.out?.id
      if (proposed.code !== 0 || typeof id !== "string") {
        const code = proposed.out?.error
          ? ` (${proposed.out.error}${proposed.out.field ? " " + proposed.out.field : ""})`
          : proposed.problem
            ? ` (${proposed.problem})`
            : ""
        return { allow: false, message: `Beacon could not take the approval request for this command${code}, so it did not run. ${NOT_RUN}` }
      }
      pending.add(id)
      try {
        for (;;) {
          const waited = await run(["act", "wait", id, "--until", "ended", "--timeout", String(WAIT_SECONDS)])
          const entry = entryFor(waited.out, id)
          if (!entry || entry.error) {
            await sleep(retryMs) // Beacon restarting or busy: the proposal stays in its journal
            continue
          }
          switch (entry.status) {
            case "executed":
              return { allow: true }
            case "declined": {
              const note = typeof entry.note === "string" && entry.note ? `: ${entry.note}` : "."
              return { allow: false, message: `The person declined this command${note}` }
            }
            case "expired": // unanswered for 24 hours: proposed again, so a request waits indefinitely
            case "failed": // a Beacon restart caught it before it was recorded: ask again
              break
            case "withdrawn":
              return { allow: false, message: `The approval request for this command was withdrawn, so it did not run. ${NOT_RUN}` }
            default:
              continue // still pending, or a wait that timed out
          }
          break
        }
      } finally {
        pending.delete(id)
      }
    }
  }

  async function evaluate(event) {
    const resources = Array.isArray(event.resources) ? event.resources.filter((r) => typeof r === "string") : []
    const guarded = protectedPaths()
    if (resources.some((r) => guarded.some((p) => r.includes(p)))) {
      event.effect = "deny"
      event.message = "Beacon's gate, rules and approval state cannot be read or changed from a session."
      return
    }
    if (event.action !== "shell" && event.action !== "bash") return
    const held = []
    for (const written of resources) {
      for (const command of parse(written, POLICY)) {
        if (!caught(command, POLICY)) continue
        const check = await run(["act", "command-check"], JSON.stringify(wire(command)))
        if (check.code === 0 && typeof check.out?.rule === "string") continue
        held.push({ command, written })
      }
    }
    if (!held.length) return
    for (const { command, written } of held) {
      const answer = await ask(command, written, event)
      if (!answer.allow) {
        event.effect = "deny"
        event.message = answer.message
        return
      }
    }
    event.effect = "allow"
  }

  return { evaluate, pending }
}

export default {
  id: "beacon-gate",
  async setup(ctx) {
    const pending = new Set()
    const gate = createGate({ pending, cwd: () => ctx?.directory || process.env.PWD || process.cwd() })
    process.once("exit", () => {
      // Withdraw what this OpenCode process was waiting on; nothing will run it now.
      const state = process.env.BEACON_STATE_DIR?.startsWith("/") ? ["--state-dir", process.env.BEACON_STATE_DIR] : []
      for (const id of pending) spawnSync(beaconPath(), ["act", ...state, "withdraw", id], { timeout: 5000, stdio: "ignore" })
    })
    await ctx.permission.hook("evaluate", gate.evaluate)
  },
}
