// Parses shell commands into programs, subcommands, options and arguments, the way the gate needs them.
//
// It unwraps leading assignments, wrappers (env, sudo, command, exec, nohup, time, nice, timeout, xargs,
// caffeinate, doas, watch, stdbuf, unbuffer), absolute paths, `sh -c` and `bash -c` strings, `eval`,
// `find -exec`, chains, pipes, subshells and command and process substitution. Code an interpreter or
// shell runs from an argument or standard input (`python3 -c`, `node -e`, `osascript`, `... | bash`) that
// names a caught program is returned as an embedded command, which no rule can allow.

const WRAPPERS = new Set(["env", "sudo", "command", "exec", "nohup", "time", "nice", "timeout", "xargs", "caffeinate", "doas", "watch", "stdbuf", "unbuffer"])
const SHELLS = new Set(["sh", "bash", "zsh", "dash", "fish", "ksh"])
const INTERPRETERS = new Set(["python", "python3", "node", "bun", "deno", "ruby", "perl", "php", "osascript"])
const WORD = /^[a-z][a-z0-9-]{0,63}$/
const LONG = /^--[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
const SHORT = /^-[A-Za-z0-9]$/
const SHORTS = /^-[A-Za-z]{2,}$/
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/
const MAX_DEPTH = 6

function tokenize(s, subs) {
  const out = []
  let i = 0
  let word = ""
  let inWord = false
  const push = () => {
    if (inWord) out.push({ word })
    word = ""
    inWord = false
  }
  // The inner text of $( ... ) or ` ... `, honouring nesting for $( ).
  const readSub = (close) => {
    let depth = 1
    let inner = ""
    while (i < s.length) {
      const c = s[i]
      if (close === ")" && c === "(") depth++
      if (c === close && --depth === 0) break
      inner += c
      i++
    }
    i++
    return inner
  }
  while (i < s.length) {
    const c = s[i]
    if (c === "'") {
      inWord = true
      const j = s.indexOf("'", i + 1)
      word += j < 0 ? s.slice(i + 1) : s.slice(i + 1, j)
      i = j < 0 ? s.length : j + 1
      continue
    }
    if (c === '"') {
      inWord = true
      i++
      while (i < s.length && s[i] !== '"') {
        if (s[i] === "\\" && i + 1 < s.length) {
          word += s[i + 1]
          i += 2
        } else if (s[i] === "$" && s[i + 1] === "(") {
          i += 2
          const inner = readSub(")")
          subs.push(inner)
          word += `$(${inner})`
        } else if (s[i] === "`") {
          i++
          subs.push(readSub("`"))
        } else word += s[i++]
      }
      i++
      continue
    }
    if (c === "\\" && i + 1 < s.length) {
      inWord = true
      word += s[i + 1]
      i += 2
      continue
    }
    if ((c === "$" || c === "<" || c === ">") && s[i + 1] === "(") {
      // $( ) substitution, and <( ) or >( ) process substitution
      inWord = true
      i += 2
      const inner = readSub(")")
      subs.push(inner)
      word += `$(${inner})`
      continue
    }
    if (c === "`") {
      inWord = true
      i++
      subs.push(readSub("`"))
      continue
    }
    if (c === "&" && (word.endsWith(">") || s[i + 1] === ">")) {
      // 2>&1 and &> are redirections, not background operators
      inWord = true
      word += c
      i++
      continue
    }
    if (c === " " || c === "\t") {
      push()
      i++
      continue
    }
    if (c === "\n" || c === ";" || c === "|" || c === "&" || c === "(" || c === ")" || c === "{" && !inWord || c === "}" && !inWord) {
      push()
      const op = (c === "|" || c === "&") && s[i + 1] === c ? c + c : c
      out.push({ op })
      i += op.length
      continue
    }
    inWord = true
    word += c
    i++
  }
  push()
  return out
}

const basename = (p) => p.slice(p.lastIndexOf("/") + 1)
const escape = (p) => p.replace(/[.+]/g, "\\$&")
const namesCaught = (text, policy) =>
  Object.keys(policy.catch).some((p) => new RegExp(`(^|[^A-Za-z0-9_-])${escape(p)}([^A-Za-z0-9_-]|$)`).test(text))

const HEREDOC = /^__BEACON_HEREDOC_(\d+)__$/

// extractHeredocs replaces each here-document's operator with a placeholder word and removes its body, so the
// body is not read as commands. Only an operator outside quotes counts, and only a body whose delimiter line is
// found: an unterminated one is left in place and parsed as commands, which fails safe.
function extractHeredocs(command) {
  const lines = command.split("\n")
  const bodies = []
  const out = []
  let quote = ""
  for (let n = 0; n < lines.length; n++) {
    let line = lines[n]
    const found = []
    for (let i = 0; i < line.length; i++) {
      const c = line[i]
      if (quote) {
        if (c === "\\" && quote === '"') i++
        else if (c === quote) quote = ""
        continue
      }
      if (c === "\\") {
        i++
        continue
      }
      if (c === "'" || c === '"') {
        quote = c
        continue
      }
      if (c !== "<" || line[i + 1] !== "<" || line[i + 2] === "<") continue
      const m = /^<<(-?)[ \t]*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))/.exec(line.slice(i))
      if (!m) continue
      found.push({ start: i, end: i + m[0].length, strip: m[1] === "-", delim: m[2] ?? m[3] ?? m[4] })
      i += m[0].length - 1
    }
    let next = n + 1
    const taken = []
    for (const h of found) {
      let end = next
      while (end < lines.length && (h.strip ? lines[end].replace(/^\t+/, "") : lines[end]) !== h.delim) end++
      if (end >= lines.length) break // unterminated: leave this and later operators as written
      taken.push({ ...h, body: lines.slice(next, end).join("\n") })
      next = end + 1
    }
    for (const h of taken.reverse()) {
      bodies.push(h.body)
      line = line.slice(0, h.start) + ` __BEACON_HEREDOC_${bodies.length - 1}__ ` + line.slice(h.end)
    }
    out.push(line)
    n = taken.length ? next - 1 : n
  }
  return { text: out.join("\n"), bodies }
}

// parse returns every command the string runs, including those inside substitutions, shell strings and
// here-documents fed to a shell or an interpreter.
export function parse(command, policy, depth = 0) {
  if (depth > MAX_DEPTH) return [{ program: "sh", subcommand: [], options: [], arguments: [command], embedded: true }]
  const subs = []
  const { text, bodies } = extractHeredocs(command)
  const tokens = tokenize(text, subs)
  const out = []
  for (const sub of subs) out.push(...parse(sub, policy, depth + 1))
  let segment = []
  const flush = () => {
    if (segment.length)
      for (const c of parseArgv(segment, policy, depth, bodies)) {
        // A shell or interpreter reading code from standard input: look for caught names in the whole string.
        if (c.stdin) {
          if (namesCaught(command, policy)) out.push({ program: c.program, subcommand: [], options: [], arguments: [command], embedded: true })
        } else out.push(c)
      }
    segment = []
  }
  for (const t of tokens) {
    if (t.op !== undefined) flush()
    else segment.push(t.word)
  }
  flush()
  return out
}

function parseArgv(input, policy, depth, bodies = []) {
  const argv = []
  const fed = [] // here-document bodies this command reads on standard input
  for (let i = 0; i < input.length; i++) {
    const a = input[i]
    const h = HEREDOC.exec(a)
    if (h) {
      fed.push(bodies[Number(h[1])] ?? "")
      continue
    }
    if (/^\d*(>>?|<<?<?|&>>?|>&|<&)$/.test(a)) {
      i++ // a redirection and its target
      continue
    }
    if (/^\d*(>>?|<<?<?|&>>?|>&|<&)./.test(a)) continue
    argv.push(a)
  }
  let i = 0
  while (i < argv.length) {
    const a = argv[i]
    if (ASSIGNMENT.test(a)) {
      i++
      continue
    }
    const b = basename(a)
    if (WRAPPERS.has(b)) {
      if (b === "command" && /^-[a-zA-Z]*[vV]/.test(argv[i + 1] || "")) return [] // command -v only looks a name up
      i++
      while (i < argv.length && (argv[i].startsWith("-") || ASSIGNMENT.test(argv[i]))) {
        // options that take a value
        if (/^-(u|g|n|s|I|L|P|k)$/.test(argv[i]) && i + 1 < argv.length) i++
        i++
      }
      if (b === "timeout" && i < argv.length && /^\d/.test(argv[i])) i++
      if (b === "nice" && i < argv.length && /^-?\d+$/.test(argv[i])) i++
      continue
    }
    break
  }
  if (i >= argv.length) return []
  const program = basename(argv[i])
  const rest = argv.slice(i + 1)
  if (fed.length && SHELLS.has(program)) return fed.flatMap((body) => parse(body, policy, depth + 1))
  if (fed.length && (INTERPRETERS.has(program) || /^python3?\.\d+$/.test(program)) && fed.some((b) => namesCaught(b, policy)))
    return [{ program, subcommand: [], options: [], arguments: [...rest, ...fed], embedded: true }]
  if (SHELLS.has(program)) {
    const c = rest.findIndex((x) => /^-[a-z]*c[a-z]*$/.test(x))
    if (c >= 0 && rest[c + 1] !== undefined) return parse(rest[c + 1], policy, depth + 1)
    const script = rest.find((x) => !x.startsWith("-"))
    if (script === undefined || rest.includes("-") || rest.includes("-s")) return [{ program, stdin: true }]
  }
  if (program === "eval") return parse(rest.join(" "), policy, depth + 1)
  if (program === "find") {
    const out = []
    for (let j = 0; j < rest.length; j++) {
      if (!/^-(exec|execdir|ok|okdir)$/.test(rest[j])) continue
      const end = rest.findIndex((x, k) => k > j && (x === ";" || x === "+"))
      out.push(...parseArgv(rest.slice(j + 1, end < 0 ? rest.length : end), policy, depth + 1))
      j = end < 0 ? rest.length : end
    }
    return out
  }
  if (INTERPRETERS.has(program) || /^python3?\.\d+$/.test(program)) {
    if (program === "osascript" || namesCaught(rest.join(" "), policy))
      return [{ program, subcommand: [], options: [], arguments: rest, embedded: true }]
    if (!rest.some((x) => !x.startsWith("-")) || rest.includes("-")) return [{ program, stdin: true }]
    return []
  }
  const caught = policy.catch[program]
  const depthLimit = caught ? caught.depth : 1
  const subcommand = []
  const options = []
  const args = []
  for (let j = 0; j < rest.length; j++) {
    const a = rest[j]
    if (a === "--") {
      args.push(...rest.slice(j + 1))
      break
    }
    const eq = a.indexOf("=")
    if (a.startsWith("--") && eq > 2 && LONG.test(a.slice(0, eq))) {
      options.push({ name: a.slice(0, eq), value: a.slice(eq + 1) })
    } else if (LONG.test(a) || SHORT.test(a)) {
      // An option takes the next word as its value unless the catch list names it as a flag.
      const next = rest[j + 1]
      const flag = caught?.flags?.includes(a)
      options.push({ name: a, value: !flag && next !== undefined && !next.startsWith("-") ? rest[++j] : null })
    } else if (SHORTS.test(a)) {
      for (const f of a.slice(1)) options.push({ name: `-${f}`, value: null })
    } else if (subcommand.length < depthLimit && args.length === 0 && WORD.test(a)) {
      subcommand.push(a)
    } else {
      args.push(a)
    }
  }
  return [{ program, subcommand, options, arguments: args }]
}

// caught reports whether the gate must check this command with Beacon.
export function caught(c, policy) {
  if (c.embedded) return true
  const cfg = policy.catch[c.program]
  if (!cfg) return false
  if (cfg.only && !cfg.only.includes(c.subcommand[0] || "")) return false
  return true
}

const MAX_LIST = 64
const MAX_VALUE = 4000
const fits = (v) => v === null || [...v].length <= MAX_VALUE

// wire shapes a command for Beacon within its limits. Anything cut to fit, and an executable name Beacon
// would refuse, is marked embedded, so no rule can match a shortened command; the person still sees the
// command as written.
export function wire(c) {
  const program = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/.test(c.program) ? c.program : "unknown"
  const cut = (v) => (fits(v) ? v : [...v].slice(0, MAX_VALUE).join(""))
  const options = c.options.slice(0, MAX_LIST).map((o) => ({ name: o.name, value: cut(o.value) }))
  const args = c.arguments.slice(0, MAX_LIST).map(cut)
  const out = { program, subcommand: c.subcommand, options, arguments: args }
  const shortened =
    c.options.length > MAX_LIST || c.arguments.length > MAX_LIST || !c.options.every((o) => fits(o.value)) || !c.arguments.every(fits)
  if (c.embedded || program !== c.program || shortened) out.embedded = true
  return out
}
