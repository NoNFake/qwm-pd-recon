import { spawn } from "node:child_process"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"

export type Severity = "info" | "low" | "medium" | "high" | "critical"

export interface Scope {
  readonly domains: readonly string[]
  readonly cidrs: readonly string[]
  readonly ports?: readonly number[]
}

export interface Settings {
  readonly enabled: boolean
  readonly scope: Scope
  readonly proxy?: string
  readonly evidenceDir: string
}

export interface ReconInput {
  readonly domain: string
  readonly severity?: string
  readonly templates?: string
  readonly rateLimit?: number
}

export interface NormalizedInput {
  readonly domain: string
  readonly severity?: string
  readonly templates: readonly string[]
  readonly rateLimit: number
}

export interface LiveEndpoint {
  readonly url: string
  readonly status: number
  readonly title?: string
  readonly tech: readonly string[]
}

export interface NucleiFinding {
  readonly severity: Severity
  readonly templateId: string
  readonly name: string
  readonly host?: string
  readonly port?: number
  readonly protocol?: string
  readonly matchedAt: string
  readonly description: string
  readonly cves: readonly string[]
  readonly cwe?: string
  readonly cvssScore?: number
  readonly cvssVector?: string
  readonly data: Record<string, unknown>
}

export type ReconResult =
  | {
      readonly ok: true
      readonly subdomains: number
      readonly live: readonly LiveEndpoint[]
      readonly findings: readonly NucleiFinding[]
      readonly evidenceId: string
      readonly evidencePath: string
      readonly warnings: readonly string[]
    }
  | { readonly ok: false; readonly message: string }

const CONFIG_NAMES = ["fuckcode.json", "fuckcode.jsonc", "opencode.json", "opencode.jsonc"]
const SEVERITIES: readonly Severity[] = ["info", "low", "medium", "high", "critical"]
const ANSI = /\x1b\[[0-9;]*m/g

type Obj = Record<string, unknown>

function obj(value: unknown): Obj | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Obj) : undefined
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((item): item is string => typeof item === "string") : []
}

// Minimal JSONC support: block/line comments and trailing commas.
export function parseJsonc(raw: string): unknown {
  let out = ""
  let inString = false
  let escaped = false
  let lineComment = false
  let blockComment = false

  for (let i = 0; i < raw.length; i++) {
    const char = raw[i]!
    const next = raw[i + 1]

    if (lineComment) {
      if (char === "\n") {
        lineComment = false
        out += char
      }
      continue
    }
    if (blockComment) {
      if (char === "*" && next === "/") {
        blockComment = false
        i++
      }
      continue
    }
    if (inString) {
      out += char
      if (escaped) escaped = false
      else if (char === "\\") escaped = true
      else if (char === '"') inString = false
      continue
    }
    if (char === '"') {
      inString = true
      out += char
      continue
    }
    if (char === "/" && next === "/") {
      lineComment = true
      i++
      continue
    }
    if (char === "/" && next === "*") {
      blockComment = true
      i++
      continue
    }
    out += char
  }

  return JSON.parse(out.replace(/,(\s*[}\]])/g, "$1"))
}

function configHome(): string {
  const base = process.env.XDG_CONFIG_HOME
  return base ? path.join(base, "fuckcode") : path.join(os.homedir(), ".config", "fuckcode")
}

function findConfig(dir: string): string | undefined {
  for (const name of CONFIG_NAMES) {
    for (const candidate of [path.join(dir, name), path.join(dir, ".fuckcode", name)]) {
      if (fs.existsSync(candidate)) return candidate
    }
  }
  return undefined
}

function readConfig(dir: string): Obj | undefined {
  const file = findConfig(dir)
  if (!file) return undefined
  try {
    return obj(parseJsonc(fs.readFileSync(file, "utf-8")))
  } catch {
    return undefined
  }
}

function readPentest(dir: string): Obj | undefined {
  return obj(readConfig(dir)?.pentest)
}

export function defaultEvidenceDir(): string {
  return path.join(os.homedir(), ".fuckcode", "pentest-evidence")
}

// Mirrors FuckCode's scope gate locally so the plugin still fails closed when
// the host config cannot be read. Project config wins over the global one.
export function loadSettings(projectDir: string): Settings {
  const global = readPentest(configHome())
  const project = readPentest(projectDir)
  const pentest: Obj = { ...global, ...project }
  const scope: Obj = { ...obj(global?.scope), ...obj(project?.scope) }
  const ports = Array.isArray(scope.ports)
    ? scope.ports.filter((port): port is number => typeof port === "number" && Number.isInteger(port) && port > 0 && port <= 65535)
    : []
  const evidenceDir =
    typeof pentest.evidenceDir === "string" && path.isAbsolute(pentest.evidenceDir)
      ? pentest.evidenceDir
      : defaultEvidenceDir()

  return {
    enabled: pentest.enabled === true,
    scope: {
      domains: strings(scope.domains),
      cidrs: strings(scope.cidrs),
      ...(ports.length ? { ports } : {}),
    },
    proxy: typeof pentest.proxy === "string" && pentest.proxy.trim() ? pentest.proxy.trim() : undefined,
    evidenceDir,
  }
}

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/

export function isValidDomain(value: string): boolean {
  const domain = value.trim().toLowerCase()
  if (domain.length === 0 || domain.length > 253 || domain.includes("..")) return false
  return DOMAIN_RE.test(domain)
}

export function checkDomain(scope: Scope, domain: string): { allowed: boolean; reason: string } {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, "")
  if (!isValidDomain(normalized)) return { allowed: false, reason: `"${domain}" is not a valid domain name` }
  if (!scope.domains.length) {
    return { allowed: false, reason: "pentest.scope.domains is empty; add the target with /scope or config first" }
  }
  const matched = scope.domains.some((entry) => {
    const base = entry.toLowerCase().replace(/\.$/, "").replace(/^\*\./, "")
    return normalized === base || normalized.endsWith("." + base)
  })
  if (matched) return { allowed: true, reason: "matched scoped domain" }
  return {
    allowed: false,
    reason: `${normalized} is outside pentest.scope.domains (${scope.domains.join(", ")})`,
  }
}

export function checkUrl(scope: Scope, url: URL): { allowed: boolean; reason: string } {
  const check = checkDomain(scope, url.hostname)
  if (!check.allowed) return check
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80
  if (scope.ports?.length && !scope.ports.includes(port)) {
    return {
      allowed: false,
      reason: `${url.hostname}:${port} is outside pentest.scope.ports (${scope.ports.join(", ")})`,
    }
  }
  return check
}

export function normalizeInput(
  input: ReconInput,
): { ok: true; value: NormalizedInput } | { ok: false; message: string } {
  const domain = input.domain.trim().toLowerCase()
  if (!isValidDomain(domain)) return { ok: false, message: `"${input.domain}" is not a valid domain name` }

  const rateLimit = input.rateLimit ?? 50
  if (!Number.isInteger(rateLimit) || rateLimit < 1 || rateLimit > 1000) {
    return { ok: false, message: `rateLimit must be an integer between 1 and 1000, got ${input.rateLimit}` }
  }

  let severity: string | undefined
  if (input.severity !== undefined) {
    const parts = input.severity
      .split(",")
      .map((part) => part.trim().toLowerCase())
      .filter(Boolean)
    if (!parts.length || parts.some((part) => !SEVERITIES.includes(part as Severity))) {
      return { ok: false, message: `severity must be a comma list of: ${SEVERITIES.join(", ")}` }
    }
    severity = parts.join(",")
  }

  const templates = (input.templates ?? "")
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
  if (templates.some((template) => template.startsWith("-") || /[\r\n\0]/.test(template))) {
    return { ok: false, message: "templates must be template paths or IDs, not command-line flags" }
  }

  return { ok: true, value: { domain, severity, templates, rateLimit } }
}

export interface CommandSet {
  readonly subfinder: readonly string[]
  readonly httpx: readonly string[]
  readonly nuclei: readonly string[]
}

export function buildCommands(
  input: NormalizedInput,
  files: { subsFile: string; urlsFile: string },
  proxy?: string,
): CommandSet {
  const httpx = ["httpx", "-l", files.subsFile, "-silent", "-json"]
  if (proxy) httpx.push("-http-proxy", proxy)

  const nuclei = ["nuclei", "-l", files.urlsFile, "-silent", "-jsonl", "-rl", String(input.rateLimit)]
  if (input.severity) nuclei.push("-severity", input.severity)
  for (const template of input.templates) nuclei.push("-t", template)
  if (proxy) nuclei.push("-proxy", proxy)

  return {
    subfinder: ["subfinder", "-d", input.domain, "-silent"],
    httpx,
    nuclei,
  }
}

export function parseSubfinder(raw: string): string[] {
  const hosts = new Set<string>()
  for (const line of raw.split("\n")) {
    const host = line.trim().toLowerCase()
    if (host && isValidDomain(host)) hosts.add(host)
  }
  return [...hosts]
}

export function parseHttpxJson(raw: string): LiveEndpoint[] {
  const live: LiveEndpoint[] = []
  const seen = new Set<string>()
  for (const line of raw.split("\n")) {
    const trimmed = line.trim()
    if (!trimmed.startsWith("{")) continue
    try {
      const entry = obj(JSON.parse(trimmed))
      const url = typeof entry?.url === "string" ? entry.url : undefined
      if (!url || seen.has(url)) continue
      seen.add(url)
      const status = typeof entry?.status_code === "number" ? entry.status_code : Number(entry?.status_code) || 0
      live.push({
        url,
        status,
        title: typeof entry?.title === "string" && entry.title.trim() ? entry.title.trim() : undefined,
        tech: strings(entry?.tech),
      })
    } catch {}
  }
  return live
}

function normalizeSeverity(raw: unknown): Severity {
  const value = typeof raw === "string" ? raw.toLowerCase() : ""
  return SEVERITIES.includes(value as Severity) ? (value as Severity) : "info"
}

export function parseNucleiJsonl(raw: string): NucleiFinding[] {
  const findings: NucleiFinding[] = []
  for (const line of raw.split("\n")) {
    const trimmed = line.trim()
    if (!trimmed.startsWith("{")) continue
    try {
      const entry = obj(JSON.parse(trimmed))
      if (!entry) continue
      const info = obj(entry.info) ?? {}
      const classification = obj(info.classification) ?? {}
      const templateId =
        (typeof entry["template-id"] === "string" && entry["template-id"]) ||
        (typeof entry.templateID === "string" && entry.templateID) ||
        (typeof entry.template === "string" && entry.template) ||
        "unknown-template"
      const name = typeof info.name === "string" ? info.name : templateId
      const severity = normalizeSeverity(info.severity)
      const matchedAt =
        (typeof entry["matched-at"] === "string" && entry["matched-at"]) ||
        (typeof entry.host === "string" && entry.host) ||
        "unknown-target"
      const host = typeof entry.host === "string" ? entry.host : undefined
      const rawPort = typeof entry.port === "number" ? entry.port : Number(entry.port)
      const port = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : undefined
      const cveRaw = classification["cve-id"]
      const cves = Array.isArray(cveRaw)
        ? cveRaw.filter((item): item is string => typeof item === "string")
        : typeof cveRaw === "string"
          ? [cveRaw]
          : []
      const cweRaw = classification["cwe-id"]
      const cwe = Array.isArray(cweRaw)
        ? cweRaw.filter((item): item is string => typeof item === "string").join(", ")
        : typeof cweRaw === "string"
          ? cweRaw
          : undefined

      findings.push({
        severity,
        templateId,
        name,
        host: host && !host.startsWith("http") ? host : undefined,
        port,
        protocol: typeof entry.type === "string" ? entry.type : undefined,
        matchedAt,
        description: `Nuclei found [${severity.toUpperCase()}] ${name} (${templateId}) on ${matchedAt}${
          cves.length ? ` [${cves.join(", ")}]` : ""
        }`,
        cves,
        cwe,
        cvssScore: typeof classification["cvss-score"] === "number" ? classification["cvss-score"] : undefined,
        cvssVector: typeof classification["cvss-metrics"] === "string" ? classification["cvss-metrics"] : undefined,
        data: {
          templateId,
          name,
          severity,
          matchedAt,
          cves,
          extractedResults: entry["extracted-results"],
          matcherName: entry["matcher-name"],
          curlCommand: entry["curl-command"],
        },
      })
    } catch {}
  }
  return findings
}

interface ExecResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
  readonly error?: string
}

const OUTPUT_CAP = 16 * 1024 * 1024

function exec(argv: readonly string[], timeoutMs: number): Promise<ExecResult> {
  return new Promise((resolve) => {
    const child = spawn(argv[0]!, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] })
    const chunks: Buffer[] = []
    const errors: Buffer[] = []
    let size = 0
    let finished = false

    const finish = (code: number | null, error?: string) => {
      if (finished) return
      finished = true
      clearTimeout(timer)
      resolve({ code, stdout: Buffer.concat(chunks).toString("utf-8"), stderr: Buffer.concat(errors).toString("utf-8"), error })
    }

    const timer = setTimeout(() => {
      child.kill("SIGKILL")
      finish(-1, `timed out after ${Math.round(timeoutMs / 1000)}s`)
    }, timeoutMs)

    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length
      if (size > OUTPUT_CAP) {
        child.kill("SIGKILL")
        finish(-1, "output exceeded 16 MB")
        return
      }
      chunks.push(chunk)
    })
    child.stderr.on("data", (chunk: Buffer) => errors.push(chunk))
    child.on("error", (error) => finish(-1, error.message))
    child.on("close", (code) => finish(code))
  })
}

// Bun.which caches PATH, so resolve manually; tests and proxies rely on PATH edits.
export function which(bin: string): string | null {
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue
    const candidate = path.join(dir, bin)
    try {
      fs.accessSync(candidate, fs.constants.X_OK)
      return candidate
    } catch {}
  }
  return null
}

function describeFailure(stage: string, argv: readonly string[], result: ExecResult): string {
  const detail = (result.error ?? result.stderr).replace(ANSI, "").trim().slice(-400)
  return `${stage} failed (${argv.join(" ")}): ${detail || `exit code ${result.code}`}`
}

export async function runRecon(input: ReconInput, settings: Settings): Promise<ReconResult> {
  const normalized = normalizeInput(input)
  if (!normalized.ok) return normalized
  const value = normalized.value

  const missing = ["subfinder", "httpx"].filter((bin) => which(bin) === null)
  if (missing.length) {
    return { ok: false, message: `missing on PATH: ${missing.join(", ")}. Install the ProjectDiscovery tools first.` }
  }

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pd-recon-"))
  const subsFile = path.join(dir, "subs.txt")
  const urlsFile = path.join(dir, "urls.txt")
  const commands = buildCommands(value, { subsFile, urlsFile }, settings.proxy)
  const executed: string[] = []
  const warnings: string[] = []
  const raw: string[] = []

  try {
    const subfinder = await exec(commands.subfinder, 120_000)
    executed.push(commands.subfinder.join(" "))
    raw.push(`$ ${commands.subfinder.join(" ")}`, subfinder.stdout, subfinder.stderr)
    if (subfinder.error || subfinder.code !== 0) {
      return { ok: false, message: describeFailure("subfinder", commands.subfinder, subfinder) }
    }

    const roots = new Set<string>([value.domain])
    for (const host of parseSubfinder(subfinder.stdout)) {
      if (checkDomain(settings.scope, host).allowed) roots.add(host)
    }
    const hosts = [...roots]
    if (hosts.length > 1) fs.writeFileSync(subsFile, hosts.join("\n"))
    else {
      warnings.push("subfinder returned no subdomains; scanning the root domain only")
      fs.writeFileSync(subsFile, value.domain)
    }

    const httpx = await exec(commands.httpx, 300_000)
    executed.push(commands.httpx.join(" "))
    raw.push(`$ ${commands.httpx.join(" ")}`, httpx.stdout, httpx.stderr)
    if (httpx.error || httpx.code !== 0) {
      return { ok: false, message: describeFailure("httpx", commands.httpx, httpx) }
    }

    const live = parseHttpxJson(httpx.stdout).filter((entry) => {
      try {
        return checkUrl(settings.scope, new URL(entry.url)).allowed
      } catch {
        return false
      }
    })
    if (!live.length) warnings.push("httpx found no live URLs; nuclei skipped")

    let findings: NucleiFinding[] = []
    if (live.length) {
      if (which("nuclei") === null) return { ok: false, message: "missing on PATH: nuclei" }
      fs.writeFileSync(urlsFile, live.map((entry) => entry.url).join("\n"))
      const nuclei = await exec(commands.nuclei, 600_000)
      executed.push(commands.nuclei.join(" "))
      raw.push(`$ ${commands.nuclei.join(" ")}`, nuclei.stdout, nuclei.stderr)
      if (nuclei.error || nuclei.code !== 0) {
        return { ok: false, message: describeFailure("nuclei", commands.nuclei, nuclei) }
      }
      findings = parseNucleiJsonl(nuclei.stdout)
    }

    const { writeEvidence } = await import("./evidence")
    const evidenceId = writeEvidence({
      evidenceDir: settings.evidenceDir,
      domain: value.domain,
      command: executed.join(" && "),
      rawOutput: raw.join("\n"),
      findings,
    })

    return {
      ok: true,
      subdomains: hosts.length - 1,
      live,
      findings,
      evidenceId,
      evidencePath: path.join(settings.evidenceDir, evidenceId + ".log"),
      warnings,
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

export function renderRecon(result: Extract<ReconResult, { ok: true }>, domain: string): string {
  const lines = [
    `pd_recon ${domain}`,
    `subdomains: ${result.subdomains}  live: ${result.live.length}  nuclei findings: ${result.findings.length}`,
  ]
  if (result.warnings.length) lines.push(`warnings: ${result.warnings.join("; ")}`)

  if (result.live.length) {
    lines.push("", "LIVE")
    for (const entry of result.live.slice(0, 30)) {
      const title = entry.title ? `  ${entry.title}` : ""
      const tech = entry.tech.length ? ` [${entry.tech.join(",")}]` : ""
      lines.push(`${entry.status}  ${entry.url}${title}${tech}`)
    }
    if (result.live.length > 30) lines.push(`... ${result.live.length - 30} more`)
  }

  if (result.findings.length) {
    lines.push("", "FINDINGS")
    for (const finding of result.findings.slice(0, 30)) {
      lines.push(`[${finding.severity.toUpperCase()}] ${finding.templateId} ${finding.matchedAt}`)
    }
    if (result.findings.length > 30) lines.push(`... ${result.findings.length - 30} more`)
  }

  lines.push("", `evidence: ${result.evidenceId}`)
  return lines.join("\n")
}
