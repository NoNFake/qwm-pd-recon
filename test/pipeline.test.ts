import { afterEach, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { Database } from "bun:sqlite"
import {
  buildCommands,
  checkDomain,
  checkUrl,
  normalizeInput,
  parseHttpxJson,
  parseJsonc,
  parseNucleiJsonl,
} from "../src/pipeline"
import { writeEvidence } from "../src/evidence"

const dirs: string[] = []
afterEach(() => {
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true })
})

const scope = { domains: ["example.com"], cidrs: [] }

test("parseJsonc handles comments and trailing commas", () => {
  const raw = `{
    // line
    "pentest": { "enabled": true, /* block */ "scope": { "domains": ["example.com",], }, },
  }`
  expect(parseJsonc(raw)).toEqual({ pentest: { enabled: true, scope: { domains: ["example.com"] } } })
})

test("checkDomain allows the root and its subdomains only", () => {
  expect(checkDomain(scope, "example.com").allowed).toBe(true)
  expect(checkDomain(scope, "deep.app.example.com").allowed).toBe(true)
  expect(checkDomain(scope, "notexample.com").allowed).toBe(false)
  expect(checkDomain(scope, "example.com.evil.test").allowed).toBe(false)
  expect(checkDomain({ domains: [], cidrs: [] }, "example.com").allowed).toBe(false)
})

test("checkUrl enforces scope ports", () => {
  const scoped = { domains: ["example.com"], cidrs: [], ports: [443] }
  expect(checkUrl(scoped, new URL("https://example.com/x")).allowed).toBe(true)
  expect(checkUrl(scoped, new URL("http://example.com/x")).allowed).toBe(false)
  expect(checkUrl(scoped, new URL("https://example.com:8443/x")).allowed).toBe(false)
  expect(checkUrl(scoped, new URL("https://evil.test/x")).allowed).toBe(false)
  expect(checkUrl({ domains: ["example.com"], cidrs: [] }, new URL("http://example.com/x")).allowed).toBe(true)
})

test("normalizeInput defaults and rejects bad values", () => {
  const ok = normalizeInput({ domain: "Example.com", severity: "high, critical" })
  expect(ok.ok && ok.value.rateLimit).toBe(50)
  expect(ok.ok && ok.value.severity).toBe("high,critical")
  expect(normalizeInput({ domain: "example.com", rateLimit: 0 }).ok).toBe(false)
  expect(normalizeInput({ domain: "example.com", severity: "urgent" }).ok).toBe(false)
  expect(normalizeInput({ domain: "example.com", templates: "-proxy http://x" }).ok).toBe(false)
})

test("buildCommands applies severity, templates, rate and proxy", () => {
  const commands = buildCommands(
    { domain: "example.com", severity: "high", templates: ["cves", "misconfig"], rateLimit: 25 },
    { subsFile: "subs.txt", urlsFile: "urls.txt" },
    "http://127.0.0.1:8080",
  )
  expect(commands.subfinder).toEqual(["subfinder", "-d", "example.com", "-silent"])
  expect(commands.httpx).toContain("-http-proxy")
  expect(commands.nuclei).toEqual([
    "nuclei",
    "-l",
    "urls.txt",
    "-silent",
    "-jsonl",
    "-rl",
    "25",
    "-severity",
    "high",
    "-t",
    "cves",
    "-t",
    "misconfig",
    "-proxy",
    "http://127.0.0.1:8080",
  ])
})

test("parseHttpxJson reads ProjectDiscovery JSON lines", () => {
  const live = parseHttpxJson(
    `{"url":"https://a.example.com","status_code":200,"title":"Home","tech":["nginx"]}
     {"url":"https://b.example.com","status_code":"403","tech":[]}
     not json`,
  )
  expect(live).toEqual([
    { url: "https://a.example.com", status: 200, title: "Home", tech: ["nginx"] },
    { url: "https://b.example.com", status: 403, title: undefined, tech: [] },
  ])
})

test("parseNucleiJsonl mirrors the nuclei parser", () => {
  const findings = parseNucleiJsonl(
    JSON.stringify({
      "template-id": "CVE-2021-44228",
      info: {
        name: "Log4j RCE",
        severity: "critical",
        classification: {
          "cve-id": ["CVE-2021-44228"],
          "cwe-id": ["CWE-502"],
          "cvss-score": 10,
          "cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        },
      },
      type: "http",
      host: "https://app.example.com",
      "matched-at": "https://app.example.com/login",
      port: "443",
    }),
  )
  expect(findings).toHaveLength(1)
  const finding = findings[0]!
  expect(finding.severity).toBe("critical")
  expect(finding.templateId).toBe("CVE-2021-44228")
  expect(finding.port).toBe(443)
  expect(finding.cves).toEqual(["CVE-2021-44228"])
  expect(finding.cwe).toBe("CWE-502")
})

test("writeEvidence links findings to an audit log row", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pd-recon-test-"))
  dirs.push(dir)
  const finding = parseNucleiJsonl(
    JSON.stringify({
      "template-id": "exposed-panel",
      info: { name: "Exposed panel", severity: "medium" },
      host: "app.example.com",
      "matched-at": "https://app.example.com/admin",
    }),
  )[0]!
  const id = writeEvidence({
    evidenceDir: dir,
    domain: "example.com",
    command: "subfinder && httpx && nuclei",
    rawOutput: "raw output",
    findings: [finding],
  })

  expect(fs.existsSync(path.join(dir, id + ".log"))).toBe(true)
  const db = new Database(path.join(dir, "evidence.db"))
  try {
    const audit = db.query("SELECT tool_name, scope FROM audit_log WHERE id = ?").get(id) as {
      tool_name: string
      scope: string
    }
    expect(audit.tool_name).toBe("pd_recon")
    expect(audit.scope).toBe("example.com")
    const row = db.query("SELECT category, severity, description FROM findings WHERE audit_log_id = ?").get(id) as {
      category: string
      severity: string
      description: string
    }
    expect(row.category).toBe("vulnerability")
    expect(row.severity).toBe("medium")
    expect(row.description).toContain("exposed-panel")
  } finally {
    db.close()
  }
})
