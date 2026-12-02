import crypto from "node:crypto"
import fs from "node:fs"
import path from "node:path"
import { Database } from "bun:sqlite"
import type { NucleiFinding } from "./pipeline"

interface WriteInput {
  readonly evidenceDir: string
  readonly domain: string
  readonly command: string
  readonly rawOutput: string
  readonly findings: readonly NucleiFinding[]
}

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    tool_name TEXT NOT NULL,
    command TEXT NOT NULL,
    summary TEXT NOT NULL,
    raw_path TEXT NOT NULL,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    trace_id TEXT,
    scope TEXT
  )`,
  `CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    audit_log_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_ref TEXT,
    created_at INTEGER NOT NULL,
    host TEXT,
    port INTEGER,
    protocol TEXT,
    service TEXT,
    data TEXT,
    confidence TEXT,
    cwe TEXT,
    cvss_score REAL,
    cvss_vector TEXT,
    FOREIGN KEY (audit_log_id) REFERENCES audit_log(id)
  )`,
  "CREATE INDEX IF NOT EXISTS idx_findings_audit_log_id ON findings (audit_log_id)",
  "CREATE INDEX IF NOT EXISTS idx_findings_category_severity ON findings (category, severity)",
  "CREATE INDEX IF NOT EXISTS idx_audit_log_scope ON audit_log (scope)",
]

// Same tables FuckCode writes to, so /findings and report_gen pick these up.
export function writeEvidence(input: WriteInput): string {
  fs.mkdirSync(input.evidenceDir, { recursive: true })
  const id = crypto.randomBytes(32).toString("hex")
  const rawPath = path.join(input.evidenceDir, id + ".log")
  fs.writeFileSync(rawPath, input.rawOutput, "utf-8")

  const db = new Database(path.join(input.evidenceDir, "evidence.db"))
  try {
    db.run("PRAGMA journal_mode = WAL")
    db.run("PRAGMA busy_timeout = 5000")
    db.run("PRAGMA foreign_keys = ON")
    for (const statement of SCHEMA) db.run(statement)

    const insert = db.transaction(() => {
      db.run(
        "INSERT INTO audit_log (id, tool_name, command, summary, raw_path, size, created_at, trace_id, scope) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
          id,
          "pd_recon",
          input.command,
          `pd_recon ${input.domain}: ${input.findings.length} finding(s)`,
          rawPath,
          Buffer.byteLength(input.rawOutput),
          Date.now(),
          null,
          input.domain,
        ],
      )

      const seen = new Set<string>()
      for (const finding of input.findings) {
        const key = `${finding.severity}|${finding.description}|${finding.host ?? ""}|${finding.port ?? ""}`
        if (seen.has(key)) continue
        seen.add(key)
        db.run(
          "INSERT INTO findings (id, audit_log_id, category, severity, description, evidence_ref, created_at, host, port, protocol, service, data, confidence, cwe, cvss_score, cvss_vector) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          [
            crypto.randomBytes(32).toString("hex"),
            id,
            "vulnerability",
            finding.severity,
            finding.description,
            finding.matchedAt,
            Date.now(),
            finding.host ?? null,
            finding.port ?? null,
            finding.protocol ?? null,
            null,
            JSON.stringify(finding.data),
            null,
            finding.cwe ?? null,
            finding.cvssScore ?? null,
            finding.cvssVector ?? null,
          ],
        )
      }
    })
    insert()
  } finally {
    db.close()
  }

  return id
}
