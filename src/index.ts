import { Plugin, Tool } from "@opencode/plugin/effect"
import { Effect, Schema } from "effect"
import { checkDomain, loadSettings, renderRecon, runRecon } from "./pipeline"

const PROMPT =
  "For initial black-box domain reconnaissance, call pd_recon(domain) instead of chaining subfinder, httpx, and nuclei manually in shell. It discovers subdomains, probes live HTTP services, runs nuclei templates, and records results into evidence.db. In FuckCode, prefer the built-in recon tool when it is available; pd_recon is for plain OpenCode, CI, or host-local ProjectDiscovery runs."

const Input = Schema.Struct({
  domain: Schema.String.annotate({
    description: "Root domain to recon, such as example.com. Must match pentest.scope.domains.",
  }),
  severity: Schema.optional(Schema.String).annotate({
    description: "Nuclei severity filter: info, low, medium, high, critical. Comma-separated allowed.",
  }),
  templates: Schema.optional(Schema.String).annotate({
    description: "Nuclei template path or ID, comma-separated for several.",
  }),
  rateLimit: Schema.optional(Schema.Number).annotate({
    description: "Nuclei request rate per second. Defaults to 50. Maximum 1000.",
  }),
})

const Output = Schema.Struct({
  domain: Schema.String,
  subdomains: Schema.Number,
  live: Schema.Array(
    Schema.Struct({
      url: Schema.String,
      status: Schema.Number,
      title: Schema.optional(Schema.String),
      tech: Schema.Array(Schema.String),
    }),
  ),
  findings: Schema.Array(
    Schema.Struct({
      severity: Schema.String,
      templateId: Schema.String,
      name: Schema.String,
      matchedAt: Schema.String,
      cves: Schema.Array(Schema.String),
    }),
  ),
  evidenceId: Schema.String,
  evidencePath: Schema.String,
  warnings: Schema.Array(Schema.String),
})

export default Plugin.define({
  id: "pd-recon",
  effect: Effect.fn("PdRecon.Plugin")(function* (ctx) {
    const projectDir = ctx.location.project.directory

    yield* ctx.tool.transform((editor) => {
      editor.add({
        name: "pd_recon",
        description:
          "Run first-pass black-box recon for an in-scope domain: subfinder -> httpx -> nuclei. Returns subdomains, live URLs with statuses/titles/tech, and nuclei findings. Records the run and findings in evidence.db so /findings and report_gen see them. In FuckCode, prefer the built-in recon tool when available; use pd_recon in plain OpenCode, CI, or host-local runs.",
        input: Input,
        output: Output,
        options: { codemode: true },
        execute: (input) =>
          Effect.gen(function* () {
            const settings = loadSettings(projectDir)
            if (!settings.enabled) {
              return yield* Effect.fail(
                new Tool.Error({
                  message: "Pentest mode is disabled. Enable pentest in FuckCode config before running pd_recon.",
                }),
              )
            }

            const scope = checkDomain(settings.scope, input.domain)
            if (!scope.allowed) {
              return yield* Effect.fail(
                new Tool.Error({ message: `Refusing pd_recon(${input.domain}): ${scope.reason}` }),
              )
            }

            const result = yield* Effect.promise(() => runRecon(input, settings))
            if (!result.ok) {
              return yield* Effect.fail(new Tool.Error({ message: result.message }))
            }

            const domain = input.domain.trim().toLowerCase()
            return {
              output: {
                domain,
                subdomains: result.subdomains,
                live: result.live.map((entry) => ({
                  url: entry.url,
                  status: entry.status,
                  title: entry.title,
                  tech: [...entry.tech],
                })),
                findings: result.findings.map((finding) => ({
                  severity: finding.severity,
                  templateId: finding.templateId,
                  name: finding.name,
                  matchedAt: finding.matchedAt,
                  cves: [...finding.cves],
                })),
                evidenceId: result.evidenceId,
                evidencePath: result.evidencePath,
                warnings: [...result.warnings],
              },
              content: renderRecon(result, domain),
              metadata: {
                domain,
                subdomains: result.subdomains,
                live: result.live.length,
                findings: result.findings.length,
                evidenceId: result.evidenceId,
              },
            }
          }),
      })
    })

    yield* ctx.session.hook("context", (event) =>
      Effect.sync(() => {
        const settings = loadSettings(projectDir)
        if (!settings.enabled || settings.scope.domains.length === 0) return
        if (!event.tools.pd_recon) return
        event.system.push({ type: "text", text: PROMPT })
      }),
    )
  }),
})
