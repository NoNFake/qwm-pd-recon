import { afterEach, expect, test } from "bun:test"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { Database } from "bun:sqlite"
import { Effect } from "effect"
import plugin from "../src/index"

const cleanups: Array<() => void> = []
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup()
})

function writeStub(binDir: string, name: string, body: string) {
  fs.writeFileSync(path.join(binDir, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
}

async function setup(options: { enabled?: boolean } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "pd-recon-plugin-"))
  const binDir = path.join(root, "bin")
  const evidenceDir = path.join(root, "evidence")
  const projectDir = path.join(root, "project")
  const configDir = path.join(root, "config", "fuckcode")
  fs.mkdirSync(binDir, { recursive: true })
  fs.mkdirSync(evidenceDir, { recursive: true })
  fs.mkdirSync(projectDir, { recursive: true })
  fs.mkdirSync(configDir, { recursive: true })

  fs.writeFileSync(
    path.join(configDir, "fuckcode.jsonc"),
    JSON.stringify({
      pentest: {
        enabled: options.enabled ?? true,
        scope: { domains: ["example.com"], cidrs: [] },
        evidenceDir,
      },
    }),
  )

  writeStub(binDir, "subfinder", 'echo "app.example.com"\necho "other.test"')
  writeStub(
    binDir,
    "httpx",
    `echo '{"url":"https://app.example.com","status_code":200,"title":"Home","tech":["nginx"]}'
echo '{"url":"https://other.test","status_code":200,"tech":[]}'`,
  )
  writeStub(
    binDir,
    "nuclei",
    `echo '{"template-id":"exposed-panel","info":{"name":"Exposed panel","severity":"medium"},"host":"app.example.com","matched-at":"https://app.example.com/admin","port":443}'`,
  )

  const previous = { xdg: process.env.XDG_CONFIG_HOME, path: process.env.PATH }
  process.env.XDG_CONFIG_HOME = path.join(root, "config")
  process.env.PATH = binDir + path.delimiter + (previous.path ?? "")

  const tools: Record<string, any> = {}
  const hooks: Record<string, (event: any) => any> = {}
  const ctx = {
    location: { project: { directory: projectDir } },
    tool: {
      transform: (callback: (editor: any) => void) =>
        Effect.sync(() => {
          callback({ add: (definition: any) => (tools[definition.name] = definition) })
        }),
    },
    session: {
      hook: (name: string, callback: (event: any) => any) => {
        hooks[name] = callback
        return Effect.sync(() => undefined)
      },
    },
  }

  await Effect.runPromise(Effect.scoped(plugin.effect(ctx as any) as any))
  cleanups.push(() => {
    fs.rmSync(root, { recursive: true, force: true })
    process.env.XDG_CONFIG_HOME = previous.xdg
    process.env.PATH = previous.path
  })

  return { root, evidenceDir, projectDir, tools, hooks }
}

test("registers pd_recon and runs the pipeline into evidence.db", async () => {
  const { evidenceDir, tools, hooks } = await setup()
  const tool = tools.pd_recon!
  expect(tool).toBeDefined()
  expect(tool.description).toContain("subfinder")

  const result: any = await Effect.runPromise(tool.execute({ domain: "example.com" }, {} as any))
  expect(result.output.domain).toBe("example.com")
  expect(result.output.subdomains).toBe(1)
  expect(result.output.live).toHaveLength(1)
  expect(result.output.live[0].url).toBe("https://app.example.com")
  expect(result.output.findings).toHaveLength(1)
  expect(result.output.findings[0].templateId).toBe("exposed-panel")
  expect(result.content).toContain("LIVE")

  const db = new Database(path.join(evidenceDir, "evidence.db"))
  try {
    const audit = db.query("SELECT scope FROM audit_log WHERE id = ?").get(result.output.evidenceId) as {
      scope: string
    }
    expect(audit.scope).toBe("example.com")
    const count = db.query("SELECT COUNT(*) AS n FROM findings WHERE audit_log_id = ?").get(
      result.output.evidenceId,
    ) as { n: number }
    expect(count.n).toBe(1)
  } finally {
    db.close()
  }

  const event = { tools: { pd_recon: {} }, system: [] as Array<{ type: string; text: string }> }
  await Effect.runPromise(hooks.context!(event) as any)
  expect(event.system).toHaveLength(1)
  expect(event.system[0]!.text).toContain("pd_recon(domain)")
})

test("refuses domains outside pentest.scope", async () => {
  const { tools } = await setup()
  const failure = Effect.runPromise(tools.pd_recon!.execute({ domain: "evil.test" }, {} as any))
  await expect(failure).rejects.toThrow(/outside pentest.scope.domains/)
})

test("refuses to run when pentest mode is disabled", async () => {
  const { tools } = await setup({ enabled: false })
  const failure = Effect.runPromise(tools.pd_recon!.execute({ domain: "example.com" }, {} as any))
  await expect(failure).rejects.toThrow(/Pentest mode is disabled/)
})
