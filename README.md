qwm-pd-recon
------------------------

[!] Read first

A FuckCode plugin for first-pass black-box recon of one domain
`subfinder -> httpx -> nuclei`, with the scope gate and evidence.db wiring
built in.

It refuses to run unless the domain is inside `pentest.scope.domains`.
Only use it on targets you are authorized to test.

When to use
------------------------

In FuckCode, the built-in `recon` tool already runs this chain in the
pentest sandbox and records findings. Prefer it when available. `pd_recon`
is for plain OpenCode, CI, or a host where the ProjectDiscovery tools are
installed locally; it also enforces `pentest.scope.ports` on live URLs.


Requirements
------------------------

FuckCode with pentest mode enabled, and the target already in scope:

```jsonc
"pentest": {
  "enabled": true,
  "scope": { "domains": ["target.com"], "cidrs": [] }
}
```

ProjectDiscovery tools on PATH:

* subfinder
* httpx
* nuclei


Install
------------------------

git clone https://github.com/NoNFake/qwm-pd-recon.git
cd qwm-pd-recon
bun install


Add the plugin directory to `~/.config/fuckcode/fuckcode.jsonc`:

```jsonc
"plugins": [
  "/absolute/path/to/qwm-pd-recon"
]
```

Restart FuckCode. The plugin adds one tool, `pd_recon`, and a short system
prompt that tells the agent when to use it.


Usage
------------------------

Ask the agent for first-pass recon, or call the tool directly:

```js
pd_recon({ domain: "target.com" })
pd_recon({ domain: "target.com", severity: "critical,high", rateLimit: 25 })
pd_recon({ domain: "target.com", templates: "cves,misconfiguration" })
```

Parameters:

* `domain` — root domain, must match `pentest.scope.domains`
* `severity` — optional nuclei severity list
* `templates` — optional nuclei template path or ID, comma-separated
* `rateLimit` — nuclei requests per second, default 50, maximum 1000

The result is a compact summary:

```text
pd_recon target.com
subdomains: 12  live: 7  nuclei findings: 2

LIVE
200  https://app.target.com  Login [nginx,react]
403  https://admin.target.com  [cloudflare]

FINDINGS
[HIGH] CVE-2023-1234 https://app.target.com/api
[MEDIUM] exposed-panel https://admin.target.com/admin

evidence: 8f14e45fceea167a5a36dedd4bea2543...
```


What it writes
------------------------

Raw output and every nuclei finding go to
`~/.fuckcode/pentest-evidence/evidence.db`:

* `audit_log` — one row per run, raw output in `<id>.log`
* `findings` — one row per nuclei hit, category `vulnerability`

They show up in `/findings` and in `report_gen` reports without any extra
import step. `pentest.evidenceDir` in the config overrides the path.


Development
------------------------

bun install
bun test
bun run typecheck
