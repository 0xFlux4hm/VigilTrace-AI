# aobh — Autonomous Orchestrated Bug Hunter

**AUTHORIZED SECURITY TESTING ONLY** — wire this up only for targets covered by a bug bounty program scope or a signed pentest contract.

An MCP server exposes **72 tools** in twelve groups over stdio. Nine local Python engines do the orchestration and analysis; a Burp Suite Montoya extension carries every target-facing request so scope, rate limits, counters and audit notes are enforced in Burp itself — and a Python-side authorization gate (`aobh.core.authz`) refuses anything the engagement doesn't cover before it even reaches the bridge.

```
agent (.opencode/agents/orchestrator.md) ──stdio MCP── aobh.tools.server (72 tools)
                        │
     burp_bridge 15 → Burp "AI Agent Bridge" extension (extension/, Java 17)
     mission_control 16 → orchestrator (DAG, coverage, budget, approvals, validator)
                          + Layer 11 gates (sequence_next, closure_check)
     rag 4 → disclosed-report corpus (15,219 HackerOne reports)
     atap 8 → account vault + registrar/verifier + session leases (canary accounts)
     waf 4 → fingerprint / probe battery / transforms / bypass tester
     captcha 3 → detection + sanctioned solver strategies
     tamper 4 → Layer 12: tamper matrix / one-variable runs / res_diff / param discovery
     oob 2 → out-of-band registration + polling with TTL + closure-gate bookkeeping
     daemon 4 → Layer 13: unattended campaign loop (kill switch, fresh-scope preflight,
                watchdog, crash recovery, morning reports)
     novelty 5 → Layer 14: 45-class matrix accounting / anomaly engine / evidence-gated
                hypothesis board
     veteran 2 → 10-year-operator playbook: surface scoring + feature-type lookup
     rev 5 → Layer 15: active reverse engineering — asset store, JS mining, source-map
             recovery, budgeted API probes, app model
```

## Repo map

| Path | What it is |
|---|---|
| `aobh/tools/tools.json` | The 72-tool manifest — single source of truth (names, groups, schemas, folding map) |
| `aobh/tools/server.py` | FastMCP stdio server; every call funnels through `registry.dispatch` |
| `aobh/tools/cli.py` | `aobh serve|list-tools|ingest|smoke|doctor` |
| `aobh/core/` | config (env-first), bridge client, **authorization gate**, shared utils |
| `aobh/orchestrator/` | mission lifecycle: DAG queue, triggers, coverage, memory, budget, approvals, phases, adversarial validator |
| `aobh/tamper/` | Layer 12: tamper matrix, one-variable runs, res_diff, param discovery |
| `aobh/daemon/` | Layer 13: unattended campaign loop — queue, budgets, watchdog, kill switch, morning reports (`DAEMON.md`) |
| `aobh/novelty/` | Layer 14: 45-class matrix accounting, anomaly engine, evidence-gated hypothesis board |
| `aobh/veteran/` | the veteran playbook: surface prioritization + 14 feature-type entries |
| `aobh/rev/` | Layer 15: active reverse engineering — JS mining, source-map recovery, budgeted API probes, app model (`skills/rev_method.md`) |
| `aobh/rag/` | ingest, chunk, embed, retrieve, dedup + the bundled corpus |
| `aobh/orchestrator/agents.py` | Layer 16: the 10-agent mission pipeline — structured handoffs (`handoffs.jsonl`), acceptance-criteria evaluation (completion is evaluated, not declared), adaptive returns with a stagnation guard, event-resume for parked tasks, restart recovery (`pipeline_*` tools) |
| `aobh/identity/` | Layer 17: Account & Identity Agent — official Gmail API over OAuth 2.0 (gmail.modify), multi-mailbox manager (encrypted tokens), pre-approved-platform policy registry (default-deny), the UNREGISTERED→…→ACTIVE account lifecycle, email verification processing, session liveness, identity handoffs (`identity_*` tools); NO CAPTCHA/anti-bot circumvention, no duplicate accounts |
| `aobh/atap/` | encrypted vault (scrypt+HMAC-CTR), registrar/verifier, session leases, mailcatch |
| `aobh/waf/`, `aobh/recaptcha/` | WAF fingerprint/probe/transform/bypass; CAPTCHA detection + sanctioned strategies only |
| `extension/` | the Burp extension (build.py = verified path; pom.xml for Maven users) |
| `.opencode/` + `opencode.json` + `AGENTS.md` | the OpenCode runtime: orchestrator + 3 subagents, 19 operator commands, V2 config, session rules |
| `packs/` | Layer 9 + Layer 12 payload ladders (`_ladders.json`, `_waf_matrix.json`, `access_control.json`, `cross_tenant.json`, `waf_status_bypass.json`, `dashboard_bypass.json` (105-entry admin-dashboard access-control ladder), OSINT dorks, wordlists |
| `skills/` | doctrine documents tracked by the skill ledger (`param_tampering.md` = Layer 12 law, `cross_tenant.md` = cross-tenant law, `rev_method.md` = Layer 15 law) |
| `DAEMON.md` | the select-target-and-walk-away manual (Layer 13 unattended ops) |
| `docs/` | 01 system prompt · 02 tool index (generated) · 03 implementation notes · 04 architecture · bridge protocol · **IMPLEMENTATION.md** (runtime, sequences, OOB infra, Layer 12/13/14/15, veteran playbook) |
| `examples/` | sample mission brief + **full Layer 6–12 mission template** + scope authorization file |
| `scripts/` | gen_docs, ingest, smoke |
| `aobh/dashboard/` | **Mission Control** — live HTTP dashboard of every agent subsystem + sidebar views (`state.py` snapshot, `page.py`, stdlib `server.py`) |
| `aobh/terminal/` | **Interactive local terminal** — real PTY sessions (POSIX pty / pywinpty / pipe fallback), RFC 6455 WebSocket server, shell detection, security layer |
| `tests/` | pytest suite (136 tests; the ported harnesses carry 163 in-suite checks) |

## Quickstart

```bash
make install                      # pip install -e ".[dev]"
make build-extension              # JDK17: python3 extension/build.py --test  → 76-check self-test in 3 modes
make docs && make ingest          # regenerate docs/02-tools.md, rebuild the RAG index
make smoke                        # offline end-to-end smoke (no Burp needed)
make dashboard                    # Mission Control — http://127.0.0.1:8391 (live agent view)
```
1. **Load the jar in Burp**: Extensions → add `extension/build/burp-agent-bridge.jar` → *AI Agent Bridge* tab → **Generate token** (≥16 chars) → **Apply and restart bridge**. Without a token the bridge stays off. The tab answers "is it working?" on its own: a color-coded RUNNING/NOT RUNNING state, **Copy setup commands** (the exact `BURP_BRIDGE_URL`/`BURP_BRIDGE_TOKEN` lines for the next step), a **Test connection** button that probes `GET /health` with the active token, and a live tail of the last 10 bridge requests.
2. **Configure the environment** (`cp .env.example .env`, or paste what **Copy setup commands** gave you): `BURP_BRIDGE_URL`, `BURP_BRIDGE_TOKEN`, `ATAP_ENGAGEMENT_DIR`, budgets, optional solver-service key (unset = human strategies only).
3. **Run the server**:
   ```bash
   aobh serve                       # stdio MCP; register as "aobh" in your MCP client
   aobh list-tools                  # the 72-tool surface
   aobh doctor                      # config (redacted) + bridge health
   ```
4. **Attach the agent and start the mission loop.** Two ways:
   - **OpenCode (recommended):** `cd` here and run `opencode` — `opencode.json` starts
     the `aobh` MCP server and the orchestrator agent automatically. Drive with the
     slash commands: `/mission examples/mission.template.json` → `/status` → `/recon`
     → `/test` → `/tamper` → `/observe` → `/validate` → `/report`.
   - **Any MCP client:** attach `docs/01-system-prompt.md`, register `aobh serve`, and
     run `mission_init(target, authorization_reference)` → `task_next` loop →
     `validate_finding` → `raise_issue`. Authorize prefixes explicitly:
     `add_to_scope(url_prefix, added_from="scope.md line N")` against `examples/scope.example.md`.

5. **Walk away (unattended ops, Layer 13):** select the target once, then let the
   daemon own the night — `/daemon add <target> --scope scope.md --ref TICKET-1`
   → `daemon_start` (dry-run preflight first) → `make daemon` or a systemd unit
   (`DAEMON.md`). Budgeted headless cycles, kill switch `DAEMON_STOP`, crash
   recovery, morning reports in `reports/daemon/`. Overnight the agent closes
   class-matrix gaps (`/novelty`: 45-class accounting → anomaly scan →
   evidence-gated hypothesis loop) against the veteran hit-list, and deep-dives
   any selected target with `/rev` (Layer 15: JS mining, source-map recovery,
   budgeted API probes → app model).

## Mission Control (dashboard)

`make dashboard` (or `aobh dashboard`, default `http://127.0.0.1:8391`) serves a single dark
page that projects **everything the agent has**, straight from the engagement dir: mission
phase and session, budget burn (requests / fuzz / tool_calls / session_minutes with warn/red
flags), the 8 bridge counters (live `GET /health` when Burp is up, mission counters otherwise —
the panel chip says which), the engine event feed (`events.jsonl`, `notifications.jsonl`,
checkpoints, daemon log), findings by severity, the approval queue with one-click Approve/Deny
that writes the same `approvals.json` the engine reads, OOB interactions, the novelty pipeline,
coverage, WAF/CAPTCHA/tamper perimeter notes, ATAP accounts and caught mail, the REV layer,
daemon queue + kill switch, the 72-tool registry, and RAG/report counters. Sources that are
absent are listed as `degraded` per page load — the dashboard never invents state. Loopback-only
by default (`--host` to change); approval decisions are accepted from loopback only.

## Terminal + Agent Console (sidebar views)

The sidebar (Dashboard · Autonomous Hunter · Recon · Findings · LLM Providers · Agent Console ·
Terminal · Settings) adds two interactive tools on the same loopback server:

- **Terminal** — a real terminal, not a simulation. xterm.js over a WebSocket to real PTY
  sessions spawned from shells detected on THIS machine: Windows PowerShell 5, PowerShell 7
  (`pwsh`), WSL bash (when a distro is installed) and cmd; `$SHELL`/bash/zsh/sh on POSIX.
  Multiple tabs (one session each), shell selector, working-directory input (default: the
  VigilTrace-AI repo root), New Terminal / Kill Process / Clear / Fullscreen, per-tab
  connection status, reconnect-without-losing-the-shell, Ctrl+Shift+C/V copy-paste, and
  resize that propagates to the PTY. Sessions are independent (`cd` persists per tab);
  disconnecting keeps the shell alive; the 30-minute idle reaper and the 8-session cap
  clean up after you. Windows: `pip install -e ".[terminal]"` adds pywinpty (real ConPTY,
  colors + PSReadLine); without it sessions fall back to pipe mode (real commands, no
  ANSI colors — the tab badge says which mode you are in).
- **Agent Console** — the agent's own logs, live: a WebSocket push of `events.jsonl`,
  `notifications.jsonl` and the daemon log, plus task status, findings counts and the
  mission/daemon chips. Pause / Resume / Stop buttons drive the engine's EXISTING
  lifecycle (`mission_control` pause/resume + the `DAEMON_STOP` kill switch) — the
  console never invents new states, never exposes internal reasoning, and shows token
  usage only if the engine ever reports it.

Security posture for both: localhost-only bind, per-server token on every WebSocket
upgrade (embedded only in pages the server itself renders), same-origin Origin checks
(a malicious web page cannot drive your terminal), loopback-only control endpoints,
credential-stripped child environments, secret-redacted server logs, session caps +
idle reaping. The terminal is an operator utility — the agent receives NO terminal
tools, so terminal integration cannot widen what the agent may touch or bypass scope.

## Autonomous agent (Layer 13 + headless LLM runner)

The daemon (`aobh/daemon`) runs unattended campaign cycles: it claims the next
target, enforces the unattended law (fresh scope file + authorization reference,
quiet hours, daily cycle budget, kill switch), composes the cycle prompt
(veteran hit-list → matrix gaps → open hypotheses) and hands it to a RUNNER —
the agent brain that drives the 72-tool surface. The runner is pluggable via
`AOBH_CYCLE_RUNNER`:

| value | behavior |
| --- | --- |
| *(unset)* / `opencode` | production default: one headless `opencode run` session |
| `agent` / `zai` / `openai` | **built-in LLM agent** (`aobh/daemon/agent_runner.py`): a tool-calling ReAct loop — every reply is one JSON action dispatched through the registry, observations feed the next turn; turn cap, tool-call cap, wall-clock budget, pacing against provider rate limits; transcript logs record ACTIONS only |
| `cmd:<template>` | any headless CLI (prompt on stdin or `{prompt}` placeholder) |

The built-in agent speaks to any OpenAI-compatible `/chat/completions` endpoint
(`AOBH_LLM_BASE_URL` / `AOBH_LLM_API_KEY` / `AOBH_LLM_MODEL` — the `opencode.json`
zai provider is a straight fit) or to the local `z-ai chat` CLI. Tuning env:
`AOBH_AGENT_MAX_TURNS` (default 14), `AOBH_LLM_MIN_INTERVAL_S` (pacing),
`AOBH_AGENT_RETRY_SLEEP`. Standalone: `python3 -m aobh.daemon.agent_runner
--prompt-file cycle.txt --engagement ./engagement --minutes 10`.

Local-lab hunt without Burp: `scripts/bridge_standin.py` (the extension's wire
protocol against a loopback upstream, scope enforced fail-closed) plus
`scripts/vuln_app.py`, then `scripts/agent_lab_demo.py` — a full autonomous
cycle against a deliberately vulnerable loopback app, authorized by a fresh
`scope.md`, executed through the real tool surface.

## FreeLLMAPI gateway (default OpenCode provider)

[FreeLLMAPI](https://github.com/tashfeenahmed/freellmapi) is a self-hosted,
OpenAI-compatible gateway that aggregates free tiers of ~87 upstream providers
behind one unified key with automatic failover. **It is a personal
experimentation gateway — there is no production SLA, no capacity guarantee,
and upstream availability changes with the free catalogs.** Use Z.ai
(GLM-4.6, still configured below) or a paid provider for anything that must
be dependable. It is now the default model (`freellmapi/auto-smart`) in
`opencode.json`; the Z.ai provider stays fully configured and selectable
(`zai/glm-4.6`).

### Install and start the gateway

```bash
curl -fsSL https://freellmapi.co/install.sh | bash   # Docker-based; creates ~/freellmapi
# open http://localhost:3000/... → the gateway dashboard on http://localhost:3001
# 1) Keys page → add your upstream provider keys
# 2) copy the unified key (looks like "freellmapi-…")
```

Windows (PowerShell): use Docker Desktop or `npm`:

```powershell
# Docker Desktop approach (recommended)
curl.exe -fsSL https://freellmapi.co/install.sh -o install.sh; bash install.sh

# npm approach
npm install; npm run dev        # server :3001, dashboard :5173

# environment variables for the current session
$env:FREELLMAPI_BASE_URL = "http://127.0.0.1:3001/v1"
$env:FREELLMAPI_API_KEY  = "freellmapi-your-unified-key"
$env:ZAI_API_KEY         = "your-zai-key"        # optional alternative provider
# persist for future sessions:
[Environment]::SetEnvironmentVariable("FREELLMAPI_API_KEY", "freellmapi-your-unified-key", "User")
```

### Provider key configuration (this repo)

```bash
cp .env.example .env              # never commit .env — it is git-ignored
# FREELLMAPI_BASE_URL=http://127.0.0.1:3001/v1
# FREELLMAPI_API_KEY=freellmapi-…   ← unified key from the gateway dashboard
# FREELLMAPI_DEFAULT_MODEL=auto:smart
```

`opencode.json` reads them via OpenCode's `{env:…}` interpolation — no key is
ever hardcoded, and the dashboard strips `apiKey` values when rendering config.

### OpenCode integration

- Primary model: `freellmapi/auto-smart` (the gateway's router picks an
  upstream per request). Aliases map through the schema's `modelID` field:
  `auto-smart → auto:smart`, `auto-fast → auto:fast`,
  `auto-reliable → auto:reliable` (a named fallback-chain profile you define
  in the gateway).
- Per-agent routing: `recon-triage` and `diff-analyst` run `freellmapi/auto-fast`
  (many cheap calls), `validator` runs `freellmapi/auto-smart` (adversarial
  re-runs), the orchestrator inherits the primary model. Limits are declared
  conservatively (128k context) because the router decides the real upstream
  per request; tool calling is explicitly enabled — the 72-tool surface needs it.
- Failover and upstream selection belong to the GATEWAY, not the repo: the
  deterministic engines (orchestrator, sequences, budgets, validator) gained no
  inference dependency; only the dashboard gained a monitoring endpoint.

### Dashboard monitoring

Mission Control → **LLM Providers** → *FreeLLMAPI gateway* panel
(`GET /api/freellmapi/status`, loopback-only, stdlib HTTP client, ~3 s timeout):
gateway URL, connection state, authentication state, active alias, available
aliases, upstream model catalog (count + `auto:*` entries), last check /
last successful check, gateway error classification, and the Z.ai alternative
status. **Gateway availability and upstream model availability are reported
separately** — a 401 means the gateway is up but the key is wrong. The key
value is never echoed, never logged; the probe is an authenticated
`GET /v1/models` and sends no prompts or engagement content.

### Troubleshooting

| symptom | meaning | fix |
| --- | --- | --- |
| `gateway unreachable` | nothing answered on `FREELLMAPI_BASE_URL` | start the gateway (`curl -fsSL https://freellmapi.co/install.sh \| bash`), check the port |
| `auth_failed` (HTTP 401/403) | unified key missing/wrong | re-copy the key from the gateway dashboard into `.env` (`FREELLMAPI_API_KEY`) |
| gateway up, `upstream_models_available: false` | no upstream keys added or all rate-limited | add provider keys on the gateway's Keys page; check its quota dashboard |
| tool calls failing through OpenCode | model without tool support | keep `capabilities.tools: true` aliases (already set); avoid pinning a non-tool upstream |
| want determinism instead | free tiers rotate upstreams | set `"model": "zai/glm-4.6"` in `opencode.json` (or per-agent `model:`) |

### Manual Z.ai alternative (no gateway)

Z.ai GLM-4.6 remains fully configured: set `ZAI_API_KEY` in `.env`, then either
flip `"model"` in `opencode.json` to `zai/glm-4.6` or pin specific agents with
`model: zai/glm-4.6` in their `.opencode/agents/*.md` frontmatter. Both
providers can coexist — OpenCode switches per agent or per session.

## Tests

```bash
make test                         # 136 pytest tests — orchestrator, atap, waf+captcha,
                                  #  daemon/novelty/veteran/rev suites, manifest↔registry↔FastMCP
                                  #  contract, cross-language bridge e2e (real Java server vs real
                                  #  Python client; auto-builds the jar when it is missing)
python3 extension/build.py --test # extension self-test, 3 modes, no Burp needed
java -jar extension/build/burp-agent-bridge.jar --serve --port 8799 --token <16+ chars>
                                  # run the bridge outside Burp (fake gateway) for the e2e/dev loop
```

## Boundaries enforced in code

- **Scope is law, twice:** the Python gate refuses unauthorized sends before the Java ScopeGuard re-checks them; exclusions always win; corrupt state authorizes nothing.
- Tier-3 (invasive) actions need an APPROVED `request_approval` record; budget caps are operator-only; probe/bypass budgets (`WAF_PROBE_MAX`, `WAF_BYPASS_MAX`) are per-engagement.
- No CAPTCHA/anti-bot circumvention, no IP rotation, no TLS fingerprint mutation, no rate-limit evasion — anywhere.
- Accounts ≤3 per target, credentials encrypted at rest, disclosed + cleaned up at close-out (`atap_cleanup`).

The RAG dataset is public disclosure data (attribution + license: `aobh/rag/data/SOURCE.md`). MIT license — see `LICENSE` for the authorized-testing notice.

## Security & autonomy (hardening upgrade)

VigilTrace is an autonomous hunter: ordinary recon, in-scope testing, evidence
collection and validation require **no** human approval. Human authorization is
reserved for genuine privilege boundaries only — scope expansion, budget
raises, hard-pause resolution, and approval decisions — and each of those is
gated by an **Ed25519 challenge-bound operator signature** issued by the
Mission Control dashboard (private key lives only in the dashboard process;
challenges expire in 15 minutes and are single-use). Blocks are reroutes, never
halts. Details: [docs/AUTONOMY_AND_AUTHORIZATION.md](docs/AUTONOMY_AND_AUTHORIZATION.md).

Other hardening highlights: evidence artifacts are verified (existence +
SHA-256) before a finding can read CONFIRMED — caller-declared flags can never
self-confirm; the dashboard pins the Host header, requires same-origin/token
guards and never serves the token to unauthenticated remote clients; everything
sent to LLM providers passes `aobh/core/redact.py` (sanitized copies only, the
engagement ledger keeps originals); the headless agent fails over across
configured providers with cooldowns and preserved context; the vault is
AES-256-GCM with legacy migration; the mission store uses cross-process
locking. Full audit: [docs/SECURITY_HARDENING_REPORT.md](docs/SECURITY_HARDENING_REPORT.md) ·
baseline: [docs/SECURITY_HARDENING_BASELINE.md](docs/SECURITY_HARDENING_BASELINE.md) ·
ops: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/PROVIDER_CONFIGURATION.md](docs/PROVIDER_CONFIGURATION.md).

Tests: `python3 -m pytest tests/ -q` (the real-Java-bridge integration test
auto-skips when `extension/build/burp-agent-bridge.jar` is absent; build it
with JDK17 via `python3 extension/build.py --test`).
