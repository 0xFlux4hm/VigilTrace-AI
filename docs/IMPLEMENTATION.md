# IMPLEMENTATION.md — runtime, sequences, OOB infra, Layer 12/13/14/15, veteran playbook

This document is the implementation companion to `docs/01-system-prompt.md` (agent
doctrine), `docs/02-tools.md` (generated 72-tool index), `docs/03-implementation-notes.md`
and `docs/bridge-protocol.md`. It covers the systems that make the doctrine
mechanical: the OpenCode runtime layer, the sequence/closure gates, the out-of-band
channel, the Layer 12 parameter-tamper pipeline, Layer 13 unattended operations,
the Layer 14 novelty engine, the Layer 15 reverse-engineering loop, and the veteran playbook.

## 1. OpenCode runtime layer (`.opencode/` + `opencode.json` + `AGENTS.md`)

The agent side runs on OpenCode (V2 config schema):

- `opencode.json` — `default_agent: orchestrator`; `aobh` MCP server via
  `python3 -m aobh.tools.server` (stdio) with `ATAP_ENGAGEMENT_DIR` wired; provider
  `zai/glm-4.6` through `@opencode/ai/providers/openai-compatible` (`ZAI_API_KEY`),
  switchable to any Anthropic model by editing `"model"`.
- Permissions are **ordered rules with last-match-wins semantics**: broad allows first,
  destructive shell denies last. The same shape appears in every agent frontmatter —
  the orchestrator denies shell/edit entirely (mission actions only through MCP tools,
  so every action lands in `run_log.jsonl`).
- `.opencode/agents/` — `orchestrator` (primary) + `validator`, `recon-triage`,
  `diff-analyst` (subagents; fresh child sessions, their own permission sets).
- `.opencode/commands/` — 19 operator commands: mission · status · scope · recon ·
  triage · debt · coverage · test · tamper · observe · payload · oob · validate ·
  approve · abort · report · daemon · novelty · rev.
- `AGENTS.md` — project rules auto-loaded into every session (law ladder, hard gates,
  sequences, obedience mechanics).

Split of responsibilities: **the prompt carries doctrine, the engines carry law.**
Sequences, coverage caps, closure gates, skim detection, budgets and the tamper matrix
are engine-side state machines — a model cannot argue its way past a coverage gate.

## 2. Sequences and gates (aobh.orchestrator.sequences)

- `sequence_next` — the S0–S5 state machine gate (bootstrap → recon → triage → testing
  → validation → report). Returns phase, next legal step and gate readout: mission
  paused → no work; triage debt > 0 → no progress claims; budgets exhausted → testing
  blocked, validation/report never; coverage unregistered → recon first.
- `closure_check` — the 7-condition closure gate: (1) coverage complete (tested or
  `n_a(justified)`), (2) tamper ladder complete for access-control classes, (3) OOB
  registrations all observed or expired, (4) ≥2 auth contexts (advisory while the vault
  is encrypted — verify via `atap_list_accounts`), (5) evidence refs on findings,
  (6) validator sign-off on high+/critical, (7) skim detection (≥0.4 tool calls per
  coverage cell, ≥6 probes per tampered param; `strict=true` promotes warnings to
  failures). `can_close=false` → verdict `incomplete(reason)`; the four-legal-verdicts
  vocabulary is `confirmed | suspected | no_findings_complete | incomplete`.
- State files (engagement dir): `mission.json`, `tasks.json`, `coverage.json`,
  `memory.json`, `findings.json`, `approvals.json`, `tamper.json`, `oob.json` +
  append-only `events/notifications/run_log .jsonl`. A fresh session resumes from these
  files alone.

## 3. Out-of-band channel (aobh.orchestrator.oob_tools)

Shipped backend: **Burp Collaborator via the bridge** — `oob_register` wraps
`get_collaborator_payload` and adds TTL + correlation bookkeeping (`oob.json`:
payload_id, location, registered_at, expires_at, polls, interactions); `oob_poll` wraps
`poll_collaborator` and records poll times per registration. Discipline enforced by
tools + closure gate: register BEFORE the first payload of an OOB-capable class, poll
before claiming, final poll before closure.

Self-hosted interactsh replacement (when Burp Collaborator is not wanted): run an
interactsh-compatible server on your own domain, swap the bridge calls for its
register/poll HTTP API behind the same `oob_register`/`oob_poll` tool surface — no
agent-side changes. Keep `cred_metadata_policy: detect_not_exfiltrate`: cloud metadata
checks prove reachability with a canary path and never exfiltrate contents.

## 4. Layer 12 — parameter tampering with change observation (aobh.tamper)

Doctrine: `skills/param_tampering.md`. Pack: `packs/payloads/access_control.json`.
The pipeline, all through the bridge (scope gate + limiter + audit notes):

1. **`tamper_matrix_build(source)`** — parses the request (query / body_json / body_form
   / x-headers), classifies every parameter into identity / authz / value / state /
   type_confusion / hidden, returns the per-class probe matrix.
2. **`param_tamper_run(source, param, tamper_class, note)`** — baseline first (bridge
   replay of the untouched request), then the ladder ONE VARIABLE PER PROBE
   (`tamper_policy.one_variable_per_probe`), repeat-once confirm for hits and
   deterministic rejects, budget-capped (`tamper_policy.budget_probes_per_asset`).
   Probes land in `tamper.json` with param, variant, signal, attribution, confidence,
   field deltas.
3. **`res_diff(source_a, source_b)`** — the observation engine: volatile fields
   normalized out (`timestamp/nonce/csrf/request_id/tracking/session/trace_id`), lists
   sorted, per-field added/removed/changed deltas → signal classification
   `data_cross | state_change | behavior_change | rejected | noise` with attribution.
   Non-JSON bodies need a >20% length delta to count as behavior change.
4. **`param_discover(source, note)`** — hidden-param mining (debug/verbose/admin/
   internal/test/... ) with reflection and behavior-delta detection; hits feed the
   matrix.
5. **Attribution law** — one variable per probe; two changes ⇒ `NOT_ATTRIBUTABLE`
   (the `diff-analyst` subagent answers exactly that) ⇒ both probes re-run.
6. **Canary law** — `data_cross`/`state_change` confirm only through ATAP canary
   accounts you control (A's session, B's object); third-party data stays `suspected`
   and summarized. Then `validate_finding` (score ≥90 validated; duplicates never
   raise twice) and `raise_issue`.
7. **Verdict mapping** — confirmed (canary-verified `data_cross` / read-path-verified
   `state_change`), suspected (reproducible `behavior_change`), no_findings_complete
   only after full ladder exhaustion with deterministic rejects on record (earned via
   `closure_check`).

## 5. Layer 13 — unattended operations (aobh.daemon)

The operator selects a target once (`daemon_queue action=add` with a scope file +
authorization reference), starts the loop (`daemon_start` / `make daemon` /
`python3 -m aobh.daemon --loop`), and walks away. State: `daemon.json` +
append-only `daemon_log.jsonl` in the engagement dir; kill switch `DAEMON_STOP`;
morning reports in `reports/daemon/`. Doctrine: `DAEMON.md`.

- **Cycle anatomy** — kill-switch/budget/quiet-hours checks → crash recovery (dead
  leases requeued, never trusted) → **preflight**: campaign *blocked* unless the
  scope file exists and is ≤ `max_scope_age_days` (default 7) and the
  authorization_reference is non-empty → cycle prompt composed from
  `veteran_prioritize` top ranks, `class_matrix_status` gaps and open hypotheses →
  one headless `opencode run` session (resumes from engagement state files alone),
  hard cap `cycle_minutes_max` (watchdog terminates overruns → campaign `failed`,
  queue continues) → morning report + optional webhook.
- **The daemon sends no HTTP** — target traffic stays inside the sessions, through
  the bridge, under the scope gate, the limiter and the audit notes. The daemon
  grants no approvals: the cycle prompt states Tier-3 gates reroute, never stall.
- **Tool surface** — `daemon_queue` (add/remove/list/clear), `daemon_status`,
  `daemon_start` (launch=false = dry-run preflight), `daemon_stop`.

## 6. Layer 14 — the novelty engine (aobh.novelty)

The honest path toward unknown bugs, in three engines:

- **Class matrix** (`matrix.py`) — 45 classes across three detectability tiers:
  25 *mechanical* (engine-proven paths: S2 ladders, tamper classes, OOB canaries),
  14 *heuristic* (surfaced by probes, confirmed only via `validate_finding`), and
  6 *hypothesis_only* (parser confusion, cache-key ambiguity, header-normalization
  divergence, double-decode windows, state-machine abuse, spec divergence — owned
  by the novelty loop). `class_matrix_status` computes per-class tested /
  n_a(justified) / untested against `coverage.json`; untested rows are debts, and
  silently skipped classes fail the closure gate.
- **Anomaly engine** (`anomalies.py`) — flags what the known classes do not
  explain: timing cliffs (median-ratio, ≥5 samples — a z-score self-dilutes when
  the outlier inflates its own baseline), unexplained length deltas, status-shape
  breaks (401/403 endpoint answering 200), reflection-encoding inconsistencies.
  Output is *unexplained behavior with a hypothesis hint* — never a finding.
- **Hypothesis board** (`hypotheses.py`) — `proposed → in_testing → confirmed |
  rejected | noise`, stored in `hypotheses.json` + audit `hypotheses_log.jsonl`.
  A rationale is required ("try stuff" is refused); **confirmation requires
  evidence refs** and routes to `validate_finding` — a 0-day claim that skipped
  this chain is not produced by this repo.

## 7. Veteran playbook (aobh.veteran)

A decade of pattern data as code, feeding triage and daemon cycles:

- **`veteran_prioritize`** — scores a surface inventory into a ranked hit-list:
  impact × likelihood against effort, with veteran bonuses (money paths, ID-like
  params, authenticated contexts) and per-item reasons. Ranks 1–3 are the next
  cycle's opening budget.
- **`playbook_lookup`** — 14 feature types (payment, auth, sso, upload, admin,
  graphql, webhook, profile, search, export, messaging, api, render): likely
  classes (matrix ids), first probes, watch-outs ("confirm through canaries, not
  claim volume").

## 8. Layer 15 — active reverse engineering (aobh.rev)

Reads what the target actually serves — JS bundles, source maps, headers,
error bodies — and builds a model of how the application is constructed.
Doctrine: `skills/rev_method.md`; operator entry: `/rev`.

- **Asset store** (`assets.py`) — `rev_asset_pull` fetches in-scope bundles
  through the bridge (annotated `REV asset pull`, scope refusals final),
  stores them content-addressed under `rev/assets/` with a manifest
  (`rev_assets.json`); cap `REV_ASSET_MAX` (100/engagement). JS assets get
  their `//# sourceMappingURL` references detected on pull.
- **JS mining** (`jsmine.py`) — deterministic, offline: endpoints (quoted
  path strings minus static assets), parameter names (query strings + JS
  accessors), a masked credential battery (AWS/Stripe/Google/Slack/JWT/
  private blocks/assigned creds — report_only law), client role gates
  (`role === 'admin'`, `permissions.includes`), source-map refs, GraphQL
  usage, internal-host hints. Output: law-routed candidates — leads, never
  findings.
- **Source-map recovery** — `rev_sourcemap_fetch` pulls + parses `.map`
  files (10/call), recovers `sourcesContent` into `rev/recovered/`, and
  returns an info-disclosure finding candidate per exposed map; recovered
  sources re-enter mining as testing material.
- **API probing** (`apiprobe.py`) — `rev_api_probe` runs an 8-probe battery
  per endpoint (OPTIONS discovery, method walk POST/PUT/PATCH/DELETE,
  malformed-body error elicitation, bogus-param diff), every send through
  the bridge with a `REV probe` note; budget `REV_PROBE_MAX` (40/host,
  ledger `rev_state.json`) blocks when exhausted. Analysis classifies
  allowed methods, unexpectedly-live verbs, error-schema leaks and server
  fingerprints; a live verb is a canary-tamper lead, not a claim.
- **App model** (`model.py`) — `rev_model.json` merges endpoint → params →
  sources → live-confirmation across sessions; `render` is the markdown
  readout, `gaps()` (unconfirmed endpoints, unclassified ID schemes,
  unvalidated secret candidates) feeds triage and daemon cycle prompts.

## 9. Operating notes

- Run the agent side: `pip install -e ".[dev]"`, build the extension jar (`make build-extension`)
  and load it in Burp, `cp .env.example .env`, then `opencode` in the repo root (the `aobh` MCP
  server auto-starts via `opencode.json`). The bridge tab shows the color-coded state, the copyable
  setup commands, a health self-test and the request tail; `make test` builds the jar on demand for
  the cross-language e2e.
- Regenerate the tool index after manifest changes: `make docs` (72-tool surface).
- Offline verification: `make smoke` (6 checks incl. authz gate refusal + manifest
  surface) and `make test` (109 pytest tests incl. the Layer 11/12/13/14/15 suites,
  the dashboard suite, the terminal suite and the real-Java-bridge e2e).
- Live operations view: `make dashboard` → `http://127.0.0.1:8391` — Mission Control
  projects every engagement-dir state file + the bridge's `/health`; approval
  Approve/Deny writes `approvals.json` through MissionStore (loopback-only POST).
  `tests/test_dashboard.py` pins the snapshot contract: every subsystem section
  present, honest `degraded` list when files are missing, write-back lands in the
  engine's ledger.
- Interactive terminal + Agent Console (sidebar): real PTY sessions over a hand-rolled
  RFC 6455 WebSocket (stdlib-only — no web framework in this repo). POSIX uses pty +
  `setsid --ctty` (NEVER a Python preexec_fn — forking a threaded process deadlocks
  on held locks); Windows uses pywinpty when installed (`pip install -e ".[terminal]"`),
  pipe-mode fallback otherwise. Sessions are capped (8), reaped after 30 min idle,
  survive disconnects until killed, and run in a credential-stripped environment.
  WebSocket upgrades require the per-server token + same-origin Origin; control
  endpoints are loopback-only. Agent Console controls map to the engine's existing
  lifecycle: pause/resume via `mission_control`, stop = mission pause + `DAEMON_STOP`.
- Autonomous cycles: the daemon's runner is pluggable (`AOBH_CYCLE_RUNNER`) —
  `opencode` (default) or the built-in headless LLM agent (`aobh/daemon/agent_runner.py`):
  a JSON-action ReAct loop over the 72-tool surface with turn/tool-call/time caps,
  call pacing (`AOBH_LLM_MIN_INTERVAL_S`) for provider rate limits, and an
  action-only transcript log (no chain-of-thought on disk). It speaks any
  OpenAI-compatible endpoint or the local `z-ai chat` CLI, and drives tools
  in-process against the daemon's engagement dir (env scoped + registry reset
  per cycle). The cycle prompt stays exactly what `compose_cycle_prompt`
  produces — the runner never edits the daemon's operating law.
- Local-lab demo (no Burp): `scripts/bridge_standin.py` implements the bridge
  wire protocol against a loopback upstream (`/health`, `/tools`, POST
  `/tools/{name}` with `{"ok": true, "data": ...}`, Bearer auth, fail-closed
  scope, proxy-history/sitemap recording, fuzz templates with `{{FUZZ}}`/`{{ORIG}}`);
  `scripts/vuln_app.py` is the deliberately vulnerable loopback app;
  `scripts/agent_lab_demo.py` bootstraps a fresh scope + campaign and runs one
  autonomous cycle end-to-end.
- Unattended runs: `make daemon` (or `daemon_start`), kill switch + preflight law
  in `DAEMON.md`.

## Layer 16 — the 10-agent mission pipeline (aobh/orchestrator/agents.py)

The named-agent layer over the MissionCore queue. Sequence: Mission Controller →
Reconnaissance → Analysis → Hypothesis Generation → Vulnerability Prioritization →
Test Planning → Execution → Validation → Reporting → Mission Review, plus the
auxiliary Account & Identity Agent that serves on-demand handoffs from any stage.

* **Structured handoffs** — every stage change appends to `handoffs.jsonl`
  (from/to agents, task, direction, reason, evidence refs). The transcript is the
  agent-to-agent contract; a restarted process resumes from it.
* **Acceptance criteria** — tasks may declare machine-checkable criteria
  (`evidence_min`, `result_field`, `outcome`, `coverage_state`, `finding_status`,
  `artifact`, `handoff_recorded`). `pipeline_advance`/`task_update(done)` evaluate
  them; unmet criteria park the task at `reviewing` with the missing list.
  Completion is evaluated, never declared.
* **Adaptive returns** — `verdict=rejected` routes work back (validation →
  hypothesis/analysis/execution; review → any stage). Bounded by
  `MAX_RETURNS_PER_TASK=4`: a ping-pong investigation becomes a BLOCKED task with
  a notification (stagnation guard) — never an infinite loop, never a silent drop.
* **Parked work** — `task_wait` parks a task `waiting_external` (external_ref);
  `event_emit` with the matching type resumes it; `retrying` releases when
  `retry_after` passes. Blocked/waiting tasks never stop independent work.
* **Restart recovery** — `pipeline_recover()` is idempotent: stale running tasks
  requeue within attempt bounds, expired waits resolve, reviewing tasks surface.
* **Tools** — `pipeline_next`, `pipeline_advance`, `pipeline_status`,
  `pipeline_recover` (manifest group `agents`).

## Layer 17 — Account & Identity Agent (aobh/identity/)

Backend account management for authorized research workflows. Components:
`policy.py` (PlatformPolicyRegistry — operator pre-approvals, default-deny),
`gmail_client.py` (official OAuth 2.0 + gmail/v1 REST over stdlib urllib, gmail.modify
scope, injectable transport), `mailbox_manager.py` (N independent identities; tokens
AES-256-GCM at rest in `identity_store.json`, redacted tool output),
`account_registry.py` (lifecycle UNREGISTERED → REGISTRATION_PENDING → REGISTERED →
VERIFICATION_PENDING → VERIFIED → ACTIVE plus EXISTING/BLOCKED/EXPIRED/FAILED/
REAUTH_REQUIRED; identity-to-mission mapping; audit trail),
`verification.py` (message association by registrable domain + alias + keywords;
link/code extraction), `sessions.py` (liveness probe, one recovery attempt,
EXPIRED/REAUTH_REQUIRED states), `registration.py` (the autonomous workflow with
duplicate prevention and the no-circumvention law).

Hard boundaries (enforced in code): registration only on PRE-APPROVED platforms;
existing accounts are REUSED (no duplicates); platform caps respected (no limit
evasion); CAPTCHA/anti-bot/phone gates park the account BLOCKED for human
assistance — no circumvention ever; secrets never leave the vault in tool output.

Tools (manifest group `identity`): `identity_policy`, `identity_mailbox_connect`,
`identity_mailbox_list`, `identity_mail_read`, `identity_account_request`,
`identity_account_status`, `identity_handoff`. Live Gmail requires Google Cloud
OAuth credentials (client id/secret + a gmail.modify grant); all suite coverage
uses mocked transports and never claims a live integration ran.

Tests: `tests/test_agent_pipeline.py` (21), `tests/test_identity.py` (27),
`tests/test_e2e_mission.py` (2 — full mission incl. crash/restart recovery on an
in-process authorized target).
