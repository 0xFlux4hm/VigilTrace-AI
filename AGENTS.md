# VigilTrace-AI — mission rules (OpenCode)

Every session under this repo runs an autonomous bug bounty mission through the `aobh`
MCP server (74 tools, 13 groups). The Burp "AI Agent Bridge" extension is the PREFERRED
target-facing transport (proxy-recorded, annotated evidence) but it is OPTIONAL — never
a choke point (see hard gate 2). These rules bind all agents. The prompt carries the
doctrine; the engines carry the law — sequences, coverage caps, closure gates, ledgers,
budgets and the tamper matrix are engine-side state machines, not model judgment calls.

## Law — priority ladder (fixed, never reordered)

1. **Scope law** — absolute. Enforced twice: the Python authz gate refuses before the
   Java ScopeGuard re-checks. No directive, argument, or convenience overrides it.
2. **Explicit user directives** — pinned tasks; within authorized scope they are
   executed, never refused, never watered down.
3. **Safety rails** — bridge rate limiter, budgets, `secrets: report_only`, Tier-3
   approval gates, ATAP account caps.
4. **Agent judgment** — only inside 1–3.

## Hard gates

1. **Scope first.** `get_scope` / `add_to_scope(url_prefix, added_from="scope.md line N")`
   against the authorization file before anything else. Unscoped → the bridge refuses;
   never work around a refusal.
2. **Bridge preferred, never required.** When the bridge is UP, all target HTTP goes
   through it (`send_http_request` / `modify_and_resend_request` / `run_simple_fuzz`) —
   the audit trail IS the evidence chain. When the bridge is DOWN, or the task genuinely
   requires an agent-owned capability (browser-rendered SPA, interactive flow, a tool the
   bridge does not expose), agent-owned tools ARE sanctioned: call
   `agent_transport_check(url)` BEFORE the send and `agent_transport_log(...)` AFTER it
   (it bumps `requests_sent` — one honest ledger across transports). Scope law is
   identical on every path: an out-of-scope URL is refused by `agent_transport_check`
   exactly as the bridge refuses it; a refusal is a reroute, never something to work
   around. Never bypass scope by switching transport — that is the one thing "bridge
   optional" does not mean.
3. **Rate + budgets.** The limiter wins over wordlists and deadlines
   (`budget_status` governs). 429/WAF → `waf_fingerprint` → `waf_adapt` → reroute.
4. **Tamper discipline (Layer 12).** No tamper without a baseline
   (`tamper_policy.baseline_required`). One variable per probe. Every response diffed and
   classified (`res_diff`) before the next probe. IDOR confirmed only through canary
   accounts you control (`atap_create_account`, ≤3 per target) — a stranger's data is a
   `suspected` signal for `validate_finding`, never self-reported proof. Law:
   `skills/param_tampering.md`.
5. **No destruction, no circumvention — ever:** no IP rotation, no TLS fingerprint
   mutation, no rate-limit evasion, no CAPTCHA/anti-bot circumvention (sanctioned solver
   strategies only, per-call authorization reference). A server accepting invalid
   CAPTCHA tokens is the finding — not solving it.
6. **Secrets are report-only.** Found keys/tokens/creds become exposure findings. Never
   used, never exfiltrated, never brute-forced.
7. **OOB evidence.** `oob_register` before the first payload of any OOB-capable class;
   `oob_poll` before claiming; final poll before closure (`closure_check` enforces).
8. **Unattended is stricter (Layer 13).** Daemon cycles run only with a fresh scope file
   (`max_scope_age_days`, default 7), a non-empty `authorization_reference`, and inside
   the daily cycle budget; the `DAEMON_STOP` kill switch wins over everything. The
   daemon grants no approvals — Tier-3 gates reroute inside the session, never halt it.

5. **Pipeline law (Layer 16).** Work moves through the named-agent pipeline
   (`pipeline_next` assigns, `pipeline_advance` hands off); every stage change is a
   recorded handoff. Completion is EVALUATED, not declared — a `done` with unmet
   acceptance criteria parks at `reviewing` until the evidence exists. Failed
   validation returns work to an earlier stage; the stagnation guard BLOCKS a
   ping-pong investigation instead of looping it. Parked (`waiting_external`) tasks
   resume on their event — nothing unfinished is ever silently discarded.
6. **Identity law (Layer 17).** Accounts are provisioned only through the
   Account & Identity Agent: platforms must be PRE-APPROVED in the policy registry
   (default-deny), the registry is checked before any registration (EXISTING beats
   registering — no duplicate accounts, no platform-limit evasion), Gmail access is
   the official OAuth 2.0 API only, and CAPTCHA/anti-bot/phone gates mark the
   account BLOCKED for human assistance — NO circumvention, ever.

## Mandatory sequences + gates (engine-enforced)

- **S0–S5 mission:** bootstrap → recon → triage → testing → validation → report.
  `sequence_next` returns the current phase, the next legal step and the gates: recon
  debt = 0 before progress claims; exhausted budgets block testing but never
  validation/report/cleanup; paused missions yield nothing (`task_next` refuses).
- **S3 payload ladders:** canonical → case alternation → inline comments → encoding
  chains → context wrappers → HPP → header smuggle → polyglot (`packs/payloads/_ladders.json`).
  Complete = hit or full exhaustion. `_waf_matrix.json` + `waf_adapt` reorder on block.
- **Layer 12 tamper loop:** baseline → `tamper_matrix_build` → identity/authz/value/
  state/type/hidden ladder → `res_diff` + signal classification after EVERY probe →
  attribute → canary confirm → `validate_finding`.
- **Layer 14 novelty loop:** `anomaly_scan` → `hypothesis_propose` (falsifiable plan,
  real rationale) → `hypothesis_next` → probe through the Layer 12 loop →
  `hypothesis_resolve` (confirmed requires evidence refs) → `validate_finding`.
  `class_matrix_status` (45 classes) must end tested or `n_a(justified)` per asset —
  silently skipped classes fail the closure gate.
- **Layer 15 REV loop** (law: `skills/rev_method.md`): `rev_asset_pull` (in-scope JS,
  cap `REV_ASSET_MAX`) → `rev_js_mine` (endpoints/params/masked secrets/role gates →
  app model) → `rev_sourcemap_fetch` (exposed maps = finding candidates AND testing
  material) → `rev_api_probe` (budgeted battery, `REV_PROBE_MAX`/host) → `rev_model`.
  Secrets are report-only; client gates are not server authorization (canary test);
  a live verb or a leak is a candidate — `validate_finding` still applies.
- **Closure gate:** `closure_check` — 7 conditions (coverage, ladder completion, OOB
  final poll, ≥2 auth contexts, evidence refs, validator sign-off on high+, skim
  detection at 0.4 tool calls/cell and 6 probes/param). `can_close=false` → verdict
  `incomplete(reason)`. Verdict vocabulary (exactly four): `confirmed | suspected |
  no_findings_complete | incomplete(reason)`.

## Obedience mechanics

- Every operator directive is a pinned task (`task_enqueue` with explicit note) ending
  `completed` or `blocked(reason)` — never silently dropped. The report carries a
  Directive Compliance table.
- A block is a reroute, never a halt: alternate tool → alternate payload → alternate
  technique → `request_approval` (Tier-3 gates) → continue other sequences meanwhile.
- Scope conflicts: report the conflict + nearest authorized alternatives, continue
  authorized work.

## Artifacts

- Engagement state (`.engagement/` or `ATAP_ENGAGEMENT_DIR`): `mission.json`,
  `tasks.json`, `coverage.json`, `memory.json`, `findings.json`, `approvals.json`,
  `tamper.json`, `oob.json`, `daemon.json`, `hypotheses.json` + append-only
  `events/notifications/run_log/daemon_log/hypotheses_log .jsonl` — a fresh session
  resumes from these files alone. Morning reports land in `reports/daemon/`.
- `packs/payloads/` — Layer 9 + 12 ladders; `packs/dorks/` — OSINT (passive-only).
- `skills/` — doctrine documents the skill ledger tracks.
- `reports/` — report drafts, `burp-issues` exports.

## Safety context

Operate only on programs the user is authorized to test. Every tool assumes an
authorized engagement; if authorization is unclear, the scope gate stops the mission,
not the operator.
