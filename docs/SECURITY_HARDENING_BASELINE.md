# Security Hardening Baseline — VigilTrace-AI

Date: 2026-12-06 · Baseline commit: `d7ce9bd` · Inspection: full source review
(Python ~50 modules, Java extension 52 files, manifest, docs, tests, packaging).

This document records what the code ACTUALLY does today (verified against
source, not README claims), the concrete weaknesses found, and the improvement
plan. It is the reference for `SECURITY_HARDENING_REPORT.md`.

---

## 1. Verified architecture

- **Execution model.** The engine is a deterministic, file-backed state
  machine — not a self-running loop. The LLM agent drives registered MCP tools
  (`task_next → execute → task_update`) via `aobh/tools/registry.py` dispatch.
  Sequences, coverage caps, closure gates, budgets and the tamper matrix are
  engine-side state (`aobh/orchestrator/`), never model judgment calls.
- **Tool surface.** 72 tools in 12 groups: 57 local Python handlers
  (orchestrator 16, oob 2, rag 4, atap 8, waf 4, captcha 3, tamper 4, daemon 4,
  novelty 5, veteran 2, rev 5) + 15 bridged Java tools. Verified by counting
  registrations; `tests/test_tools.py` pins this map.
- **Burp bridge.** Hand-rolled loopback HTTP server in the extension, bearer
  token on every route (SHA-256 + constant-time compare), Origin rejected,
  Host must be a loopback literal (anti-rebinding), 16 KiB/64 KiB/16 MiB size
  caps, token-bucket rate limiter (default 2 req/s) on sends, Montoya API only
  (Community-compatible), evidence pairs in heap + Burp project persistence.
- **Providers.** OpenCode layer: `zai/glm-4.6` + `freellmapi/auto-smart`
  (default, `{env:}` interpolation). Headless daemon: `opencode` subprocess
  runner (default) or a built-in ReAct loop (`OpenAICompatTransport` via urllib,
  `ZaiCliTransport` via the z-ai CLI), selected by `AOBH_CYCLE_RUNNER`.
- **Dashboard.** Loopback-first Mission Control: state snapshot, terminal
  (xterm over WebSocket), agent console, approval write-back to the SAME
  `approvals.json` the engine reads, provider/FREELLMAPI panels.
- **ATAP vault.** Custom HMAC-SHA256-CTR + HMAC tag construction, per-record
  scrypt (N=2^14) with fresh salt+nonce; wrong-key/tamper detection works.
- **RAG.** Real BM25 (k1=1.5, b=0.75) + community/bounty boost + synonym
  expansion + link dedup over a HackerOne metadata corpus; embeddings are a
  hard `NotImplementedError` stub (OFF by default).

## 2. Existing strengths (preserve)

1. Atomic JSON writes (`.tmp` + `os.replace`) in `store.py:92-98`; append-only
   JSONL audit trails; full reconstructability from engagement files.
2. Fail-closed Java scope gate with provenance ledger, exclusion precedence,
   literal-prefix validation rejecting pattern characters (`ScopeGuard.java`,
   `Urls.java`), registry/Burp-scope reconciliation reporting.
3. Bridge auth: token on every route incl. `/health`, constant-time digest
   compare, Host-literal pinning, Origin rejection, size caps.
4. Task DAG with dependency blocking, bounded auto-retry (`max_attempts` 1-5),
   orphan surfacing; honest `ok:false` envelopes — no handler raises to the LLM.
5. Budget governor with warn/exhausted tiers and bridge-counter precedence
   (`max(agent, bridge)`).
6. Validator's transparent scoring tables + kill-test planning + dedup before
   raise; closure gate with 7 conditions.
7. Terminal: 8-session cap, 4 KiB input chunks, 200 KiB replay cap, detected-
   shell-only spawn, credential-stripping child env, `redact()` on logs.

## 3. Verified weaknesses (with file:line)

### P0 — privileged actions

| # | weakness | evidence |
|---|---|---|
| W1 | **AI can self-approve.** `mission_control` is a registered MCP tool; `approve` needs only a non-empty `operator_reference` string the agent can type. | `engine.py:429-441`, `tools.py:39`, `tools.json:1288` |
| W2 | No approval transition validation — decided records can be rewritten; any status at any time. | `store.py:245-252` |
| W3 | Dashboard `POST /api/approval` has no token (loopback gate only) and can re-decide decided approvals. | `server.py:194-210` |
| W4 | Tier self-declaration bypasses the Tier-3 gate: `task_enqueue` accepts agent-chosen `tier` 0-3; only `tier>=3` gates. | `engine.py:497,541` |
| W5 | `bootstrap_override` on `add_to_scope` is a per-call boolean with no phase/once/authorization enforcement. | `ScopeGuard.java:73-99`, `ScopeTools.java:43` |
| W6 | Python-side `BridgeGuard`/`ScopeRegistry` is dormant on the MCP path (CLI-only), contradicting the "Python gate refuses first" claim. | `registry.py:55-59,113-115` vs `cli.py:85,105` |
| W7 | Budget increase / hard-pause resolution need only a free-text reference. | `engine.py:347-354,409-427` |

### P0 — evidence & validation

| # | weakness | evidence |
|---|---|---|
| W8 | `score_evidence` scores self-declared key strings; no artifact existence, integrity, or mission-binding check. All-six-keys = 100/validated with zero artifacts. | `validator.py:113-136`, `engine.py:779-803` |
| W9 | `raise_issue` creates real Burp issues with no validated-finding requirement; `provenance` is a self-declared string. | `RaiseIssueTool.java:38-46` |
| W10 | Closure gate reads shapes the engine never writes (`evidence/refs` vs `evidence_keys`; `validation` string vs dict) → sign-off condition can never pass for validator-created high findings. Dead `hard_paused` branch. | `sequences.py:206-210,76` vs `engine.py:798-803` |
| W11 | Evidence references are free-form strings with no schema or hash. | `engine.py:799` |

### P1 — dashboard & terminal

| # | weakness | evidence |
|---|---|---|
| W12 | Token gates only WS upgrades yet is embedded in `GET /` HTML — any reachable client harvests it; no HTTP endpoint requires it. | `server.py:56-62,94-103,238` |
| W13 | No Host-header pinning → DNS rebinding defeats loopback gates + same-origin WS check. No Origin/Sec-Fetch-Site check on POSTs → drive-by CSRF (approval write-back, agent stop, shell spawn). No Content-Type validation. | `server.py:151-177`, `security.py:74-85` |
| W14 | Idle reaper never started in production; `shutdown()` never called → orphaned child shells. | `manager.py:100-120` uncalled |
| W15 | No CSP; CDN scripts without SRI. | `page.py:876-877,902-910` |

### P1 — LLM data protection & providers

| # | weakness | evidence |
|---|---|---|
| W16 | Raw HTTP envelopes (target cookies, Set-Cookie, auth pages) and agent tool arguments (Cookie/Authorization headers the agent composed) go to providers unredacted; session-log stores 160-char arg prefixes. | `agent_runner.py:344-345,351-353`, `Render.java:75-97` |
| W17 | OpenAI transport: HTTPError/URLError/timeout escape as non-TransportError → daemon process dies (429 is fatal). | `agent_runner.py:62-93,284` |
| W18 | `ZAI_API_KEY` satisfies the auto-gate but is never sent by the OpenAI transport → keyless-401 trap. | `agent_runner.py:158-168,80` |
| W19 | Three disjoint provider config namespaces; `config._ENV_KEYS` has no LLM vars; `.env` is loaded only by the CLI, so `python3 -m aobh.daemon` ignores `.env`. | `agent_runner.py:69-71`, `config.py:17-36,79-97`, `cli.py:31-33` |
| W20 | z-ai CLI writes provider responses to world-readable `/tmp/zai-<ns>.json`. | `agent_runner.py:123` |

### P2 — persistence, vault, registry, RAG

| # | weakness | evidence |
|---|---|---|
| W21 | MissionStore: per-instance cache never invalidated → stale cross-process reads; whole-file read-modify-write with NO lock (docstring claims one) → lost updates between dashboard and agent. | `store.py:18-19,74,80-90,170-178,245-252` |
| W22 | Vault is a custom HMAC-CTR construction, not established AEAD; no record versioning/migration; key-file fallback sits next to the data. | `vault.py:39-115` |
| W23 | Manifest meta.groups is stale (8 groups / 56 tools vs real 72/12); `server.py` hard-checks `len(tools) != 48` → ALWAYS raises → FastMCP path silently disabled in production; "48" refs in `aobh/__init__.py`, `tools/__init__.py`, `cli.py`, `pyproject.toml`, docs 01/03/04; `gen_docs.py` hardcodes "48 tools" and iterates the stale groups. | `tools.json:100-110`, `server.py:100-109`, `gen_docs.py:26-33` |
| W24 | RAG embeddings are a hard stub; no optional lightweight vector path; licensing of the H1 corpus undocumented. | `embeddings.py:11-16` |

## 4. Improvement plan (stages → status)

| stage | scope | key changes |
|---|---|---|
| 2 | privileged approvals + scope | **IMPLEMENTED 2026-12-07.** Ed25519 challenge-bound operator authorization (TTL, single-use, binding to mission/operation/target/permission/engagement/expiry); self-approval cryptographically infeasible (agent holds only the public key); deny stays self-serve; budget-increase + hard-pause resolution + scope expansion gated the same way; Python gate runs BEFORE the Java ScopeGuard; the agent-facing add_to_scope has NO widening switch (`bootstrap_override` stripped, `operator_override` set only post-verify, approved prefix applied to BOTH registries); phase transitions forward-only single-step; audit trail covers target-touching sends (transport-labelled). Autonomy unchanged for ordinary in-scope testing. |
| 3 | evidence & validation | artifact existence + SHA-256 integrity verification at validation and re-verified at closure; explicit OBSERVED/HYPOTHESIS/POTENTIAL/CONFIRMED/INCONCLUSIVE vocabulary derived by the engine (caller-declared flags can never confirm alone); `raise_issue` requires a validated finding id resolved from the mission store; closure-gate shape fixes. |
| 4 | dashboard/terminal | Host-header pinning (kills rebinding), Origin/Sec-Fetch-Site + Content-Type checks on writes, token required for non-loopback access incl. the page itself, decided-approval write guard, reaper started + clean shutdown, CSP/X-Frame-Options. Local flow unchanged. |
| 5 | LLM data protection | `aobh/core/redact.py` (auth headers, cookies, tokens, passwords, PII — structure-preserving); applied to LLM-bound observation/action copies, session logs, daemon summaries, /tmp response files; originals in the engagement ledger untouched. |
| 6 | provider orchestration | `ProviderManager`: priority order, per-provider cooldown with exponential backoff, 429/quota/401/network classification, automatic fallback, usage + capability tracking, unified env resolution (ZAI_API_KEY works for both transports, `.env` loaded by the daemon), context-preserving switches. |
| 7 | orchestration | bridge-aware budget gate in sequences + direct-send counting at the send path (live-found, baseline §6.3), bounded orphan requeue, duplicate-execution guards, lead-exhaustion honesty (already partly present via DAG bounds). |
| 8 | store + vault | cross-process flock + mtime invalidation + fsync; AES-256-GCM v2 vault records with AAD binding, fail-closed, automatic v1→v2 migration. |
| 9 | registry/manifest | dynamic counts everywhere (manifest, server check, docs, README); regenerate `meta.groups`; consistency tests. |
| 10 | RAG | optional feature-hashing vector scorer behind `AOBH_RAG_EMBEDDINGS=hashing` (default stays lexical BM25), licensing note, reportability context. |
| 11 | CI + regression | GitHub Actions (pytest, lint, manifest check), full suite, `SECURITY_HARDENING_REPORT.md`, `ARCHITECTURE.md`, `PROVIDER_CONFIGURATION.md`, `AUTONOMY_AND_AUTHORIZATION.md`. |

## 5. Test coverage at baseline

136 pytest tests passing (dashboard, terminal, orchestrator, atap, waf+captcha,
tamper, freellmapi provider, tools, daemon, rev, vault-adjacent). Java has a
76-check wire self-test run by `extension/build.py` (requires JDK17; manual).
Gaps: no tests for approval authentication (none existed), evidence artifact
verification, provider failover, store concurrency, vault migration, CSRF/Host
checks — added by the stages above.

## 6. Live-target run (2026-12-07, mission M-20261207-CC00)

First live-target exercise of the full stack: autonomous daemon cycles against
`http://scanme.nmap.org` — the host nmap.org publishes explicitly for scanning
(https://nmap.org/scanme/, "Go ahead and ScanMe!"; HTTP/80 only from this
network, single host, no third-party traffic). Engagement
`engagement/scanme_live/` (scope document + ScopeRegistry + queued campaign,
bootstrap: `scripts/run_scanme_live.py`). Sandbox conditions: Burp bridge DOWN
(operator machine), so sends ran on the lab direct transport
(`ATAP_ALLOW_DIRECT=1`, every result flagged `transport=direct`), runner
`AOBH_CYCLE_RUNNER=zai`.

**What actually happened:** 4 agent cycles (~34 turns). The agent initialized
the mission with the real authorization reference, reconciled scope from the
LOCAL registry (fail-closed gate, scope file freshness enforced), sent ~10 real
GETs (`/`, `/robots.txt`, `/index.html`, `/about.html`, `/shared/js/nst.js` —
following links it parsed from live responses), fingerprinted the WAF
(verdict: normal), pulled a RAG briefing (similar-report patterns), registered
5 endpoints in the coverage matrix and advanced tasks T-001→T-005 with honest
PASS/failed outcomes. It tried to re-init an existing mission and was refused
(no clobber), tolerated one malformed turn (JSON without an action) without
dying, and rerouted around every bridge-only tool failure instead of halting.
No findings ledger entries yet — the hunt phase barely started before the
sandbox z-ai session quota ran out (retries visible in the cycle-4 log; the
campaign is requeued for resumption, ideally on the operator machine where the
FreeLLMAPI gateway and Burp bridge are live).

**Defects found live** (this is the point of the run — paper audit missed all of these):

1. **FIXED (`2bb6326`)** — direct-fallback responses returned `headers` as
   `[(k, v)]` tuples while every consumer expects the bridge's
   `[{"name", "value"}]` dicts; the first `waf_fingerprint` on a
   direct-transport response died (`AttributeError: 'tuple' object has no
   attribute 'get'`), failing task T-003. One response shape for both
   transports now; regression test pins `classify_response` on a direct
   response (`tests/test_lab_fallback.py`).
2. **FIXED (`c162074`)** — a failed cycle parked the campaign forever: `claim()`
   only auto-requeues dead leases and `daemon_queue` had no requeue action, so
   the only recovery was hand-editing `daemon.json`. Added
   `daemon_queue action=requeue` (fail-closed: only `failed`/`blocked` →
   `queued`, lease cleared, cycle count retained, `campaign_requeued` logged;
   the daemon still never auto-retries a failure).
3. **OPEN → Stage 7** — budget governor is blind to direct sends:
   `requests_sent` is fed only by bridge `/health` counters or an explicit
   agent-reported `budget_status(note_requests=…)`; nothing counts
   direct-transport traffic, so `max_requests` is unenforced whenever the
   bridge is down (`engagement/scanme_live/mission.json` shows
   `requests_sent: 0` after ~10 real sends). The planned bridge-aware budget
   gate must count direct sends at the send path.
4. **OPEN → Stage 8** — `daemon.json` keeps two copies of every campaign
   record (`queue[]` entry — authoritative, mutated by `tick()` — and a
   `campaigns{}` copy that is NEVER updated after add), so any
   campaigns-reader (dashboard) sees stale state forever (`queued/0` while the
   queue copy says `failed/4`). Store must keep one source of truth.
5. **FIXED in Stage 2 — the mission audit trail**
   (`run_log.jsonl`) recorded 19 rows, ALL bookkeeping (mission/task/coverage);
   the ~10 target-touching HTTP sends appeared nowhere in structured audit —
   only in the daemon session log. Stage 2 closes this: `send_http_request`
   (transport-labelled: bridge/direct) and `add_to_scope` (gate verdict)
   now leave `run_log.jsonl` rows from the dispatch path, both transports.

**Runner quota reality (operator constraint, not a defect):** z-ai chat
sessions cap around 25 turns; cycles ended mid-hunt on the turn budget instead
of a graceful `{"done": true}` (summary of last turns, cycle `ok=false`). The
requeue action covers this operationally; on the operator machine prefer the
FreeLLMAPI gateway (`AOBH_CYCLE_RUNNER=auto`) for longer cycles.

**Resumption:** campaign C-001 is queued with a requeue note;
`ATAP_ALLOW_DIRECT=1 AOBH_CYCLE_RUNNER=auto python -m aobh.daemon --loop
--engagement engagement/scanme_live` (operator machine), dashboard via
`make dashboard ENGAGEMENT=engagement/scanme_live DASH_PORT=8391`. Suite after
the two fixes: **196 pytest tests passing**.

## 7. Non-goals

- No human approval for ordinary recon/testing/analysis/evidence collection.
- No removal of the terminal, the approval write-back, or the daemon's
  gate-rerouting doctrine (gates reroute, never halt).
- No new heavyweight dependencies (cryptography is already required; RAG stays
  stdlib; HTTP stays stdlib).
- Burp Pro-only features (Collaborator/Organizer/Intruder) keep degrading to
  honest tool errors on Community.
