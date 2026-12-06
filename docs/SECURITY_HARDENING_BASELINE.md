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
| 2 | privileged approvals + scope | Ed25519 challenge-bound operator authorization (TTL, single-use, binding to mission/operation/target/permission/engagement/expiry); self-approval cryptographically infeasible (agent holds only the public key); deny stays self-serve; budget-increase + hard-pause resolution + `bootstrap_override` scope expansion gated the same way; Python gate runs BEFORE the Java ScopeGuard; transition-guarded approvals; full audit trail. Autonomy unchanged for ordinary in-scope testing. |
| 3 | evidence & validation | artifact existence + SHA-256 integrity verification at validation and re-verified at closure; explicit OBSERVED/HYPOTHESIS/POTENTIAL/CONFIRMED/INCONCLUSIVE vocabulary derived by the engine (caller-declared flags can never confirm alone); `raise_issue` requires a validated finding id resolved from the mission store; closure-gate shape fixes. |
| 4 | dashboard/terminal | Host-header pinning (kills rebinding), Origin/Sec-Fetch-Site + Content-Type checks on writes, token required for non-loopback access incl. the page itself, decided-approval write guard, reaper started + clean shutdown, CSP/X-Frame-Options. Local flow unchanged. |
| 5 | LLM data protection | `aobh/core/redact.py` (auth headers, cookies, tokens, passwords, PII — structure-preserving); applied to LLM-bound observation/action copies, session logs, daemon summaries, /tmp response files; originals in the engagement ledger untouched. |
| 6 | provider orchestration | `ProviderManager`: priority order, per-provider cooldown with exponential backoff, 429/quota/401/network classification, automatic fallback, usage + capability tracking, unified env resolution (ZAI_API_KEY works for both transports, `.env` loaded by the daemon), context-preserving switches. |
| 7 | orchestration | bridge-aware budget gate in sequences, bounded orphan requeue, duplicate-execution guards, lead-exhaustion honesty (already partly present via DAG bounds). |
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

## 6. Non-goals

- No human approval for ordinary recon/testing/analysis/evidence collection.
- No removal of the terminal, the approval write-back, or the daemon's
  gate-rerouting doctrine (gates reroute, never halt).
- No new heavyweight dependencies (cryptography is already required; RAG stays
  stdlib; HTTP stays stdlib).
- Burp Pro-only features (Collaborator/Organizer/Intruder) keep degrading to
  honest tool errors on Community.
