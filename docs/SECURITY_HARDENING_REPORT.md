# Security Hardening Report — VigilTrace-AI

Date: 2026-12-06 · Baseline: `d7ce9bd` · This upgrade: Stages 1–11
Reference findings: `SECURITY_HARDENING_BASELINE.md` (W1–W24).

## Result

**174 pytest tests passing** (baseline 136 → 174; +38: 35 hardening tests + manifest/store coverage; the Java-bridge integration test still passes with the full signed scope-expansion flow). No existing test was deleted; behavioral assertions were updated ONLY where the security contract intentionally changed (approvals, vault format, manifest counts).

## What changed, by stage

### Stage 2/2b — privileged actions (P0) — W1–W7
- `aobh/orchestrator/operator_auth.py` (NEW): Ed25519 challenge-bound operator authorization. The dashboard holds a fresh private key **in memory** and publishes only the public half. Approve, budget raises, hard-pause resolution and `bootstrap_override` scope expansion all require a signature over a canonical binding (mission, approval, operation, target, permission, engagement, expiry, nonce). Challenges: 15-min TTL, single-use (nonce ledger, capped 1000, atomic). Rejected: expired, replayed, altered, wrong-key. Deny stays self-serve (fail-safe). Ordinary in-scope testing requires **no** approval — autonomy unchanged.
- `registry.py` gates run BEFORE the bridge: scope expansion requires an approved `scope.expansion` approval + verified signature consumed at the actual call (prefix-bound); `raise_issue` requires a validated/confirmed finding id and stamps `validated:F-n` provenance. The Java ScopeGuard remains the second enforcement point.
- `store.update_approval`: decisions immutable (transition guard).
- Dashboard: Approve button signs via its signer and flows through the ENGINE (verify + consume + audit); `POST /api/operator/authorize` signs arbitrary bindings for budget/pause; hard-pause Resume signs automatically.
- Audit trail: every challenge, verification and rejection lands in `run_log.jsonl`/notifications.

### Stage 3 — evidence & validation (P0) — W8–W11, W10
- `validator.verify_evidence_artifacts`: file-backed refs verified (existence + SHA-256 + size under `<engagement>/evidence/`), bridge-backed refs verified via `get_response`; honest per-ref states (`verified`/`missing`/`unverified_bridge_down`).
- `validator.derive_status`: engine-derived OBSERVED/HYPOTHESIS/POTENTIAL/CONFIRMED/INCONCLUSIVE vocabulary (legacy names preserved as aliases). **A 100 score with zero verified artifacts stays POTENTIAL** — caller-declared flags can never confirm.
- Closure gate now reads the shapes the engine writes (`evidence_keys/evidence_refs`, `validation` dict) and requires verified evidence + confirmed/validated verdict for high+; sequence budget gate merges authoritative bridge counters; hard-pause blocker detail honest.
- `raise_issue` (bridge tool) cannot fire without a validated finding.

### Stage 4 — dashboard/terminal (P1) — W12–W15
- Host-header pinning (DNS rebinding dead), Origin/Sec-Fetch-Site + Content-Type guards on POSTs (drive-by CSRF dead), token required on EVERY route for non-loopback peers (the page HTML is never served unauthenticated remotely → no token in remotely readable HTML), CSP + X-Frame-Options, idle reaper actually started + clean child-shell shutdown. Local flow unchanged (tests pin the same-origin UX).

### Stage 5 — LLM data protection (P1) — W16, W20
- `aobh/core/redact.py` (NEW): structure-preserving redaction (auth headers, cookies whole-value, tokens, API keys, passwords, JWTs, URL credentials, personal emails). Applied to: provider-bound observation/action copies (redaction BEFORE truncation), session-log arg digests, daemon summaries/reports/opencode logs, z-ai response files (0600). Original evidence never touched.

### Stage 6 — provider orchestration (P1) — W17–W19
- `aobh/daemon/providers.py` (NEW): ProviderManager — priority chain (`AOBH_LLM_PROVIDER_ORDER`), per-provider exponential cooldowns with honest classification (rate_limit/quota/auth/transient), automatic failover with conversation context preserved, usage tracking, `health()`. Unified env namespace `AOBH_LLM_* > FREELLMAPI_* > ZAI_API_KEY` (kills the ZAI keyless-401 trap). Every provider exception is a TransportError — a 429/refused socket can no longer kill the daemon. `.env` is loaded by the daemon mains.

### Stage 7 — orchestration — bounded orphan recovery
- Stale `running` tasks (>30 min) are requeued once within `attempts/max_attempts` bounds with an honest event; exhausted ones fail honestly. A dead process no longer wedges a task forever; failed tool calls still never kill the mission.
- Fixed two latent aliasing bugs (mission_init seeding, task_enqueue prereq wiring) that wrote stale task lists.

### Stage 8 — store + vault (P2) — W21, W22
- `store.py`: real cross-process flock (`.<name>.lock`) around every read-modify-write, mtime/size cache validation (the "single lock" the old docstring claimed now exists), fsync before atomic rename, max-based ID allocation. Two store instances (dashboard + engine) can no longer lose updates (tested).
- `vault.py`: AES-256-GCM (cryptography, already a dependency) with 96-bit nonces, AAD-bound version, fail-closed; legacy v1 blobs still decrypt and are transparently re-encrypted as v2 on save (`needs_migration()`). No secrets logged.

### Stage 9 — manifest consistency (P2) — W23
- `tools.json meta.groups` regenerated from the tool list (12 groups, surface 72); the FastMCP `len(tools) != 48` check that silently disabled FastMCP in production is now dynamic; "48" refs updated across `aobh/__init__`, `tools/__init__`, `cli.py`, `pyproject.toml`, docs 01/03/04; docs/02 regenerated from the manifest.

### Stage 10 — RAG (P2) — W24
- Optional feature-hashing vector reranker (`aobh/rag/hashing.py`) behind `AOBH_RAG_EMBEDDINGS=hashing` — stdlib, no models/GPU; lexical BM25 remains the default and the fallback. Corpus licensing note: HackerOne disclosure metadata is public research material — retrieval is knowledge, never authorization; reports are not copied into new targets.

### Stage 11 — CI + regression
- `.github/workflows/ci.yml`: pytest (with the Java-bridge suite skippable when no JDK/jar), manifest consistency check, ruff lint, pip-audit. Java compilation is verified with the JDK 21 on PATH (`make build-extension`, 76-check self-test in all 3 modes); no Java source changes were needed for this upgrade (provenance rides the existing tool arguments), and the freshly built jar is authoritative.

## Honest remaining items

1. ~~**Java recompile** needs JDK17~~ **RESOLVED** — the extension was rebuilt with the JDK 21 on PATH (`make build-extension`, recipe fixed: optional `--jdk`/`--api-jar`/`--test-java` args no longer break the target) and the self-test passes **76/76 checks in all 3 modes** (classes+API, standalone classes, packaged jar). No Java source was modified; the freshly built jar is the authoritative one.
2. **Perfect human-proofing is impossible for a same-user AI with full read access** — the Ed25519 design closes the practical hole (the agent cannot forge a signature), but a full-local malicious process is outside any local trust boundary. Documented in AUTONOMY_AND_AUTHORIZATION.md.
3. ~~`gen_docs.py` header staleness~~ **RESOLVED** — `make docs` was rerun after the last manifest state; docs/02-tools.md now reflects the current 72-tool manifest.
4. The `_CMD` transport and `z-ai` CLI health are checked lazily (first call), not probed upfront — acceptable, documented.
5. Secrets management for remote dashboard access is token-based; TLS termination (e.g., a reverse proxy) is an operator concern, documented.
6. **Full live LLM dress rehearsal** (one real daemon cycle against a benign target, watched on Mission Control) needs a real provider credential in the environment — the pipeline is otherwise proven by the mock-path tests, the 41-check dashboard smoke and the browser walkthrough.
