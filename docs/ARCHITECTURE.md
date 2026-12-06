# Architecture — VigilTrace-AI

Deterministic engines + LLM judgment, file-backed state, Burp as the only target transport.

- **Execution model**: the LLM drives 72 registered MCP tools (`aobh/tools/registry.py` dispatch) in a `task_next → execute → task_update` loop. Sequences, budgets, coverage, tamper matrix and closure gates are engine-side state (`aobh/orchestrator/`), never model decisions. Every handler returns honest `{ok, error, hint}` envelopes; nothing raises to the LLM.
- **Persistence** (`store.py`): six JSON docs + three append-only JSONL logs in the engagement dir. Atomic writes (tmp + fsync + rename), cross-process flock, mtime-validated caches. A fresh session resumes from files alone.
- **Privilege boundaries** (`operator_auth.py`): Ed25519 challenge-bound operator signatures for approve / budget raise / hard-pause resolve / scope expansion; deny and everything in-scope stays autonomous.
- **Evidence law** (`validator.py`): findings move OBSERVED → HYPOTHESIS → POTENTIAL → CONFIRMED → INCONCLUSIVE only through engine derivation; CONFIRMED requires a verified artifact (existence + SHA-256, or a bridge-resolved exchange). `raise_issue` needs a validated finding.
- **Burp bridge** (`extension/`): loopback HTTP, bearer token on every route (constant-time digest), Host-literal pinning, Origin rejection, size caps, token-bucket rate limiter on sends, Montoya API (Community-compatible). Python registry gates run before it.
- **Dashboard** (`aobh/dashboard/`): loopback-first Mission Control; Host pinning, Origin/CSRF/content-type guards, token-gated remote access, CSP; terminal (xterm over WS) with session caps and a running idle reaper; Ed25519 signer in-process for operator approvals.
- **Headless daemon** (`aobh/daemon/`): opencode subprocess runner (default) or the built-in ReAct loop over ProviderManager (priority chain, cooldowns, failover, usage tracking). All provider-bound content passes `aobh/core/redact.py` (sanitized copies only; originals untouched).
- **ATAP/WAF/CAPTCHA/REV/RAG**: account vault (AES-256-GCM, versioned, v1-migrating), deterministic WAF ladder engine, sanctioned captcha triage, offline JS mining, BM25 RAG (+ optional hashing reranker).
