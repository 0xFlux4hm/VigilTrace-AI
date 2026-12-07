# Autonomy & Authorization — VigilTrace-AI

VigilTrace is an autonomous hunter. Human authorization exists ONLY for genuine privilege boundaries; ordinary work never asks.

## Autonomous by default (no approval, ever)
Recon, proxy/site-map analysis, endpoint/parameter discovery, in-scope testing (send/modify/fuzz), IDOR/authz/business-logic/SSRF/XSS/SQLi investigation, chain following, response comparison, evidence collection, validation, retries, provider failover, queue management, dashboard/terminal operation, report drafting.

## Privilege boundaries (signature required)
1. **Scope expansion** (`add_to_scope` widening the authorized set) — an approved `scope.expansion` approval + Ed25519 signature consumed at the call; prefix-bound, single-use. The agent-facing tool has NO widening switch: `bootstrap_override` in agent arguments is ignored (stripped by the privilege gate), and the only widening flag (`operator_override`) is set exclusively by the gate after signature verification — then the approved prefix reaches BOTH registries (the local `scope.json` for lab/direct sends and the Java extension's registry for bridge sends). In-scope endpoint discovery and sub-prefix registration need nothing.
2. **Budget increases** — signature bound to the raised keys; lowering stays self-serve.
3. **Hard-pause resolution** (scope_drift / target_down) — signature; soft pauses stay self-serve.
4. **Finding approval** — `approve` requires a signature; `deny` stays self-serve (fail-safe).
5. External submission is human-only by policy (§ report flow).

## Phase integrity (deterministic, not signature-gated)
Phases advance one step at a time and never move backward (`mission_control action=phase`): skipping ahead would dodge the sequence gates of the phase in between, and re-running an earlier phase re-opens closed work. The sequence machinery auto-advances when a phase is legitimately done; a fresh mission is the way to re-run an early phase.

## Audit completeness
Every mission tool call lands in `run_log.jsonl` — and since Stage 2 that includes the target-touching calls: every `send_http_request` (with transport label: `bridge` or `direct`) and every `add_to_scope` (with gate verdict) is recorded, so the report can show exactly which requests touched the target, through which transport, and when. The live run (M-20261207-CC00) found the audit trail blind to real traffic; Stage 2 closed that.

## The protocol
The engine stamps a challenge (mission, approval, operation, target, permission, engagement, 15-min expiry, nonce) onto the approval record. The Mission Control dashboard holds a fresh Ed25519 private key **in memory** and publishes only the public half; the Approve button (or the Operator authorization panel) signs the binding. The engine verifies: binding match, unexpired, single-use nonce, valid signature — then commits and audits. The AI sees only public fields and cannot forge a signature.

Blocks are reroutes, never halts: request the authorization, continue other authorized tasks, stop never. Limits cannot self-extend; findings cannot self-confirm (verified artifacts required); approvals cannot be re-decided.

## Honest boundary
The signing key is in the dashboard process memory; the agent cannot read process memory or forge Ed25519. A full-local malicious process outside the agent remains a platform-level concern — the design closes the agent's hole, not an attacker-with-root hole.
