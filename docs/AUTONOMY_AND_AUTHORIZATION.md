# Autonomy & Authorization — VigilTrace-AI

VigilTrace is an autonomous hunter. Human authorization exists ONLY for genuine privilege boundaries; ordinary work never asks.

## Autonomous by default (no approval, ever)
Recon, proxy/site-map analysis, endpoint/parameter discovery, in-scope testing (send/modify/fuzz), IDOR/authz/business-logic/SSRF/XSS/SQLi investigation, chain following, response comparison, evidence collection, validation, retries, provider failover, queue management, dashboard/terminal operation, report drafting.

## Privilege boundaries (signature required)
1. **Scope expansion** (`add_to_scope` with `bootstrap_override`) — an approved `scope.expansion` approval + Ed25519 signature consumed at the call; prefix-bound, single-use. In-scope endpoint discovery needs nothing.
2. **Budget increases** — signature bound to the raised keys; lowering stays self-serve.
3. **Hard-pause resolution** (scope_drift / target_down) — signature; soft pauses stay self-serve.
4. **Finding approval** — `approve` requires a signature; `deny` stays self-serve (fail-safe).
5. External submission is human-only by policy (§ report flow).

## The protocol
The engine stamps a challenge (mission, approval, operation, target, permission, engagement, 15-min expiry, nonce) onto the approval record. The Mission Control dashboard holds a fresh Ed25519 private key **in memory** and publishes only the public half; the Approve button (or the Operator authorization panel) signs the binding. The engine verifies: binding match, unexpired, single-use nonce, valid signature — then commits and audits. The AI sees only public fields and cannot forge a signature.

Blocks are reroutes, never halts: request the authorization, continue other authorized tasks, stop never. Limits cannot self-extend; findings cannot self-confirm (verified artifacts required); approvals cannot be re-decided.

## Honest boundary
The signing key is in the dashboard process memory; the agent cannot read process memory or forge Ed25519. A full-local malicious process outside the agent remains a platform-level concern — the design closes the agent's hole, not an attacker-with-root hole.
