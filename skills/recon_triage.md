# Skill: Recon & Triage (mandatory at mission start and in Phases 1–2)

**When mandatory**: load at the beginning of EVERY mission (phase 0-bootstrap) and
whenever the mission is in Recon (1-recon) or Triage (2-triage). `sequence_next`
references this file in its next-step text; the closure gate treats unmapped
surface as recon debt.

**Goal**: deep, structured, and HONEST reconnaissance. The objective is not to find
vulnerabilities yet — it is to build a complete and accurate understanding of the
attack surface so later phases are effective.

## Core principles

1. **Proxy-history first** — when the bridge is up, `get_proxy_history` / `get_site_map`
   / `search_history` are the cheapest inventory that exists; mine them before sending
   anything. When the bridge is DOWN, the equivalent is `agent_transport_check` +
   your own browser/HTTP client + `agent_transport_log` (transport is optional; the
   law is not).
2. **Breadth then depth** — map the whole surface before deep-diving any endpoint.
3. **Honesty over optimism** — never pretend coverage that does not exist; record
   `n_a(justified)` with a reason instead of a silent gap.
4. **Authenticated and multi-tenant surfaces first** — they carry the highest impact.
5. **Feed the downstream engines** — triage output goes into `veteran_prioritize`
   (hit-list) and `anomaly_scan` / `hypothesis_propose` (novelty matrix).

## 1. Initial surface mapping

- Collect all in-scope domains, subdomains, base URLs from the authorization artifact;
  reconcile against the scope registry (`get_scope` — every gap is a scope question,
  never an assumption).
- Identify authentication mechanisms (login, SSO, magic link, API keys, OAuth flows).
- Detect multi-tenant / org / workspace switching capability (switch endpoints,
  tenant headers/claims, invitation flows).
- Map main application sections (user, admin, API, billing, file handling).

## 2. Technology & fingerprinting

- Identify frameworks, languages, servers, CDNs, WAFs (`waf_fingerprint` W-1).
- Detect API styles (REST, GraphQL, gRPC, websocket endpoints).
- Note interesting headers, cookies, and security controls (CSP, cookie flags,
  CORS reflections, cache headers).

## 3. Endpoint & parameter discovery

Crawl and collect endpoints from (in priority order):

- Proxy history / site map (bridge) — or agent-browser crawl (logged) when bridge is down
- JavaScript files and source maps (`rev_asset_pull` → `rev_js_mine` / `rev_sourcemap_fetch`)
- robots.txt, sitemap.xml, API docs / OpenAPI / GraphQL introspection
- Response surfaces: redirect chains, 404 fingerprints, OPTIONS/Allow headers

Extract parameters (query, body, headers, path). Flag ID-like, tenant-related, and
role-related parameters — they seed the tamper matrix (`tamper_matrix_build`).

## 4. Authenticated recon (critical)

- Create and use canary accounts via ATAP (`atap_policy_check` first; ≥2 contexts
  for any differential claim — the closure gate checks this).
- Map differences between unauthenticated, normal user, and higher-privileged roles.
- Document org/workspace switching behavior (who can join what, with which token).
- Capture tokens, cookies, and session patterns from different contexts
  (`secrets: report_only` — never print session material in findings).

## 5. Prioritization (triage)

Score and rank surfaces using: impact potential (auth, multi-tenant, payments,
admin, file handling), likelihood (ID-like parameters, complex state, new
functionality), effort. Register every endpoint in the coverage matrix
(`coverage_update`), enqueue triage tasks, and feed the ranked list into
`veteran_prioritize`. Triage debt MUST reach 0 before progress claims
(`sequence_next` enforces this).

## Output requirements (before leaving Recon)

- Clear inventory of domains, endpoints, and parameters (coverage matrix populated)
- Authentication & multi-tenant model summary (multi-tenant status EXPLICITLY determined)
- Technology stack notes
- Prioritized hit-list (top surfaces to test first — veteran_prioritize output)
- List of interesting anomalies or unusual behaviors (→ hypothesis board)
- Explicit statement of what was NOT covered (`n_a(justified)` entries, never silence)

## Transition criteria (all must hold)

- `sequence_next` allows progression (no blockers, recon debt 0, coverage registered)
- A usable prioritized surface list exists
- Multi-tenant status is clearly determined (yes / no / n_a(justified))
- Major authentication flows are understood (or marked n_a(justified))

## Rules

- Do not start active exploitation while still in pure Recon — fingerprinting and
  low-volume inventory requests are recon; payloads are not.
- Mark incomplete areas honestly (`n_a(justified)` when appropriate).
- Prefer quality of mapping over speed.
- Always use canary accounts for authenticated recon.
- Never assume a surface is uninteresting without checking.
- Transport note: the bridge is the preferred evidence channel (proxy-recorded,
  annotated), but it is OPTIONAL — when it is down, use agent-owned tools under
  `agent_transport_check`/`agent_transport_log`. Scope and budget law are identical
  on every path.
