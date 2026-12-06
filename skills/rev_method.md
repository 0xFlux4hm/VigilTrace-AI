# REV method (Layer 15) — active reverse engineering, lawfully

Reverse engineering a target means reading what it actually serves — JS
bundles, source maps, headers, error bodies — and building a model of how
the application was built. It is the difference between testing *requests*
and testing *an application*. Layer 15 makes that mechanical:

**The loop.** `rev_asset_pull` (in-scope JS/CSS, content-addressed, cap
`REV_ASSET_MAX`) → `rev_js_mine` (endpoints, params, masked secret
candidates, client role gates, source-map refs, GraphQL usage, internal
hosts → folded into the app model) → `rev_sourcemap_fetch` (recover
`sourcesContent`, re-mine the recovered sources) → `rev_api_probe`
(budgeted battery: OPTIONS discovery, method walk, malformed-body error
elicitation, bogus-param diff) → `rev_model` (render / gaps).

**The law.**

1. **Scope.** Every REV send goes through the bridge — scope-gated, rate
   limited, annotated `REV ...`. A scope refusal is final; the asset stays
   out. `REV_ASSET_MAX` (100) and `REV_PROBE_MAX` (40/host) are hard caps;
   an exhausted budget blocks REV probing like every other budget.
2. **Secrets are report-only.** A key in a JS bundle is an exposure finding
   candidate. Never use it, never exfiltrate it, never brute-force it.
3. **Client gates are not authorization.** `if (role === 'admin')` in a
   bundle says where the server *should* enforce — test server-side
   enforcement through a canary account, then `tamper:authz`. A 200 from an
   unexpected verb is a lead, not a finding.
4. **Source maps are both.** An exposed `.map` is an info-disclosure finding
   candidate AND testing material — recover it, re-mine it, report it.
5. **Everything routes through validation.** REV produces candidates with
   evidence refs; `validate_finding` applies the usual bar. A "0-day found
   by reverse engineering" that skipped the validator does not exist here.

**What REV is not.** It is not binary/mobile decompilation, it is not
credential brute-forcing, and it never mirrors the target (read the public
surface, don't scrape it). The model it builds — `rev_model.json` — feeds
triage, the veteran prioritizer and the daemon's cycle prompts; its
`gaps()` output is exactly what an unattended session should chase next.
