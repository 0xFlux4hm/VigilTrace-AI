---
description: Layer 15 active reverse engineering — pull in-scope assets, mine JS, recover source maps, probe the API surface, build the app model
agent: orchestrator
---
Reverse engineer: $ARGUMENTS

1. Load `skills/rev_method.md` before the first REV call — it is the law for this layer.
2. Build the asset list from the proxy history first (`get_proxy_history` — sessions and bundles without sending anything), then `rev_asset_pull` for the target's JS bundles. Scope refusals are final; the `REV_ASSET_MAX` budget governs.
3. `rev_js_mine` — read every candidate as a lead: secret hits are report_only candidates, role gates route to canary server-side enforcement tests, mined endpoints cross-check against `coverage.json` before anything is probed.
4. `rev_sourcemap_fetch` where references exist, then re-mine the recovered sources — exposed maps are info-disclosure finding candidates themselves.
5. `rev_api_probe` the unregistered endpoints (REV_PROBE_MAX per host): method walk and error elicitation through the bridge only; a live verb or a leak is a candidate, never a claim.
6. Close with `rev_model(action="render")` + `gaps`: state the model, what is confirmed live, which candidates route to `validate_finding`, and which gaps the next cycle (or the daemon) should chase.
