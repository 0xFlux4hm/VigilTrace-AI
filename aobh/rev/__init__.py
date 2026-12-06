"""aobh.rev — Layer 15: active reverse engineering of a selected target.

Reads what an in-scope target actually serves — JS bundles, source maps,
headers, error bodies — and turns it into a working model of how the
application is built: endpoints, parameters, client-side trust assumptions,
role gates, secret leakage, framework fingerprints. Everything target-facing
goes through the bridge (scope-gated, budgeted, annotated 'REV ...'); the
analysis itself is offline and deterministic. Findings still route through
``validate_finding`` — reverse engineering produces *candidates*, not claims.
"""
