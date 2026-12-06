---
description: Novelty engine (Layer 14) — class-matrix accounting, anomaly scan, the evidence-gated hypothesis loop
agent: orchestrator
---
Run the novelty loop for: $ARGUMENTS

1. `class_matrix_status` — print the accounting (mechanical / heuristic / hypothesis_only, tested vs n_a(justified) vs untested) for the current asset or the whole engagement. Untested rows are debts; propose closing the mechanical ones first.
2. `anomaly_scan` — scan recorded observations (tamper.json probes, or explicit observations from this session's res_diff records). Read every flagged item as *unexplained behavior*, never as a finding.
3. For each anomaly worth chasing: `hypothesis_propose` with a real rationale and a falsifiable probe plan (baseline → one variable per probe → res_diff → repeat-once confirm), then `hypothesis_next` and execute the plan through the Layer 12 loop.
4. `hypothesis_resolve` with evidence refs only; a `confirmed` hypothesis routes to `validate_finding` — never straight to a claim.
5. Close with the updated matrix accounting and the honest state: what is explained, what is still open, what needs the operator.
