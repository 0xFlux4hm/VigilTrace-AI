"""aobh.daemon — Layer 13: unattended mission operations.

The operator selects a target once; the daemon owns the campaign queue from
there: budgeted headless agent cycles, stall watchdog, crash recovery, a
kill switch, fresh-authorization preflight and a morning report. It sends no
HTTP itself — every target-facing request still flows through the bridge
inside the sessions it launches.
"""
