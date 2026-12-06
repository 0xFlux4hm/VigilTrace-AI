---
description: Unattended operations (Layer 13) — queue, start, stop, status of the 24/7 hunting daemon
agent: orchestrator
---
Manage the unattended daemon for: $ARGUMENTS

1. Parse the directive: `add <target> [--scope <file>] [--ref <authorization_reference>] [--priority P0-P3] [--note <directive>]` · `start` (preflight, then launch) · `stop` · `status` · `remove <target>`. Default with no arguments: `status`.
2. `add`: `daemon_queue(action="add", ...)` — require a real scope file and a human-auditable authorization_reference; report the readiness verdict (freshness of the scope file) back to the operator. Refuse to add targets without them — placeholders are never scope.
3. `start`: `daemon_start(launch=false)` first and print the preflight readout (what will run, what will be refused and why); launch only on explicit operator confirmation.
4. `stop`: `daemon_stop`, then confirm the kill switch path and how to re-arm.
5. Always end with `daemon_status` (queue order, per-campaign state, today's spend) and the morning-report location (`reports/daemon/`).
