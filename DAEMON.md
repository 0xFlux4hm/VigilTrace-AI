# DAEMON.md — Layer 13: select a target, walk away

The unattended loop. You select a target once; the daemon owns the night:
it claims the highest-priority queued target, runs budgeted headless OpenCode
cycles against the engagement state, watches for stalls, recovers crashed
leases, and leaves a morning report in `reports/daemon/`.

**AUTHORIZED SECURITY TESTING ONLY** — the daemon refuses to start a campaign
without a real, recent scope file and an authorization reference, and it
never grants itself approvals.

## Quickstart

```bash
# 1. select the target (once)
#    in OpenCode:  /daemon add https://program.example target.example.com \
#                    --scope examples/scope.example.md --ref TICKET-123 --priority P0
#    or via tools: daemon_queue(action="add", target=..., authorization_reference=...,
#                              scope_file="scope.md", priority="P0")
daemon_start                     # dry-run preflight readout first (launch=false)

# 2. walk away
make daemon                      # foreground for testing
# or detach: daemon_start (launch=true)  →  python3 -m aobh.daemon --loop

# 3. come back
daemon_status                    # queue, cycles, spend, kill-switch state
reports/daemon/*.md              # the morning report
```

Stop: `daemon_stop` (writes the `DAEMON_STOP` kill switch + SIGTERM) — checked
before every cycle, so it wins over everything. Re-arm by deleting the file.

## What one cycle does

1. **Kill switch / budgets** — refuses if `DAEMON_STOP` exists, the daily
   cycle budget is spent, or quiet hours apply.
2. **Crash recovery** — a `running` campaign with a dead or stale lease is
   requeued, never trusted.
3. **Preflight (unattended = stricter)** — the campaign is *blocked*, not
   attempted, when its `scope_file` is missing or older than
   `max_scope_age_days` (default 7) or its `authorization_reference` is empty.
4. **Composition** — the cycle prompt is built from `veteran_prioritize` top
   ranks, `class_matrix_status` gaps (45 classes: mechanical first) and open
   `hypothesis_board` items — plus the operator's note from the queue entry.
5. **Run** — one headless `opencode run` session (resumes from the engagement
   state files, orchestrator law §7), hard wall-clock cap `cycle_minutes_max`
   (default 45); overrun ⇒ watchdog terminate ⇒ campaign `failed`, queue
   continues with the next target.
6. **Report** — `reports/daemon/<date>-<target>.md` (cycles, findings delta,
   spend) + optional webhook POST (`DAEMON_WEBHOOK_URL`; failure logged, never
   fatal).

## Laws the daemon enforces itself

- **Fresh authorization or nothing runs** — a human-checkable scope file
  within `max_scope_age_days`, non-empty `authorization_reference`.
- **The daemon sends no HTTP** — all target traffic still flows through the
  Burp bridge inside the sessions, under the scope gate, the limiter and the
  audit notes.
- **No approvals overnight** — the cycle prompt says so explicitly; Tier-3
  gates reroute inside the session instead of stalling.
- **Budget caps are hard** — cycles/day and minutes/cycle, enforced before
  and during each run.
- **State is durable** — `daemon.json` + append-only `daemon_log.jsonl`; a
  killed daemon resumes from files alone.

## Config

Defaults live in code (`aobh/daemon/daemon.py:DEFAULTS`) and can be
overridden in `daemon.json` → `"config"`: `max_cycles_per_day` (8),
`cycle_minutes_max` (45), `max_scope_age_days` (7), `quiet_hours` (`""`, e.g.
`"02:00-05:00"`). A seed queue shape is in `examples/daemon.example.json`.

## Running it for real (VPS / systemd)

The daemon is a plain process — any always-on box works:

```ini
# ~/.config/systemd/user/vigil-daemon.service
[Unit]
Description=VigilTrace-AI unattended hunting loop
After=network-online.target

[Service]
WorkingDirectory=/opt/vigiltrace-ai
Environment=ATAP_ENGAGEMENT_DIR=/opt/vigiltrace-ai/.engagement
EnvironmentFile=/opt/vigiltrace-ai/.env
ExecStart=/usr/bin/python3 -m aobh.daemon --loop
Restart=on-failure
RestartSec=30

[Install]
WantedBy=default.target
```

Burp + the AI Agent Bridge extension must be reachable from that box (or run
the daemon where Burp runs — the bridge is loopback by default). The daemon
itself stays up across restarts; sessions come and go.

## The honest 0-day line

Layer 14 is the mechanism for unknown bugs, and it is deliberately not a
0-day promise: `anomaly_scan` flags *unexplained behavior* (timing cliffs,
unexplained deltas, status-shape breaks, inconsistent reflection encoding),
`hypothesis_propose` turns a flag into a falsifiable plan, the plan runs
through the Layer 12 loop, and `hypothesis_resolve` can only confirm with
evidence refs — then `validate_finding` applies the usual bar. A "confirmed
novel bug" that skipped this chain is not produced by this repo. The
45-class matrix keeps the known classes from being silently skipped while
the hunt for the unknown is running.
