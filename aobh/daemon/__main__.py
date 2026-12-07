"""python -m aobh.daemon — the unattended cycle engine's entry point.

The Makefile's ``daemon`` target (and every operator runbook) invokes this
module form; without it the target fails with "No module named
aobh.daemon.__main__" before a single cycle runs. Found by the live dress
rehearsal (M-20261207-9EC2, local dummy target).
"""
from aobh.daemon.daemon import main

if __name__ == "__main__":
    raise SystemExit(main())
