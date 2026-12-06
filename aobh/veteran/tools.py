"""tools.py — the two veteran handlers (aobh.veteran.tools.register).

``veteran_prioritize`` takes a surface inventory (a list of {url, params?,
authenticated?, hints?}) — the shape recon already records — and returns the
ranked hit-list. ``playbook_lookup`` answers "what does a veteran expect on
this feature type" with classes, first probes and watch-outs.
"""
from __future__ import annotations

from typing import Callable

from aobh.veteran import playbook


def _config_dir(engagement_dir: str | None) -> str:
    if engagement_dir:
        return engagement_dir
    from aobh.core.config import get_config
    return str(get_config().engagement_dir)


def register(engagement_dir: str | None) -> dict[str, Callable]:
    """Build the 2-veteran-tool handler map (engagement_dir unused; the
    playbook is stateless judgment — kept for register-contract symmetry)."""

    def veteran_prioritize(args: dict) -> dict:
        surface = args.get("surface")
        if not isinstance(surface, list) or not surface:
            return {"ok": False, "error": "no_surface",
                    "hint": "pass surface: [{url, params?, authenticated?, hints?}] — "
                            "export from recon/coverage first; prioritize reads no HTTP"}
        ranked = playbook.prioritize(surface)
        return {"ok": True, "data": {"count": len(ranked), "top": ranked[:50],
                                     "how": "rank 1-3 are the cycle's opening budget; "
                                            "enqueue as pinned tasks before broad probes"}}

    def playbook_lookup(args: dict) -> dict:
        entry = playbook.lookup(args.get("feature", ""))
        if not entry:
            return {"ok": False, "error": "no_match",
                    "hint": f"no playbook entry matches {args.get('feature', '')!r}; "
                            f"known: {', '.join(sorted(playbook.PLAYBOOK))}"}
        return {"ok": True, "data": entry}

    return {"veteran_prioritize": veteran_prioritize, "playbook_lookup": playbook_lookup}
