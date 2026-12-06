"""Veteran playbook tests — classification, prioritization ordering, lookup,
and the tool envelope. All offline, deterministic.
"""
from __future__ import annotations

from aobh.veteran import playbook
from aobh.veteran import tools as vt


def test_classify_feature_types():
    assert playbook.classify("https://x.example.com/checkout/cart") == "payment_checkout"
    assert playbook.classify("https://x.example.com/oauth/authorize") == "sso_oauth"
    assert playbook.classify("https://x.example.com/api/v2/graphql") == "graphql"
    assert playbook.classify("https://x.example.com/about") == ""


def test_prioritize_ranks_money_path_first():
    surface = [
        {"url": "https://x.example.com/about"},
        {"url": "https://x.example.com/checkout?price=100",
         "params": ["price", "user_id"], "authenticated": True},
        {"url": "https://x.example.com/blog/post"},
    ]
    ranked = playbook.prioritize(surface)
    assert ranked[0]["url"].endswith("/checkout?price=100")
    assert ranked[0]["rank"] == 1 and ranked[0]["reasons"]
    assert any("ID-like" in r for r in ranked[0]["reasons"])
    assert any("money path" in r for r in ranked[0]["reasons"])
    assert [r["rank"] for r in ranked] == [1, 2, 3]
    # deterministic tie-break: same score -> same order every run
    assert ranked == playbook.prioritize(surface)


def test_every_playbook_entry_is_wellformed():
    for ftype, spec in playbook.PLAYBOOK.items():
        assert spec["keywords"] and spec["first_probes"] and spec["watch_out"]
        for cid in spec["classes"]:
            assert matrix_lookup(cid), f"{ftype}: unknown class {cid}"


def matrix_lookup(cid):
    from aobh.novelty import matrix
    return matrix.get(cid)


def test_lookup_direct_and_fuzzy():
    entry = playbook.lookup("upload")
    assert entry and entry["feature"] == "file_upload" and entry["first_probes"]
    assert playbook.lookup("totally-unknown-feature") is None
    fuzzy = playbook.lookup("webhook receiver config")
    assert fuzzy and fuzzy["feature"] == "webhook_integration"


def test_tool_envelope():
    h = vt.register(None)
    r = h["veteran_prioritize"]({"surface": []})
    assert r["ok"] is False and r["error"] == "no_surface"
    r = h["veteran_prioritize"]({"surface": [{"url": "https://x.example.com/admin/users",
                                              "params": ["user_id"]}]})
    assert r["ok"] and r["data"]["top"][0]["feature"] == "admin_panel"
    r = h["playbook_lookup"]({"feature": "no-such-thing-zzz"})
    assert r["ok"] is False and "known:" in r["hint"]
