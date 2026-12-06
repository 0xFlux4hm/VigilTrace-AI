"""anomalies.py — the anomaly engine (Layer 14).

Reads recorded probe observations and flags what the known classes do NOT
explain: timing cliffs, unexplained length deltas, status-shape breaks,
inconsistent reflection encoding. Each anomaly ships with a one-line
``hypothesis_hint`` — the feedstock of the hypothesis board. This engine
never claims a vulnerability; it claims *unexplained behavior*, which is a
different (and honest) thing.
"""
from __future__ import annotations

import statistics


def _median(values: list[float]) -> float:
    return statistics.median(values)


def scan(observations: list[dict]) -> dict:
    """Rank anomalies across probe observations.

    Each observation: {endpoint, param?, variant?, status, length?, latency_ms?,
    reflected_raw? (bool), signal? (tamper signal, if classified)}.
    Groups with < MIN_SAMPLES are skipped for the statistical checks (honest
    'not enough data' instead of a made-up z-score).
    """
    MIN_SAMPLES = 5
    out: list[dict] = []
    by_endpoint: dict[str, list[dict]] = {}
    for o in observations or []:
        ep = str(o.get("endpoint") or o.get("url") or "?")
        by_endpoint.setdefault(ep, []).append(o)

    for ep, obs in by_endpoint.items():
        lat = [float(o["latency_ms"]) for o in obs if isinstance(o.get("latency_ms"), (int, float))]
        lens = [float(o["length"]) for o in obs if isinstance(o.get("length"), (int, float))]

        if len(lat) >= MIN_SAMPLES:
            med_lat = _median(lat)
            for o in obs:
                l = o.get("latency_ms")
                if isinstance(l, (int, float)) and med_lat > 0:
                    # median-ratio, not a z-score: an outlier inflates its own
                    # baseline stdev, so z-scores self-dilute on small samples
                    if float(l) >= 3.0 * med_lat:
                        out.append({
                            "kind": "timing_cliff", "endpoint": ep,
                            "param": o.get("param", ""), "score": round(min(10.0, float(l) / med_lat), 2),
                            "evidence": f"latency {l:.0f}ms vs median {med_lat:.0f}ms "
                                        f"({float(l)/med_lat:.1f}x)",
                            "hypothesis_hint": "time-based side effect not explained by the S2 "
                                               "time-based ladder — propose a hypothesis for this param/variant"})

        if len(lens) >= MIN_SAMPLES:
            med = _median(lens)
            for o in obs:
                L = o.get("length")
                if isinstance(L, (int, float)) and med > 0:
                    ratio = float(L) / med
                    delta = abs(float(L) - med)
                    if ratio >= 1.5 and delta >= 1000:
                        out.append({
                            "kind": "unexplained_delta", "endpoint": ep,
                            "param": o.get("param", ""), "score": round(min(10.0, ratio * 3.0), 2),
                            "evidence": f"length {int(L)} vs median {int(med)} ({ratio:.1f}x)",
                            "hypothesis_hint": "response shape changed without a classified signal — "
                                               "diff attribution failed; propose a hypothesis"})

        statuses = [o.get("status") for o in obs if isinstance(o.get("status"), int)]
        if statuses:
            dominant = max(set(statuses), key=statuses.count)
            for o in obs:
                s = o.get("status")
                if isinstance(s, int) and dominant in (200, 401, 403) and s == 200 and dominant != 200:
                    out.append({
                        "kind": "status_shape_break", "endpoint": ep,
                        "param": o.get("param", ""), "score": 8.5,
                        "evidence": f"status {s} where endpoint mostly returns {dominant}",
                        "hypothesis_hint": "a tamper variant made an authenticated endpoint answer "
                                           "like a public one — auth-boundary hypothesis"})
                elif isinstance(s, int) and 500 <= s < 600:
                    out.append({
                        "kind": "server_error_spike", "endpoint": ep,
                        "param": o.get("param", ""), "score": 6.0,
                        "evidence": f"status {s} on variant {str(o.get('variant', ''))[:40]}",
                        "hypothesis_hint": "a payload reached an unhandled parser path — parser-confusion hypothesis"})

        # inconsistent reflection encoding: same endpoint+param, one probe
        # reflected the variant raw, another encoded it
        by_param: dict[str, list[bool]] = {}
        for o in obs:
            rr = o.get("reflected_raw")
            if isinstance(rr, bool) and o.get("param"):
                by_param.setdefault(str(o["param"]), []).append(rr)
        for param, flags in by_param.items():
            if True in flags and False in flags:
                out.append({
                    "kind": "reflection_encoding_inconsistency", "endpoint": ep,
                    "param": param, "score": 7.5,
                    "evidence": f"param {param} reflected raw in {flags.count(True)}/{len(flags)} probes, encoded otherwise",
                    "hypothesis_hint": "multiple decode/context passes disagree — double-decode or "
                                       "parser-confusion hypothesis"})

    out.sort(key=lambda a: -a["score"])
    return {"count": len(out), "anomalies": out[:50],
            "note": "anomalies are unexplained behavior, not findings — promote to "
                    "hypothesis_propose and let validator-passed evidence decide"}
