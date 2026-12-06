"""hashing.py — OPTIONAL lightweight vector scorer for the RAG corpus.

Off by default: enable with AOBH_RAG_EMBEDDINGS=hashing. Feature-hashing
(hash trick) n-gram vectors + cosine similarity — stdlib only, no model
downloads, no GPU, deterministic. The lexical BM25 retriever remains the
default and the fallback when this is off; retrieval = BM25 + this reranker
when enabled. Not a semantic embedding — treat as a cheap lexical-blur signal.
"""
from __future__ import annotations

import hashlib
import math
import os
import re

_DIM = 4096
_TOKEN = re.compile(r"[a-z0-9]{2,}")


def _buckets(text: str) -> dict[int, float]:
    vec: dict[int, float] = {}
    toks = _TOKEN.findall(text.lower())
    grams = toks + [f"{a}_{b}" for a, b in zip(toks, toks[1:])]
    for g in grams:
        h = int.from_bytes(hashlib.md5(g.encode()).digest()[:8], "big") % _DIM
        vec[h] = vec.get(h, 0.0) + 1.0
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {k: v / norm for k, v in vec.items()}


def hashing_enabled() -> bool:
    return (os.environ.get("AOBH_RAG_EMBEDDINGS", "") or "").strip().lower() == "hashing"


class HashingScorer:
    """Cosine similarity over hashed n-gram vectors. Deterministic; stdlib only."""

    def __init__(self, corpus_texts: list[str]):
        self._vecs = [_buckets(t) for t in corpus_texts]

    def scores(self, query: str) -> list[float]:
        qv = _buckets(query)
        out = []
        for dv in self._vecs:
            small, big = (qv, dv) if len(qv) < len(dv) else (dv, qv)
            out.append(sum(v * big.get(k, 0.0) for k, v in small.items()))
        return out
