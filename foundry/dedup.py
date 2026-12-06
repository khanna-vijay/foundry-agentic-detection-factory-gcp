"""Near-duplicate detection check (design Sections 9.4 Q5 and 10.6).

Rule: description distance <= threshold AND a shared technique AND CIM-field Jaccard
>= 0.5. Offline, TF-IDF cosine stands in for the 768-d embedding, so the distance
threshold is tuned on a separate tuning set and then frozen before evaluation.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from .config import DEDUP_FIELD_JACCARD

_WORD = re.compile(r"[a-z0-9]+")
_STOP = {"a", "an", "the", "of", "to", "on", "or", "and", "in", "is", "by", "for", "from", "which", "that",
         "this", "its", "it", "with", "was", "as", "be", "can", "are"}


@dataclass(frozen=True)
class DetDoc:
    detection_id: str
    description: str
    technique: str | None
    fields: frozenset[str]


@dataclass(frozen=True)
class Pair:
    a: DetDoc
    b: DetDoc
    is_duplicate: bool


def tokens(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOP]


class TfidfIndex:
    def __init__(self, corpus: Iterable[str]):
        docs = [set(tokens(t)) for t in corpus]
        n = max(1, len(docs))
        df = Counter(w for d in docs for w in d)
        self.idf = {w: math.log((1 + n) / (1 + c)) + 1 for w, c in df.items()}

    def vector(self, text: str) -> dict[str, float]:
        tf = Counter(tokens(text))
        vec = {w: c * self.idf.get(w, 1.0) for w, c in tf.items()}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return {w: v / norm for w, v in vec.items()}

    def distance(self, a: str, b: str) -> float:
        va, vb = self.vector(a), self.vector(b)
        return 1.0 - sum(v * vb.get(w, 0.0) for w, v in va.items())


def jaccard(a: frozenset[str] | set[str], b: frozenset[str] | set[str]) -> float:
    return len(a & b) / len(a | b) if a | b else 0.0


def is_duplicate(index: TfidfIndex, a: DetDoc, b: DetDoc, threshold: float) -> tuple[bool, float, float]:
    dist = index.distance(a.description, b.description)
    jac = jaccard(a.fields, b.fields)
    flagged = dist <= threshold and a.technique is not None and a.technique == b.technique \
        and jac >= DEDUP_FIELD_JACCARD
    return flagged, dist, jac


def _confusion(index: TfidfIndex, pairs: list[Pair], threshold: float) -> tuple[int, int, int]:
    tp = fp = fn = 0
    for p in pairs:
        flagged = is_duplicate(index, p.a, p.b, threshold)[0]
        tp += flagged and p.is_duplicate
        fp += flagged and not p.is_duplicate
        fn += (not flagged) and p.is_duplicate
    return tp, fp, fn


def tune_threshold(pairs: list[Pair]) -> float:
    """Best-F1 distance threshold on the tuning set; the middle of the best-F1 plateau for margin."""
    index = TfidfIndex(d for p in pairs for d in (p.a.description, p.b.description))
    candidates = sorted({round(index.distance(p.a.description, p.b.description), 4) for p in pairs})
    scored = []
    for thr in candidates:
        tp, fp, fn = _confusion(index, pairs, thr)
        scored.append((2 * tp / (2 * tp + fp + fn) if tp else 0.0, thr))
    best = max(f for f, _ in scored)
    plateau = [t for f, t in scored if f == best]
    return round((min(plateau) + max(plateau)) / 2, 4)


def evaluate(pairs: list[Pair], threshold: float) -> dict[str, float]:
    index = TfidfIndex(d for p in pairs for d in (p.a.description, p.b.description))
    tp, fp, fn = _confusion(index, pairs, threshold)
    return {"recall": tp / (tp + fn) if tp + fn else 0.0, "precision": tp / (tp + fp) if tp + fp else 0.0,
            "false_flags": fp, "flagged": tp + fp}
