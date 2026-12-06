"""Stratified development / held-out split by line-length and token-shape cluster."""
from __future__ import annotations

import random
import re
from collections import defaultdict

_DIGITS = re.compile(r"\d+")
_ALPHA = re.compile(r"[A-Za-z]+")


def token_shape(line: str, tokens: int = 6) -> str:
    """Coarse shape of the first tokens, e.g. '9-9-9T9:9:9Z a a[9]:'."""
    shape = _ALPHA.sub("a", _DIGITS.sub("9", line))
    return " ".join(shape.split()[:tokens])


def cluster_key(line: str) -> tuple[int, str]:
    return len(line) // 40, token_shape(line)


def stratified_split(lines: list[str], heldout_share: float = 0.2, seed: int = 0) -> tuple[list[int], list[int]]:
    """Return (dev_indices, heldout_indices), stratified per cluster and seeded."""
    clusters: dict[tuple[int, str], list[int]] = defaultdict(list)
    for i, line in enumerate(lines):
        clusters[cluster_key(line)].append(i)
    rng = random.Random(seed)
    dev, held = [], []
    carry = 0.0
    for key in sorted(clusters):
        idx = clusters[key][:]
        rng.shuffle(idx)
        exact = len(idx) * heldout_share + carry
        k = int(exact)
        carry = exact - k
        held.extend(idx[:k])
        dev.extend(idx[k:])
    return sorted(dev), sorted(held)


def stratified_sample(lines: list[str], k: int, seed: int = 0) -> list[int]:
    """Round-robin over shape clusters so rare shapes are represented."""
    clusters: dict[tuple[int, str], list[int]] = defaultdict(list)
    for i, line in enumerate(lines):
        clusters[cluster_key(line)].append(i)
    rng = random.Random(seed)
    queues = [rng.sample(v, len(v)) for _, v in sorted(clusters.items())]
    out: list[int] = []
    while len(out) < min(k, len(lines)):
        for q in queues:
            if q and len(out) < k:
                out.append(q.pop())
    return sorted(out)
