"""Small statistics helpers: Wilson intervals, F1 and source-level bootstrap."""
from __future__ import annotations

import math
import random
from collections.abc import Mapping
from dataclasses import dataclass


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for k successes in n trials."""
    if n <= 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def __add__(self, other: Counts) -> Counts:
        return Counts(self.tp + other.tp, self.fp + other.fp, self.fn + other.fn)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        d = 2 * self.tp + self.fp + self.fn
        return 2 * self.tp / d if d else 0.0


def micro_f1(per_source: Mapping[str, Counts]) -> float:
    return sum(per_source.values(), Counts()).f1


def source_bootstrap_ci(per_source: Mapping[str, Counts], iterations: int = 2000,
                        seed: int = 7, alpha: float = 0.05) -> tuple[float, float]:
    """Cluster bootstrap: resample whole sources, because lines within a source are correlated."""
    keys = sorted(per_source)
    if not keys:
        return 0.0, 0.0
    rng = random.Random(seed)
    stats = sorted(
        sum((per_source[rng.choice(keys)] for _ in keys), Counts()).f1 for _ in range(iterations)
    )
    lo = stats[int(alpha / 2 * iterations)]
    hi = stats[min(iterations - 1, int((1 - alpha / 2) * iterations))]
    return lo, hi
