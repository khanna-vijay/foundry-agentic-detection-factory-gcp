"""E1 field extraction: field-level micro F1 against labels, with a source-level bootstrap CI."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from ..datagen.sources import Line
from ..sandbox.sigma_eval import norm
from ..sandbox.spec_runner import SpecRunner
from ..stats import Counts, micro_f1, source_bootstrap_ci

Extractor = Callable[[str], dict[str, Any]]


def spec_extractor(spec: dict[str, Any]) -> Extractor:
    runner = SpecRunner(spec)
    return lambda line: runner.parse(line).fields


def field_counts(extract: Extractor, lines: list[Line]) -> Counts:
    c = Counts()
    for ln in lines:
        got = {k: norm(v) for k, v in extract(ln.text).items()}
        want = {k: norm(v) for k, v in ln.labels.items()}
        hit = sum(1 for k, v in got.items() if want.get(k) == v)
        c = c + Counts(hit, len(got) - hit, len(want) - hit)
    return c


def evaluate(per_source: Mapping[str, Counts]) -> dict[str, Any]:
    lo, hi = source_bootstrap_ci(per_source)
    return {"micro_f1": micro_f1(per_source), "ci95": (lo, hi),
            "per_source": {k: round(v.f1, 4) for k, v in sorted(per_source.items())}}
