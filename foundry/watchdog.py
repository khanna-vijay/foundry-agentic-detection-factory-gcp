"""Drift watchdog (design Section 8.6): re-parse fresh samples, compare with the baseline,
and list the approved detections affected by each disappearing raw field."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import config
from .lineage import ContentGraph, ImpactRow
from .sandbox.spec_runner import SpecRunner


@dataclass
class ParseStats:
    coverage: float
    presence: dict[str, float]


@dataclass
class DriftEvent:
    source_id: str
    parser_id: str
    coverage_before: float
    coverage_after: float
    dropped_fields: dict[str, tuple[float, float]]
    impacted: list[ImpactRow] = field(default_factory=list)

    @property
    def techniques(self) -> list[str]:
        return sorted({r.technique_id for r in self.impacted})


def parse_stats(spec: dict[str, Any], lines: list[str]) -> ParseStats:
    runner = SpecRunner(spec)
    parsed = [runner.parse(x) for x in lines]
    n = max(1, len(parsed))
    raws = {m["raw"] for m in spec["cim_map"]}
    presence = {r: sum(r in p.fields for p in parsed) / n for r in raws}
    return ParseStats(sum(p.matched for p in parsed) / n, presence)


def check_drift(graph: ContentGraph, source_id: str, baseline: ParseStats, fresh_lines: list[str]
                ) -> DriftEvent | None:
    """Drift: coverage drop >= 5 points, or a mapped raw field losing >= 50% of its presence."""
    p = graph.active_parser(source_id)
    if p is None:
        return None
    spec = graph.props(p)["spec"]
    now = parse_stats(spec, fresh_lines)
    falling = {raw: (before, now.presence.get(raw, 0.0)) for raw, before in baseline.presence.items()
               if before > 0}
    collapsed = any((b - a) / b >= config.DRIFT_PRESENCE_RELATIVE_DROP for b, a in falling.values())
    if baseline.coverage - now.coverage < config.DRIFT_COVERAGE_DROP and not collapsed:
        return None
    # Once drift is declared, every mapped field that lost presence is a suspect for impact analysis.
    dropped = {raw: (b, a) for raw, (b, a) in falling.items()
               if b - a >= config.DRIFT_COVERAGE_DROP or (b - a) / b >= config.DRIFT_PRESENCE_RELATIVE_DROP}
    impacted = sorted({row for raw in dropped for row in graph.q1_impact(source_id, raw)},
                      key=lambda r: (r.technique_id, r.detection_id))
    return DriftEvent(source_id, p[1], baseline.coverage, now.coverage, dropped, impacted)
