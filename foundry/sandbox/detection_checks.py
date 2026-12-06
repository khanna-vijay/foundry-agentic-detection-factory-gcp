"""Detection gates (design Section 10.3): validity, field availability, positives and
near-misses derived from the rule by code, benign alert rate, parity and mutation score."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .. import config
from ..datagen.sources import Line, Split
from ..feedback import Example
from ..stats import wilson
from .event_gen import EventGenerator
from .gates import GateReport, GateResult, hard, skipped, soft
from .mutate import sigma_mutants
from .sigma_eval import SigmaError, SigmaRule, parse_rule
from .spec_runner import SpecRunner, to_cim

TargetEvaluator = Callable[[SigmaRule, list[dict[str, Any]]], list[bool]]


@dataclass
class ParsedSplit:
    """CIM events for one split, kept with their source lines."""

    lines: list[Line]
    events: list[dict[str, Any]]
    total: int = 0                  # lines offered, including unparsed ones


def parse_split(spec: dict[str, Any], lines: list[Line]) -> ParsedSplit:
    runner = SpecRunner(spec)
    kept, events = [], []
    for ln in lines:
        p = runner.parse(ln.text)
        if p.matched:
            kept.append(ln)
            events.append(to_cim(p.fields, spec["cim_map"]))
    return ParsedSplit(kept, events, len(lines))


@dataclass
class DetectionEvidence:
    rule: SigmaRule | None = None
    positives: list[dict[str, Any]] = field(default_factory=list)
    near_misses: list[dict[str, Any]] = field(default_factory=list)
    examples: list[Example] = field(default_factory=list)     # benign feedback split only
    alerts: int = 0
    benign_lines: int = 0
    mutants: dict[str, str] = field(default_factory=dict)


def _outputs(rule: SigmaRule, events: list[dict[str, Any]]) -> list[bool]:
    return [rule.matches(e) for e in events]


def detection_mutation_score(rule: SigmaRule, positives: list[dict[str, Any]], near: list[dict[str, Any]],
                             benign: list[dict[str, Any]]) -> tuple[float, dict[str, str]]:
    tests = positives + near
    expected = [True] * len(positives) + [False] * len(near)
    ref_benign = _outputs(rule, benign)
    killed = live = 0
    verdicts: dict[str, str] = {}
    for label, m in sigma_mutants(rule):
        got = _outputs(m, tests)
        if got == expected and _outputs(m, benign) == ref_benign:
            verdicts[label] = "equivalent"
        elif got != expected:
            killed += 1
            verdicts[label] = "killed"
        else:
            live += 1
            verdicts[label] = "survived"
    total = killed + live
    return (killed / total if total else 1.0), verdicts


def run_detection_gates(sigma: str | dict[str, Any], source_id: str, spec: dict[str, Any],
                        dev: ParsedSplit, heldout: ParsedSplit, benign_gate: ParsedSplit,
                        benign_feedback: ParsedSplit, volume_per_day: int,
                        target_eval: TargetEvaluator | None = None) -> tuple[GateReport, DetectionEvidence]:
    try:
        rule = parse_rule(sigma)
        if rule.product != source_id:
            raise SigmaError(f"logsource.product must be {source_id}")
    except (SigmaError, ValueError) as exc:
        names = ("field_availability", "positives_fire", "near_misses_silent", "benign_alert_rate",
                 "parity", "mutation_score")
        gates = [hard("sigma_valid", False, 1, "must pass", str(exc)[:200]), *(skipped(n, "invalid") for n in names)]
        return GateReport("detection", "?", gates), DetectionEvidence()

    cim_fields = {m["cim"] for m in spec["cim_map"]}
    n_held = max(1, len(heldout.events))
    availability = {f: sum(e.get(f) is not None for e in heldout.events) / n_held for f in rule.fields()}
    unavailable = sorted(f for f in rule.fields()
                         if f not in cim_fields or availability[f] < config.DETECTION_FIELD_AVAILABILITY)

    gen = EventGenerator(rule, dev.events[:200])
    positives, near = gen.positives(), gen.near_misses()
    pos_fired = sum(rule.matches(e) for e in positives)
    near_fired = sum(rule.matches(e) for e in near)

    alerts = sum(rule.matches(e) for e in benign_gate.events)
    n_benign = benign_gate.total
    rate = alerts / n_benign if n_benign else 1.0
    upper = wilson(alerts, n_benign)[1]
    benign_all = benign_gate.events + benign_feedback.events
    mscore, verdicts = detection_mutation_score(rule, positives, near, benign_all)

    gates: list[GateResult] = [
        hard("sigma_valid", True, 0, "must pass"),
        hard("field_availability", not unavailable, len(unavailable), "all fields >= 50% non-null",
             ", ".join(unavailable)),
        hard("positives_fire", bool(positives) and pos_fired == len(positives), f"{pos_fired}/{len(positives)}",
             "100%"),
        hard("near_misses_silent", near_fired == 0, f"{near_fired}/{len(near)}", "0 fire"),
        soft("benign_alert_rate", rate, config.DETECTION_BENIGN_RATE,
             f"{alerts}/{n_benign}, wilson95 upper {upper:.4f}, ~{rate * volume_per_day:,.0f} alerts/day"),
    ]
    if target_eval is None:
        gates.append(skipped("parity", "target-format evaluator not configured (Waypoint replay engine)"))
    else:
        events = positives + near + benign_gate.events
        sig, tgt = _outputs(rule, events), target_eval(rule, events)
        tp = sum(a and b for a, b in zip(sig, tgt, strict=True))
        denom = sum(sig) + sum(tgt)
        f1 = 2 * tp / denom if denom else 1.0
        gates.append(hard("parity", f1 >= config.DETECTION_PARITY_F1, f1, f">= {config.DETECTION_PARITY_F1}"))
    gates.append(soft("mutation_score", mscore, config.DETECTION_MUTATION))

    examples = [Example(ln.text, Split.BENIGN_FEEDBACK, "benign hit", ev)
                for ln, ev in zip(benign_feedback.lines, benign_feedback.events, strict=True) if rule.matches(ev)]
    metrics = {"benign_alerts": alerts, "benign_lines": n_benign, "benign_rate": rate,
               "benign_rate_wilson_upper": upper, "projected_alerts_per_day": rate * volume_per_day,
               "positives": len(positives), "near_misses": len(near), "mutation_score": mscore}
    report = GateReport("detection", rule.rule_id or rule.title, gates, metrics)
    return report, DetectionEvidence(rule, positives, near, examples, alerts, n_benign, verdicts)
