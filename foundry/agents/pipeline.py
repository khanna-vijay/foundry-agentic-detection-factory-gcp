"""The authoring pipeline: planner, two author -> sandbox -> pass -> critic loops, record_result.

Mirrors the ADK sketch in design Section 8.3 without the runtime: at most three attempts
per loop, the best attempt retained, the Critic run only after a failed attempt that is
not the last, and every model-bound payload checked by the gate guard.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import cache
from typing import Any

import yaml

from .. import config
from ..cim import CIM_FIELDS
from ..datagen.neardup import build_dedup_sets
from ..datagen.sources import SourceBundle, Split
from ..datagen.splits import stratified_sample
from ..dedup import DetDoc, TfidfIndex, is_duplicate, tune_threshold
from ..feedback import GateGuard, select_feedback_examples
from ..lineage import ContentGraph
from ..profiler import profile
from ..sandbox.detection_checks import ParsedSplit, TargetEvaluator, parse_split, run_detection_gates
from ..sandbox.gates import GateReport, Outcome, Status, status_for
from ..sandbox.parser_checks import run_parser_gates
from ..sandbox.sigma_eval import parse_rule
from ..watchdog import DriftEvent
from .base import Agents, CriticHints, CriticInput, DetectionContext, DetectionDraft, ParserContext, payload
from .fakes import CONTENT, build_agents


@dataclass
class Attempt:
    number: int
    draft: Any
    report: GateReport
    hints: CriticHints | None = None


@dataclass
class LoopResult:
    kind: str
    target: str
    attempts: list[Attempt]
    status: Status

    @property
    def best(self) -> Attempt:
        return max(self.attempts, key=lambda a: a.report.score_key())


class ModelGateway:
    """The only path to an agent. Logs and guards every payload."""

    def __init__(self, agents: Agents, guard: GateGuard):
        self.agents, self.guard = agents, guard
        self.calls: list[tuple[str, str]] = []

    def _send(self, who: str, obj: Any) -> None:
        text = payload(obj)
        self.guard.check(text)
        self.calls.append((who, text))

    def parser(self, ctx: ParserContext) -> dict[str, Any]:
        self._send("parser", ctx)
        return self.agents.parser.draft(ctx)

    def detection(self, ctx: DetectionContext) -> DetectionDraft | None:
        self._send("detection", ctx)
        return self.agents.detection.draft(ctx)

    def critic(self, inp: CriticInput) -> CriticHints:
        self._send("critic", inp)
        return self.agents.critic.hints(inp)


def _failed(report: GateReport) -> list[dict[str, Any]]:
    return [{"name": g.name, "value": g.value, "threshold": g.threshold} for g in report.failed()]


def parser_loop(bundle: SourceBundle, gw: ModelGateway, mode: str = "new",
                previous_spec: dict[str, Any] | None = None) -> LoopResult:
    dev_text = [ln.text for ln in bundle.dev]
    prof = profile(dev_text)
    prompt_lines = [dev_text[i] for i in stratified_sample(dev_text, config.MAX_PROMPT_LINES, seed=3)]
    attempts: list[Attempt] = []
    hints, examples = None, []
    for n in range(1, config.MAX_ATTEMPTS + 1):
        ctx = ParserContext(bundle.source_id, n, prof, prompt_lines, {k: v[0] for k, v in CIM_FIELDS.items()},
                            hints, examples, previous_spec, mode)
        spec = gw.parser(ctx)
        report, evidence = run_parser_gates(spec, bundle.dev, bundle.heldout, f"P-{bundle.source_id}-a{n}")
        attempts.append(Attempt(n, spec, report, hints))
        if report.outcome == Outcome.PASS or n == config.MAX_ATTEMPTS:
            break
        examples = select_feedback_examples(evidence.examples)
        hints = gw.critic(CriticInput("parser", report.artefact_id, _failed(report), examples))
    result = LoopResult("parser", bundle.source_id, attempts, Status.BLOCKED)
    result.status = status_for(result.best.report)
    return result


def parsed_splits(spec: dict[str, Any], bundle: SourceBundle) -> dict[Split, ParsedSplit]:
    return {s: parse_split(spec, bundle.lines(s)) for s in Split}


def _field_examples(events: list[dict[str, Any]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for ev in events:
        for k, v in ev.items():
            vals = out.setdefault(k, [])
            if str(v) not in vals and len(vals) < 5:
                vals.append(str(v))
    return out


def detection_loop(bundle: SourceBundle, spec: dict[str, Any], parsed: dict[Split, ParsedSplit],
                   technique_id: str, technique_name: str, gw: ModelGateway,
                   nearest: list[dict[str, Any]], target_eval: TargetEvaluator | None = None) -> LoopResult | None:
    attempts: list[Attempt] = []
    hints, previous = None, None
    fields = _field_examples(parsed[Split.DEV].events[:500])
    for n in range(1, config.MAX_ATTEMPTS + 1):
        ctx = DetectionContext(bundle.source_id, n, technique_id, technique_name, fields, nearest, hints, previous)
        draft = gw.detection(ctx)
        if draft is None:
            return None
        report, evidence = run_detection_gates(
            draft.sigma, bundle.source_id, spec, parsed[Split.DEV], parsed[Split.HELDOUT],
            parsed[Split.BENIGN_GATE], parsed[Split.BENIGN_FEEDBACK], bundle.volume_per_day, target_eval)
        attempts.append(Attempt(n, draft, report, hints))
        if report.outcome == Outcome.PASS or n == config.MAX_ATTEMPTS:
            break
        examples = select_feedback_examples(evidence.examples)
        hints = gw.critic(CriticInput("detection", report.artefact_id, _failed(report), examples))
        previous = draft.sigma
    result = LoopResult("detection", technique_id, attempts, Status.BLOCKED)
    result.status = status_for(result.best.report)
    return result


@cache
def dedup_threshold() -> float:
    """Frozen once from the tuning set; the evaluation set is never used here."""
    return tune_threshold(build_dedup_sets()[0])


def technique_catalogue() -> dict[str, Any]:
    return yaml.safe_load((CONTENT / "techniques.yaml").read_text())


@dataclass
class OnboardResult:
    source_id: str
    parser: LoopResult
    parser_id: str | None = None
    detections: list[LoopResult] = field(default_factory=list)
    near_duplicates: list[tuple[str, str, float]] = field(default_factory=list)
    calls: list[tuple[str, str]] = field(default_factory=list)


def _doc(graph: ContentGraph, det_id: str) -> DetDoc:
    p = graph.props(("Detection", det_id))
    rule = parse_rule(p["sigma"])
    return DetDoc(det_id, p["description"], rule.technique, frozenset(rule.fields()))


def onboard(bundle: SourceBundle, graph: ContentGraph, agents: Agents | None = None, approve: bool = False,
            approver: str = "reviewer@example.test", target_eval: TargetEvaluator | None = None) -> OnboardResult:
    """Run one source end to end. `approve` stands in for the human approval step."""
    gw = ModelGateway(agents or build_agents(), GateGuard(bundle.heldout + bundle.benign_gate))
    cat = technique_catalogue()
    graph.add_source(bundle.source_id, vendor=bundle.vendor, product=bundle.product, format=bundle.fmt)
    for tid, t in cat["techniques"].items():
        graph.add_technique(tid, t["framework"], t["name"], t["tactic"])

    ploop = parser_loop(bundle, gw)
    best = ploop.best
    result = OnboardResult(bundle.source_id, ploop, calls=gw.calls)
    result.parser_id = graph.record_parser(bundle.source_id, best.draft, ploop.status, attempts=len(ploop.attempts),
                                           **best.report.metrics)
    if ploop.status not in (Status.TESTS_PASSED, Status.NEEDS_WORK):
        return result
    if approve and ploop.status == Status.TESTS_PASSED:
        graph.approve_parser(result.parser_id, approver)

    spec = best.draft
    parsed = parsed_splits(spec, bundle)
    existing = graph.detections()
    index = TfidfIndex([graph.props(("Detection", d))["description"] for d in existing] or [""])
    for tid in graph.q2_coverage_gaps(bundle.source_id, cat["candidates"].get(bundle.source_id, [])):
        name = cat["techniques"][tid]["name"]
        nearest = sorted(({"detection_id": d, "distance": round(index.distance(
            name, graph.props(("Detection", d))["description"]), 3)} for d in existing),
            key=lambda x: x["distance"])[:5]
        loop = detection_loop(bundle, spec, parsed, tid, name, gw, nearest, target_eval)
        if loop is None:
            continue
        result.detections.append(loop)
        d = loop.best
        rule = parse_rule(d.draft.sigma)
        graph.record_detection(rule.rule_id, d.draft.title, d.draft.description, d.draft.sigma, rule.fields(),
                               bundle.source_id, rule.technique, loop.status, attempts=len(loop.attempts),
                               best_metrics=d.report.metrics)
        new = _doc(graph, rule.rule_id)
        for other in existing:
            flagged, dist, jac = is_duplicate(index, new, _doc(graph, other), dedup_threshold())
            if flagged:
                graph.add_near_duplicate(rule.rule_id, other, dist, jac)
                result.near_duplicates.append((rule.rule_id, other, dist))
        if approve and loop.status == Status.TESTS_PASSED:
            graph.approve_detection(rule.rule_id, approver)
    return result


@dataclass
class RepairResult:
    parser: LoopResult
    parser_id: str
    regression: dict[str, GateReport]

    @property
    def ready_for_review(self) -> bool:
        return self.parser.status == Status.TESTS_PASSED and all(
            r.outcome == Outcome.PASS for r in self.regression.values())


def repair(graph: ContentGraph, drift: DriftEvent, fresh: SourceBundle, agents: Agents | None = None,
           approve: bool = False, approver: str = "reviewer@example.test") -> RepairResult:
    """Repair mode: patch the parser on fresh samples, then re-test every impacted detection."""
    gw = ModelGateway(agents or build_agents(), GateGuard(fresh.heldout + fresh.benign_gate))
    old_spec = graph.props(("Parser", drift.parser_id))["spec"]
    ploop = parser_loop(fresh, gw, mode="repair", previous_spec=old_spec)
    spec = ploop.best.draft
    pid = graph.record_parser(fresh.source_id, spec, ploop.status, attempts=len(ploop.attempts),
                              **ploop.best.report.metrics)
    parsed = parsed_splits(spec, fresh)
    regression = {}
    for det_id in sorted({r.detection_id for r in drift.impacted}):
        sigma = graph.props(("Detection", det_id))["sigma"]
        regression[det_id] = run_detection_gates(
            sigma, fresh.source_id, spec, parsed[Split.DEV], parsed[Split.HELDOUT], parsed[Split.BENIGN_GATE],
            parsed[Split.BENIGN_FEEDBACK], fresh.volume_per_day)[0]
    result = RepairResult(ploop, pid, regression)
    if approve and result.ready_for_review:
        graph.approve_parser(pid, approver)
    return result


__all__ = ["onboard", "repair", "parser_loop", "detection_loop", "ModelGateway"]
