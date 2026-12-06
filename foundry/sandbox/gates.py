"""Gate results, outcomes and status rules (design Section 10.3)."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ..config import Soft


class Outcome(StrEnum):
    PASS = "PASS"
    NEEDS_WORK = "NEEDS_WORK"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"


_RANK = {Outcome.PASS: 2, Outcome.NEEDS_WORK: 1, Outcome.FAIL: 0}


@dataclass
class GateResult:
    name: str
    value: Any
    threshold: str
    kind: str                      # "hard" | "soft"
    outcome: Outcome
    detail: str = ""


def hard(name: str, ok: bool, value: Any, threshold: str, detail: str = "") -> GateResult:
    return GateResult(name, value, threshold, "hard", Outcome.PASS if ok else Outcome.FAIL, detail)


def soft(name: str, value: float, rule: Soft, detail: str = "") -> GateResult:
    better = (lambda a, b: a >= b) if rule.higher_is_better else (lambda a, b: a <= b)
    op = ">=" if rule.higher_is_better else "<="
    if better(value, rule.target):
        out = Outcome.PASS
    elif better(value, rule.margin):
        out = Outcome.NEEDS_WORK
    else:
        out = Outcome.FAIL
    return GateResult(name, value, f"{op} {rule.target:g} (margin {rule.margin:g})", "soft", out, detail)


def skipped(name: str, reason: str) -> GateResult:
    return GateResult(name, None, "-", "hard", Outcome.SKIPPED, reason)


@dataclass
class GateReport:
    kind: str                      # "parser" | "detection"
    artefact_id: str
    gates: list[GateResult]
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def outcome(self) -> Outcome:
        decided = [g for g in self.gates if g.outcome != Outcome.SKIPPED]
        if any(g.outcome == Outcome.FAIL for g in decided):
            return Outcome.FAIL
        if any(g.outcome == Outcome.NEEDS_WORK for g in decided):
            return Outcome.NEEDS_WORK
        return Outcome.PASS

    def failed(self) -> list[GateResult]:
        return [g for g in self.gates if g.outcome in (Outcome.FAIL, Outcome.NEEDS_WORK)]

    def score_key(self) -> tuple[int, int, float]:
        """Best-attempt ordering: outcome first, then fewer failing gates, then soft metrics."""
        soft_sum = sum(float(g.value) for g in self.gates
                       if g.kind == "soft" and isinstance(g.value, int | float) and "rate" not in g.name)
        return _RANK[self.outcome], -len(self.failed()), soft_sum


class Status(StrEnum):
    TESTS_PASSED = "TESTS_PASSED"
    NEEDS_WORK = "NEEDS_WORK"
    BLOCKED = "BLOCKED"
    ACTIVE = "ACTIVE"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    RETIRED = "RETIRED"


def status_for(best: GateReport) -> Status:
    """`record_result` rule applied to the best attempt once the loop has finished."""
    return {Outcome.PASS: Status.TESTS_PASSED, Outcome.NEEDS_WORK: Status.NEEDS_WORK,
            Outcome.FAIL: Status.BLOCKED}[best.outcome]


def format_report(report: GateReport) -> str:
    lines = [f"{report.kind} {report.artefact_id}: {report.outcome}"]
    for g in report.gates:
        val = f"{g.value:.4f}" if isinstance(g.value, float) else str(g.value)
        lines.append(f"  [{g.outcome:<10}] {g.name:<26} {val:<10} {g.threshold:<24} {g.detail}".rstrip())
    return "\n".join(lines)
