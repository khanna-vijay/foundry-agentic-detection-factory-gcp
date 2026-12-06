"""Parser gates (design Section 10.3), computed in code on held-out lines.

Development lines are used for snapshot tests and for feedback examples; held-out lines
produce the gate metrics and never appear in any output.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .. import config
from ..cim import compatible
from ..datagen.sources import Line, Split
from ..datagen.splits import stratified_sample
from ..feedback import Example
from .gates import GateReport, hard, skipped, soft
from .mutate import spec_mutants
from .re2compat import SpecError
from .spec_runner import ParsedLine, SpecRunner, raw_fields, validate_spec

MESSAGE_FIELDS = {"message", "msg"}


@dataclass
class ParserTests:
    """Snapshots of spec output on stratified development lines, plus semantic assertions."""

    snapshots: list[tuple[str, dict[str, Any], bool]]
    assertions: list[dict[str, Any]]

    def failures(self, runner: SpecRunner, heldout: list[str]) -> list[str]:
        out = []
        for line, expected, matched in self.snapshots:
            got = runner.parse(line)
            if got.fields != expected or got.matched != matched:
                out.append(f"snapshot mismatch: {line[:60]}")
        parsed = [runner.parse(x).fields for x in heldout]
        for a in self.assertions:
            bad = sum(1 for f in parsed if a["field"] in f and not _assert_ok(a, f[a["field"]]))
            if bad:
                out.append(f"assertion {a} failed on {bad} lines")
        return out

    def __len__(self) -> int:
        return len(self.snapshots) + len(self.assertions)


def _assert_ok(a: dict[str, Any], value: Any) -> bool:
    if "enum" in a:
        return value in a["enum"]
    if "range" in a:
        lo, hi = a["range"]
        return isinstance(value, int | float) and not isinstance(value, bool) and lo <= value <= hi
    if a.get("not_empty"):
        return value not in ("", None)
    return True


@dataclass
class ParserEvidence:
    tests: ParserTests | None = None
    examples: list[Example] = field(default_factory=list)   # development lines only
    mutants: dict[str, str] = field(default_factory=dict)


def build_tests(runner: SpecRunner, dev: list[Line]) -> ParserTests:
    idx = stratified_sample([ln.text for ln in dev], config.SNAPSHOT_LINES, seed=11)
    snaps = []
    for i in idx:
        p = runner.parse(dev[i].text)
        snaps.append((dev[i].text, p.fields, p.matched))
    return ParserTests(snaps, list(runner.spec.get("assertions") or []))


def cim_problems(spec: dict[str, Any]) -> list[str]:
    raws = raw_fields(spec)
    problems, used = [], {}
    for m in spec.get("cim_map") or []:
        raw, cim = m["raw"], m["cim"]
        if raw not in raws:
            problems.append(f"{raw} is not produced by any rule")
        elif not compatible(raws[raw], cim):
            problems.append(f"{raw}:{raws[raw]} is not compatible with {cim}")
        if cim in used and not (m.get("coalesce") and used[cim].get("coalesce")):
            problems.append(f"{cim} mapped twice without coalesce")
        used.setdefault(cim, m)
    return problems


def _catch_all(parsed: list[tuple[str, ParsedLine]]) -> dict[str, float]:
    shares: dict[str, list[float]] = {}
    for line, p in parsed:
        for k, v in p.fields.items():
            if k not in MESSAGE_FIELDS:
                shares.setdefault(k, []).append(len(str(v)) / max(1, len(line)))
    return {k: sum(v) / len(v) for k, v in shares.items()}


def mutation_score(spec: dict[str, Any], tests: ParserTests, dev: list[str], held: list[str]
                   ) -> tuple[float, dict[str, str]]:
    base = SpecRunner(spec)
    corpus = dev + held
    reference = [base.parse(x) for x in corpus]
    killed = live = 0
    verdicts: dict[str, str] = {}
    for label, m in spec_mutants(spec):
        try:
            runner = SpecRunner(m)
        except SpecError:
            verdicts[label] = "killed (invalid)"
            killed += 1
            continue
        out = [runner.parse(x) for x in corpus]
        if all(a.fields == b.fields and a.matched == b.matched for a, b in zip(out, reference, strict=True)):
            verdicts[label] = "equivalent"
            continue
        if tests.failures(runner, held):
            killed += 1
            verdicts[label] = "killed"
        else:
            live += 1
            verdicts[label] = "survived"
    total = killed + live
    return (killed / total if total else 1.0), verdicts


def run_parser_gates(spec: dict[str, Any], dev: list[Line], heldout: list[Line],
                     artefact_id: str = "") -> tuple[GateReport, ParserEvidence]:
    if any(ln.split != Split.DEV for ln in dev) or any(ln.split != Split.HELDOUT for ln in heldout):
        raise ValueError("parser gates need development and held-out lines in their own roles")
    aid = artefact_id or f"P-{spec.get('source_id', '?')}"
    errors = validate_spec(spec)
    if errors:
        gates = [hard("spec_valid", False, len(errors), "must pass", "; ".join(errors)[:200])]
        gates += [skipped(n, "spec invalid") for n in ("coverage", "type_validity", "cim_compatibility",
                                                       "catch_all_lint", "tests_pass", "mutation_score")]
        return GateReport("parser", aid, gates), ParserEvidence()

    runner = SpecRunner(spec)
    held = [ln.text for ln in heldout]
    parsed = [(x, runner.parse(x)) for x in held]
    n = max(1, len(parsed))
    coverage = sum(p.matched for _, p in parsed) / n
    typed = sum(p.typed for _, p in parsed)
    type_errors = sum(len(p.type_errors) for _, p in parsed)
    type_validity = 1.0 - type_errors / typed if typed else 1.0
    problems = cim_problems(spec)
    catch_all = _catch_all(parsed)
    worst = max(catch_all.items(), key=lambda kv: kv[1], default=("-", 0.0))
    tests = build_tests(runner, dev)
    failures = tests.failures(runner, held)
    mscore, verdicts = mutation_score(spec, tests, [ln.text for ln in dev], held)

    gates = [
        hard("spec_valid", True, 0, "must pass"),
        soft("coverage", coverage, config.PARSER_COVERAGE),
        hard("type_validity", type_validity >= config.PARSER_TYPE_VALIDITY, type_validity,
             f">= {config.PARSER_TYPE_VALIDITY}"),
        hard("cim_compatibility", not problems, len(problems), "0 problems", "; ".join(problems)[:200]),
        hard("catch_all_lint", worst[1] <= config.CATCH_ALL_MAX_SHARE, round(worst[1], 3),
             f"<= {config.CATCH_ALL_MAX_SHARE}", f"widest field: {worst[0]}"),
        hard("tests_pass", not failures, f"{len(tests) - len(failures)}/{len(tests)}", "100%"),
        soft("mutation_score", mscore, config.PARSER_MUTATION,
             f"{sum(v.startswith('killed') for v in verdicts.values())} killed, "
             f"{sum(v == 'survived' for v in verdicts.values())} survived"),
    ]
    examples = []
    for ln in dev:
        p = runner.parse(ln.text)
        if not p.matched:
            examples.append(Example(ln.text, Split.DEV, "unparsed"))
        elif p.type_errors:
            examples.append(Example(ln.text, Split.DEV, "type error: " + p.type_errors[0]))
    metrics = {"coverage": coverage, "type_validity": type_validity, "mutation_score": mscore,
               "fields": len(raw_fields(spec)), "heldout_lines": len(held)}
    return GateReport("parser", aid, gates, metrics), ParserEvidence(tests, examples, verdicts)
