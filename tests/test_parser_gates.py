import copy
import json

import pytest

from foundry.agents.fakes import CONTENT
from foundry.config import PARSER_COVERAGE
from foundry.datagen.sources import SOURCES, Split
from foundry.sandbox.gates import GateReport, Outcome, Status, hard, soft, status_for
from foundry.sandbox.parser_checks import ParserTests, cim_problems, mutation_score, run_parser_gates


@pytest.mark.parametrize("sid", sorted(SOURCES))
def test_reference_specs_pass_every_gate(sid, specs, bundles):
    report, evidence = run_parser_gates(specs[sid], bundles[sid].dev, bundles[sid].heldout)
    assert report.outcome == Outcome.PASS, [g for g in report.gates if g.outcome != Outcome.PASS]
    assert report.metrics["mutation_score"] >= 0.9


def test_incomplete_draft_fails_and_feedback_is_dev_only(bundles):
    draft = json.loads((CONTENT / "parsers" / "drafts" / "src-vpn-02.json").read_text())
    b = bundles["src-vpn-02"]
    report, evidence = run_parser_gates(draft, b.dev, b.heldout)
    assert report.outcome == Outcome.FAIL
    assert report.metrics["coverage"] < PARSER_COVERAGE.margin
    held = {ln.text for ln in b.heldout}
    assert evidence.examples and all(e.split == Split.DEV and e.text not in held for e in evidence.examples)


def test_gate_roles_cannot_be_swapped(specs, bundles):
    b = bundles["src-fw-03"]
    with pytest.raises(ValueError):
        run_parser_gates(specs["src-fw-03"], b.heldout, b.dev)


def test_cim_type_and_uniqueness_checks(specs):
    spec = copy.deepcopy(specs["src-fw-03"])
    spec["cim_map"].append({"raw": "src_ip", "cim": "user.name", "confidence": 0.9})
    spec["cim_map"].append({"raw": "dst_ip", "cim": "source.ip", "confidence": 0.9})
    problems = cim_problems(spec)
    assert any("not compatible with user.name" in p for p in problems)
    assert any("source.ip mapped twice" in p for p in problems)


def test_catch_all_capture_is_rejected(bundles):
    spec = {"source_id": "src-vpn-02", "format": "syslog", "cim_map": [],
            "rules": [{"type": "regex", "pattern": r"^<(?P<pri>\d+)>(?P<rest>.*)$"}]}
    report, _ = run_parser_gates(spec, bundles["src-vpn-02"].dev, bundles["src-vpn-02"].heldout)
    lint = next(g for g in report.gates if g.name == "catch_all_lint")
    assert lint.outcome == Outcome.FAIL and "rest" in lint.detail


def test_invalid_spec_short_circuits(bundles):
    spec = {"source_id": "x", "format": "kv", "cim_map": [], "rules": [{"type": "regex", "pattern": r"(a)\1"}]}
    report, _ = run_parser_gates(spec, bundles["src-fw-03"].dev, bundles["src-fw-03"].heldout)
    assert report.outcome == Outcome.FAIL
    assert [g.outcome for g in report.gates[1:]] == [Outcome.SKIPPED] * 6


def test_mutation_score_measures_test_strength(specs, bundles):
    b = bundles["src-vpn-02"]
    dev, held = [ln.text for ln in b.dev], [ln.text for ln in b.heldout]
    weak, verdicts = mutation_score(specs["src-vpn-02"], ParserTests([], []), dev, held)
    assert weak < 0.2 and "survived" in verdicts.values()


def test_soft_gate_bands_and_aggregate():
    assert soft("coverage", 0.95, PARSER_COVERAGE).outcome == Outcome.PASS
    assert soft("coverage", 0.85, PARSER_COVERAGE).outcome == Outcome.NEEDS_WORK
    assert soft("coverage", 0.70, PARSER_COVERAGE).outcome == Outcome.FAIL
    nw = GateReport("parser", "p", [hard("a", True, 1, ""), soft("coverage", 0.85, PARSER_COVERAGE)])
    assert nw.outcome == Outcome.NEEDS_WORK and status_for(nw) == Status.NEEDS_WORK
    failed = GateReport("parser", "p", [hard("a", False, 0, ""), soft("coverage", 0.99, PARSER_COVERAGE)])
    assert status_for(failed) == Status.BLOCKED
    assert nw.score_key() > failed.score_key()
