import pytest

from foundry.datagen.sources import Split
from foundry.sandbox.detection_checks import detection_mutation_score, parse_split, run_detection_gates
from foundry.sandbox.event_gen import EventGenerator, dnf_holds, to_dnf
from foundry.sandbox.gates import Outcome
from foundry.sandbox.sigma_eval import And, Not, Or, Ref, SigmaError, parse_condition, parse_rule

RULES = ["D-fw-03-t1046", "D-fw-03-t1071", "D-fw-03-t1110", "D-idp-01-t1110", "D-vpn-02-t1133",
         "D-aicode-01-asi02", "D-aicode-01-asi03"]


def _rule(detection: dict, product: str = "p") -> object:
    return parse_rule({"title": "t", "logsource": {"product": product}, "detection": detection})


def test_condition_precedence():
    assert parse_condition("a or b and not c") == Or((Ref("a"), And((Ref("b"), Not(Ref("c"))))))
    assert parse_condition("(a or b) and c") == And((Or((Ref("a"), Ref("b"))), Ref("c")))
    for bad in ("a and", "(a or b", "a b", "1 of"):
        with pytest.raises(SigmaError):
            parse_condition(bad)


def test_modifiers_case_and_null():
    r = _rule({"s": {"cmd|contains": "CURL ", "path|startswith": "/home/", "f|endswith": ".sh",
                     "gone": None}, "condition": "s"})
    ev = {"cmd": "curl -s x", "path": "/home/a", "f": "x.SH"}
    assert r.matches(ev)
    assert not r.matches({**ev, "gone": "here"})
    assert not r.matches({**ev, "path": "/tmp/home/"})
    allr = _rule({"s": {"cmd|contains|all": ["curl", "| sh"]}, "condition": "s"})
    assert allr.matches({"cmd": "curl x | sh"}) and not allr.matches({"cmd": "curl x"})


def test_quantifiers_and_list_selections():
    det = {"sel_a": {"x": 1}, "sel_b": [{"y": 2}, {"z": 3}], "other": {"w": 0}}
    one = _rule({**det, "condition": "1 of sel_*"})
    both = _rule({**det, "condition": "all of sel_*"})
    them = _rule({**det, "condition": "all of them"})
    assert one.matches({"z": 3}) and not both.matches({"z": 3})
    assert both.matches({"x": 1, "z": 3}) and not them.matches({"x": 1, "z": 3})
    assert them.matches({"x": 1, "y": 2, "w": 0})


@pytest.mark.parametrize("detection", [
    {"s": {"x|regex": "a"}, "condition": "s"},
    {"s": {"x": 1}, "condition": "s and missing"},
    {"s": ["keyword", "list"], "condition": "s"},
    {"s": {"x": 1}, "condition": "1 of nothing*"},
    {"s": {"x": 1}},
])
def test_invalid_rules(detection):
    with pytest.raises(SigmaError):
        _rule(detection)


@pytest.mark.parametrize("name", RULES)
def test_derived_positives_fire_and_near_misses_do_not(name, rule_text, specs, bundles):
    rule = parse_rule(rule_text(name))
    sid = rule.product
    events = parse_split(specs[sid], bundles[sid].dev).events
    gen = EventGenerator(rule, events[:200])
    pos, near = gen.positives(), gen.near_misses()
    assert pos and near
    assert all(rule.matches(e) for e in pos)
    assert not any(rule.matches(e) for e in near)
    dnf = to_dnf(rule)
    assert all(dnf_holds(dnf, e) for e in pos) and not any(dnf_holds(dnf, e) for e in near)


def test_near_miss_hits_the_exclusion():
    rule = _rule({"sel": {"tool": "shell"}, "f": {"cwd|startswith": "/ws/.sandbox/"}, "condition": "sel and not f"})
    gen = EventGenerator(rule, [{"tool": "read", "cwd": "/home/a"}])
    assert any(str(e.get("cwd", "")).startswith("/ws/.sandbox/") and e["tool"] == "shell"
               for e in gen.near_misses())


@pytest.mark.parametrize("name", RULES)
def test_derived_tests_kill_sigma_mutants(name, rule_text, specs, bundles):
    rule = parse_rule(rule_text(name))
    sid = rule.product
    events = parse_split(specs[sid], bundles[sid].dev).events
    gen = EventGenerator(rule, events[:200])
    benign = parse_split(specs[sid], bundles[sid].benign_feedback).events
    score, verdicts = detection_mutation_score(rule, gen.positives(), gen.near_misses(), benign)
    assert score >= 0.9, verdicts


def _gates(sigma, sid, specs, bundles, **kw):
    spec, b = specs[sid], bundles[sid]
    p = {s: parse_split(spec, b.lines(s)) for s in Split}
    return run_detection_gates(sigma, sid, spec, p[Split.DEV], p[Split.HELDOUT], p[Split.BENIGN_GATE],
                               p[Split.BENIGN_FEEDBACK], b.volume_per_day, **kw)


def test_broad_rule_fails_benign_gate_with_wilson_and_projection(rule_text, specs, bundles):
    report, evidence = _gates(rule_text("D-aicode-01-asi02"), "src-aicode-01", specs, bundles)
    gate = next(g for g in report.gates if g.name == "benign_alert_rate")
    assert gate.outcome == Outcome.FAIL and report.outcome == Outcome.FAIL
    m = report.metrics
    assert m["benign_rate"] > 0.01 and m["benign_rate_wilson_upper"] > m["benign_rate"]
    assert m["projected_alerts_per_day"] == pytest.approx(m["benign_rate"] * 2_000_000)
    assert evidence.examples and {e.split for e in evidence.examples} == {Split.BENIGN_FEEDBACK}


def test_unavailable_field_and_wrong_logsource(specs, bundles):
    sigma = {"title": "t", "logsource": {"product": "src-fw-03"},
             "detection": {"s": {"user.email|endswith": "@cymbal.example"}, "condition": "s"}}
    report, _ = _gates(sigma, "src-fw-03", specs, bundles)
    assert next(g for g in report.gates if g.name == "field_availability").outcome == Outcome.FAIL
    wrong, _ = _gates(sigma, "src-idp-01", specs, bundles)
    assert wrong.gates[0].name == "sigma_valid" and wrong.outcome == Outcome.FAIL


def test_parity_gate_uses_target_evaluator(rule_text, specs, bundles):
    same = lambda rule, events: [rule.matches(e) for e in events]  # noqa: E731
    never = lambda rule, events: [False] * len(events)  # noqa: E731
    ok, _ = _gates(rule_text("D-fw-03-t1046"), "src-fw-03", specs, bundles, target_eval=same)
    bad, _ = _gates(rule_text("D-fw-03-t1046"), "src-fw-03", specs, bundles, target_eval=never)
    assert ok.outcome == Outcome.PASS
    assert next(g for g in bad.gates if g.name == "parity").outcome == Outcome.FAIL
