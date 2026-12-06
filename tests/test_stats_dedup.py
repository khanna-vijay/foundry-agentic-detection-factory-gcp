import pytest

from foundry.datagen.neardup import build_dedup_sets
from foundry.dedup import DetDoc, TfidfIndex, evaluate, is_duplicate, tune_threshold
from foundry.stats import Counts, micro_f1, source_bootstrap_ci, wilson


def test_wilson_matches_design_figures():
    assert wilson(0, 2000)[1] == pytest.approx(0.0019, abs=1e-4)
    lo, hi = wilson(27, 30)
    assert lo == pytest.approx(0.74, abs=0.01) and hi == pytest.approx(0.97, abs=0.01)
    lo, hi = wilson(450, 500)
    assert lo == pytest.approx(0.871, abs=0.002)


def test_source_bootstrap_ci():
    per = {"a": Counts(90, 10, 10), "b": Counts(50, 50, 50), "c": Counts(99, 1, 1)}
    lo, hi = source_bootstrap_ci(per)
    assert lo <= micro_f1(per) <= hi and hi - lo > 0.05
    same = {k: Counts(9, 1, 1) for k in "xyz"}
    assert source_bootstrap_ci(same) == pytest.approx((0.9, 0.9))


def test_dedup_rule_needs_technique_and_field_overlap():
    idx = TfidfIndex(["agent shell downloads remote script", "agent shell fetches remote script"])
    a = DetDoc("a", "agent shell downloads remote script", "ASI02", frozenset({"tool.name", "cmd"}))
    b = DetDoc("b", "agent shell fetches remote script", "ASI02", frozenset({"tool.name", "cmd"}))
    assert is_duplicate(idx, a, b, 0.6)[0]
    assert not is_duplicate(idx, a, DetDoc("c", b.description, "T1059", b.fields), 0.6)[0]
    assert not is_duplicate(idx, a, DetDoc("d", b.description, "ASI02", frozenset({"x", "y", "z"})), 0.6)[0]


def test_dedup_tuned_on_tuning_set_meets_s7_on_evaluation_set():
    tuning, evaluation = build_dedup_sets()
    assert (sum(p.is_duplicate for p in tuning), len(tuning)) == (15, 65)
    assert (sum(p.is_duplicate for p in evaluation), len(evaluation)) == (30, 130)
    assert not {p.a.description for p in tuning} & {p.a.description for p in evaluation}
    thr = tune_threshold(tuning)
    res = evaluate(evaluation, thr)
    assert res["recall"] >= 0.9 and res["false_flags"] <= 2
