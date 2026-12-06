import copy

import pytest

from foundry.agents.pipeline import onboard, repair
from foundry.datagen.sources import build_bundle
from foundry.lineage import ContentGraph
from foundry.sandbox.gates import Outcome, Status
from foundry.watchdog import check_drift, parse_stats

FW_DETECTIONS = {"D-fw-03-t1046", "D-fw-03-t1071", "D-fw-03-t1110"}


def _sigma(fields):
    sel = ", ".join(f"{f}: x" for f in fields)
    return f"title: t\nlogsource: {{product: s}}\ndetection: {{sel: {{{sel}}}, condition: sel}}\n"


@pytest.fixture
def graph(specs):
    g = ContentGraph()
    for sid in ("src-fw-03", "src-vpn-02"):
        g.add_source(sid)
        g.approve_parser(g.record_parser(sid, specs[sid], Status.TESTS_PASSED), "r@example.test")
    g.add_technique("T1046", "ATTACK")
    g.add_technique("T1133", "ATTACK")
    g.record_detection("D1", "fw scan", "d", _sigma(["source.ip"]), {"source.ip", "destination.port"},
                       "src-fw-03", "T1046", Status.TESTS_PASSED)
    g.record_detection("D2", "vpn svc", "d", _sigma(["source.ip"]), {"source.ip"}, "src-vpn-02", "T1133",
                       Status.TESTS_PASSED)
    g.record_detection("D3", "draft", "d", _sigma(["source.ip"]), {"source.ip"}, "src-fw-03", "T1046",
                       Status.NEEDS_WORK)
    for d in ("D1", "D2"):
        g.approve_detection(d, "r@example.test")
    return g


def test_q1_crosses_raw_to_cim_for_the_given_source_only(graph):
    rows = graph.q1_impact("src-fw-03", "src_ip")
    assert [(r.detection_id, r.cim_name, r.technique_id) for r in rows] == [("D1", "source.ip", "T1046")]
    assert [r.detection_id for r in graph.q1_impact("src-vpn-02", "client_ip")] == ["D2"]
    assert graph.q1_impact("src-fw-03", "bytes") == []


def test_q2_q3_q6(graph):
    assert graph.q2_coverage_gaps("src-fw-03", ["T1046", "T1071"]) == ["T1071"]
    assert graph.q3_lineage("D1") == [
        ["src-fw-03", "P-src-fw-03-v1", "src-fw-03:dst_port", "destination.port", "D1"],
        ["src-fw-03", "P-src-fw-03-v1", "src-fw-03:src_ip", "source.ip", "D1"]]
    assert ("src-fw-03:src_ip", 1) in graph.q6_chokepoints()


def test_new_parser_version_retires_previous(graph, specs):
    spec = copy.deepcopy(specs["src-fw-03"])
    pid = graph.record_parser("src-fw-03", spec, Status.TESTS_PASSED)
    assert pid == "P-src-fw-03-v2" and graph.active_parser("src-fw-03")[1] == "P-src-fw-03-v1"
    graph.approve_parser(pid, "r@example.test")
    assert graph.props(("Parser", "P-src-fw-03-v1"))["status"] == Status.RETIRED
    assert graph.active_parser("src-fw-03")[1] == pid


def test_q4_near_duplicate_hops(graph):
    graph.add_near_duplicate("D1", "D3", 0.05, 1.0)
    graph.add_near_duplicate("D3", "D2", 0.05, 1.0)
    assert graph.q4_near_duplicates("D1") == {"D2", "D3"}
    assert graph.q4_near_duplicates("D1", max_hops=1) == {"D3"}


@pytest.fixture(scope="module")
def fw_estate():
    g = ContentGraph()
    v1 = build_bundle("src-fw-03", n_sample=600, n_benign=900)
    onboard(v1, g, approve=True)
    return g, v1


def test_drift_rename_returns_exact_impacted_set(fw_estate):
    g, v1 = fw_estate
    spec = g.props(g.active_parser("src-fw-03"))["spec"]
    v2 = build_bundle("src-fw-03", n_sample=600, n_benign=900, variant="v2")
    drift = check_drift(g, "src-fw-03", parse_stats(spec, [ln.text for ln in v1.heldout]),
                        [ln.text for ln in v2.dev])
    assert drift is not None and drift.coverage_before - drift.coverage_after > 0.2
    assert set(drift.dropped_fields) == {"src_ip"}
    assert {r.detection_id for r in drift.impacted} == FW_DETECTIONS      # 100% recall and precision
    assert drift.techniques == ["T1046", "T1071", "T1110"]


def test_no_drift_on_fresh_unchanged_sample(fw_estate):
    g, v1 = fw_estate
    spec = g.props(g.active_parser("src-fw-03"))["spec"]
    fresh = build_bundle("src-fw-03", n_sample=600, n_benign=30, seed=99)
    assert check_drift(g, "src-fw-03", parse_stats(spec, [ln.text for ln in v1.heldout]),
                       [ln.text for ln in fresh.dev]) is None


def test_repair_patches_parser_and_regression_tests_impacted():
    g = ContentGraph()
    v1 = build_bundle("src-fw-03", n_sample=600, n_benign=900)
    onboard(v1, g, approve=True)
    v2 = build_bundle("src-fw-03", n_sample=600, n_benign=900, variant="v2")
    spec = g.props(g.active_parser("src-fw-03"))["spec"]
    drift = check_drift(g, "src-fw-03", parse_stats(spec, [ln.text for ln in v1.heldout]), [ln.text for ln in v2.dev])
    rep = repair(g, drift, v2, approve=True)
    assert rep.parser.status == Status.TESTS_PASSED and set(rep.regression) == FW_DETECTIONS
    assert all(r.outcome == Outcome.PASS for r in rep.regression.values())
    assert g.active_parser("src-fw-03")[1] == "P-src-fw-03-v2"
    assert {r.detection_id for r in g.q1_impact("src-fw-03", "source.address")} == FW_DETECTIONS
