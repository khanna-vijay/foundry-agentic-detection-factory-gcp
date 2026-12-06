"""Command line: onboard synthetic sources with deterministic agents, query lineage, run drift.

Everything runs in-process and offline. Approval flags stand in for the human reviewer.
"""
from __future__ import annotations

import argparse
import sys

from .agents.pipeline import OnboardResult, onboard, repair
from .datagen.sources import SOURCES, build_bundle
from .eval.baseline import baseline_parse
from .eval.field_f1 import evaluate, field_counts, spec_extractor
from .lineage import ContentGraph, ImpactRow
from .sandbox.gates import format_report
from .sandbox.re2compat import BACKEND
from .watchdog import check_drift, parse_stats


def _print_onboard(res: OnboardResult) -> None:
    print(f"\n=== {res.source_id} ===")
    for a in res.parser.attempts:
        if a.hints:
            print(f"  critic: {a.hints.diagnosis}")
        print(format_report(a.report))
    print(f"-> parser {res.parser_id}: {res.parser.status}")
    for loop in res.detections:
        for a in loop.attempts:
            if a.hints:
                print(f"  critic: {a.hints.diagnosis}")
            print(format_report(a.report))
        print(f"-> detection {loop.best.report.artefact_id}: {loop.status} after {len(loop.attempts)} attempt(s)")
    for a, b, dist in res.near_duplicates:
        print(f"  near-duplicate flagged: {a} ~ {b} (distance {dist:.3f})")


def _print_impact(rows: list[ImpactRow], source: str, raw: str) -> None:
    print(f"\nQ1 impact: source={source} raw_field={raw}")
    if not rows:
        print("  (no approved detections depend on this field)")
    for r in rows:
        print(f"  {r.technique_id:<6} {r.framework:<10} {r.detection_id:<20} via {r.cim_name:<18} {r.title}")


def _f1(source_ids: list[str], n_sample: int, specs: dict[str, dict]) -> None:
    foundry, base = {}, {}
    for sid in source_ids:
        held = build_bundle(sid, n_sample=n_sample, n_benign=30).heldout
        foundry[sid] = field_counts(spec_extractor(specs[sid]), held)
        base[sid] = field_counts(baseline_parse, held)
    f, b = evaluate(foundry), evaluate(base)
    print("\nE1 field extraction on held-out lines (labels used by evaluation only)")
    for sid in source_ids:
        print(f"  {sid:<15} spec F1 {f['per_source'][sid]:.3f}   baseline F1 {b['per_source'][sid]:.3f}")
    print(f"  micro F1 {f['micro_f1']:.3f} (source bootstrap 95% CI {f['ci95'][0]:.3f}-{f['ci95'][1]:.3f}); "
          f"baseline {b['micro_f1']:.3f}")


def cmd_onboard(sources: list[str], approve: bool, n: int, graph: ContentGraph | None = None) -> ContentGraph:
    graph = graph or ContentGraph()
    specs = {}
    for sid in sources:
        res = onboard(build_bundle(sid, n_sample=n, n_benign=int(n * 1.5)), graph, approve=approve)
        _print_onboard(res)
        specs[sid] = res.parser.best.draft
    _f1(sources, n, specs)
    return graph


def cmd_drift(graph: ContentGraph, n: int) -> None:
    sid, raw = "src-fw-03", "src_ip"
    v1 = build_bundle(sid, n_sample=n, n_benign=int(n * 1.5))
    v2 = build_bundle(sid, n_sample=n, n_benign=int(n * 1.5), variant="v2")
    spec = graph.props(graph.active_parser(sid))["spec"]
    drift = check_drift(graph, sid, parse_stats(spec, [ln.text for ln in v1.heldout]), [ln.text for ln in v2.dev])
    print(f"\n=== drift watchdog: {sid} (v2 sample renames {raw} -> source.address on part of the fleet) ===")
    if drift is None:
        print("  no drift")
        return
    print(f"  coverage {drift.coverage_before:.0%} -> {drift.coverage_after:.0%}")
    for f, (b, a) in drift.dropped_fields.items():
        print(f"  raw field {f}: presence {b:.0%} -> {a:.0%}")
    _print_impact(drift.impacted, sid, ", ".join(drift.dropped_fields))
    print(f"  {len({r.detection_id for r in drift.impacted})} detections across {len(drift.techniques)} "
          f"techniques: {', '.join(drift.techniques)}")
    rep = repair(graph, drift, v2, approve=True)
    print(f"\n  repair: parser {rep.parser_id} {rep.parser.status}; regression on impacted detections:")
    for det, report in rep.regression.items():
        print(f"    {det:<20} {report.outcome}")
    print(f"  patch ready for review: {rep.ready_for_review}; active parser now {graph.active_parser(sid)[1]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="foundry", description=__doc__)
    ap.add_argument("--lines", type=int, default=2000, help="sample lines per source (default 2000)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sources", help="list synthetic sources")
    o = sub.add_parser("onboard", help="onboard one source end to end")
    o.add_argument("source", choices=sorted(SOURCES))
    o.add_argument("--approve", action="store_true", help="approve artefacts that reach TESTS_PASSED")
    i = sub.add_parser("impact", help="onboard and approve a source, then run Q1 for a raw field")
    i.add_argument("source", choices=sorted(SOURCES))
    i.add_argument("raw_field")
    sub.add_parser("drift", help="seed the firewall source, then run the rename drift scenario")
    sub.add_parser("demo", help="onboard every source, show lineage, run the drift scenario")
    args = ap.parse_args(argv)

    print(f"regex backend: {BACKEND}")
    if args.cmd == "sources":
        for s in SOURCES.values():
            print(f"  {s.source_id:<15} {s.fmt:<12} {s.vendor} {s.product}")
    elif args.cmd == "onboard":
        cmd_onboard([args.source], args.approve, args.lines)
    elif args.cmd == "impact":
        g = cmd_onboard([args.source], True, args.lines)
        _print_impact(g.q1_impact(args.source, args.raw_field), args.source, args.raw_field)
    elif args.cmd == "drift":
        cmd_drift(cmd_onboard(["src-fw-03"], True, args.lines), args.lines)
    elif args.cmd == "demo":
        g = cmd_onboard(sorted(SOURCES), True, args.lines)
        print("\nQ3 lineage of D-aicode-01-asi02:")
        for path in g.q3_lineage("D-aicode-01-asi02"):
            print("  " + " -> ".join(path[:3]) + f" -MAPS_TO-> {path[3]} <-USES_FIELD- {path[4]}")
        print("\nQ6 choke-point raw fields:", ", ".join(f"{k} ({n})" for k, n in g.q6_chokepoints(5)))
        _print_impact(g.q1_impact("src-fw-03", "src_ip"), "src-fw-03", "src_ip")
        cmd_drift(g, args.lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())
