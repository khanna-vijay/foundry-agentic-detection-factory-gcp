"""In-memory ContentGraph mirroring the Spanner property graph (design Section 9.3).

Nodes: LogSource, Parser, RawField, CimField, Detection, Technique.
Edges: HAS_PARSER, EXTRACTS, MAPS_TO, USES_FIELD, APPLIES_TO, DETECTS, NEAR_DUPLICATE.
Query methods follow the GQL in spanner/queries/ so results can be compared one to one.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Any

from .cim import CIM_FIELDS
from .sandbox.gates import Status
from .sandbox.spec_runner import raw_fields

Key = tuple[str, str]


@dataclass(frozen=True)
class ImpactRow:
    detection_id: str
    title: str
    cim_name: str
    technique_id: str
    framework: str


class ContentGraph:
    def __init__(self) -> None:
        self.nodes: dict[Key, dict[str, Any]] = {}
        self.out: dict[tuple[str, Key], set[Key]] = defaultdict(set)
        self.inc: dict[tuple[str, Key], set[Key]] = defaultdict(set)
        self.edge_props: dict[tuple[str, Key, Key], dict[str, Any]] = {}
        for name, (t, desc) in CIM_FIELDS.items():
            self.node("CimField", name, type=t, description=desc)

    # --- primitives -------------------------------------------------------
    def node(self, label: str, node_id: str, **props: Any) -> Key:
        key = (label, node_id)
        self.nodes.setdefault(key, {}).update(props)
        return key

    def edge(self, label: str, src: Key, dst: Key, **props: Any) -> None:
        self.out[(label, src)].add(dst)
        self.inc[(label, dst)].add(src)
        self.edge_props[(label, src, dst)] = props

    def props(self, key: Key) -> dict[str, Any]:
        return self.nodes[key]

    def _out(self, label: str, key: Key) -> set[Key]:
        return self.out.get((label, key), set())

    def _in(self, label: str, key: Key) -> set[Key]:
        return self.inc.get((label, key), set())

    # --- writes (one "transaction" each) ------------------------------------
    def add_source(self, source_id: str, **props: Any) -> None:
        self.node("LogSource", source_id, **props)

    def add_technique(self, technique_id: str, framework: str, name: str = "", tactic: str = "") -> None:
        self.node("Technique", technique_id, framework=framework, name=name, tactic=tactic)

    def record_parser(self, source_id: str, spec: dict[str, Any], status: Status, **metrics: Any) -> str:
        version = len(self._out("HAS_PARSER", ("LogSource", source_id))) + 1
        pid = f"P-{source_id}-v{version}"
        p = self.node("Parser", pid, source_id=source_id, version=version, spec=spec, status=str(status), **metrics)
        self.edge("HAS_PARSER", ("LogSource", source_id), p)
        for raw, rtype in raw_fields(spec).items():
            rf = self.node("RawField", f"{source_id}:{raw}", source_id=source_id, raw_name=raw, type=rtype)
            self.edge("EXTRACTS", p, rf, type=rtype)
        for m in spec.get("cim_map", []):
            rf = ("RawField", f"{source_id}:{m['raw']}")
            if rf in self.nodes:
                self.edge("MAPS_TO", rf, ("CimField", m["cim"]), confidence=m.get("confidence", 1.0),
                          method="agent", approved=False)
        return pid

    def record_detection(self, rule_id: str, title: str, description: str, sigma: str, cim_fields: set[str],
                         source_id: str, technique_id: str | None, status: Status, **metrics: Any) -> None:
        d = self.node("Detection", rule_id, title=title, description=description, sigma=sigma,
                      status=str(status), origin="foundry", **metrics)
        for f in cim_fields:
            self.edge("USES_FIELD", d, self.node("CimField", f))
        self.edge("APPLIES_TO", d, ("LogSource", source_id))
        if technique_id:
            self.edge("DETECTS", d, self.node("Technique", technique_id))

    def approve_parser(self, parser_id: str, approver: str) -> None:
        p = ("Parser", parser_id)
        source = ("LogSource", self.props(p)["source_id"])
        for other in self._out("HAS_PARSER", source):
            if self.props(other)["status"] == Status.ACTIVE:
                self.props(other)["status"] = str(Status.RETIRED)
        self.props(p).update(status=str(Status.ACTIVE), approved_by=approver)

    def approve_detection(self, detection_id: str, approver: str) -> None:
        self.props(("Detection", detection_id)).update(status=str(Status.APPROVED), approved_by=approver)

    def add_near_duplicate(self, a: str, b: str, distance: float, field_jaccard: float) -> None:
        self.edge("NEAR_DUPLICATE", ("Detection", a), ("Detection", b), distance=distance,
                  field_jaccard=field_jaccard, decision="flagged")

    # --- queries ------------------------------------------------------------
    def active_parser(self, source_id: str) -> Key | None:
        for p in self._out("HAS_PARSER", ("LogSource", source_id)):
            if self.props(p)["status"] == Status.ACTIVE:
                return p
        return None

    def q1_impact(self, source_id: str, raw_name: str) -> list[ImpactRow]:
        """Approved detections scoped to the source that depend on a CIM field fed by this raw field."""
        s = ("LogSource", source_id)
        p = self.active_parser(source_id)
        rows = set()
        if p is None:
            return []
        for rf in self._out("EXTRACTS", p):
            if self.props(rf)["raw_name"] != raw_name:
                continue
            for cf in self._out("MAPS_TO", rf):
                for d in self._in("USES_FIELD", cf):
                    dp = self.props(d)
                    if dp["status"] != Status.APPROVED or s not in self._out("APPLIES_TO", d):
                        continue
                    for t in self._out("DETECTS", d):
                        rows.add(ImpactRow(d[1], dp["title"], cf[1], t[1], self.props(t).get("framework", "")))
        return sorted(rows, key=lambda r: (r.technique_id, r.detection_id))

    def q2_coverage_gaps(self, source_id: str, candidates: list[str]) -> list[str]:
        s = ("LogSource", source_id)
        covered = {t[1] for d in self._in("APPLIES_TO", s) if self.props(d)["status"] == Status.APPROVED
                   for t in self._out("DETECTS", d)}
        return sorted(t for t in candidates if t not in covered)

    def q3_lineage(self, detection_id: str) -> list[list[str]]:
        """Paths detection -> CIM field <- raw field <- active parser <- source, as node ids."""
        d = ("Detection", detection_id)
        paths = []
        for s in self._out("APPLIES_TO", d):
            p = self.active_parser(s[1])
            if p is None:
                continue
            for cf in sorted(self._out("USES_FIELD", d)):
                for rf in sorted(self._in("MAPS_TO", cf)):
                    if rf in self._out("EXTRACTS", p):
                        paths.append([s[1], p[1], rf[1], cf[1], detection_id])
        return paths

    def q4_near_duplicates(self, detection_id: str, max_hops: int = 3) -> set[str]:
        seen, frontier = {("Detection", detection_id)}, {("Detection", detection_id)}
        for _ in range(max_hops):
            nxt = set()
            for k in frontier:
                nxt |= self._out("NEAR_DUPLICATE", k) | self._in("NEAR_DUPLICATE", k)
            frontier = nxt - seen
            seen |= frontier
        return {k[1] for k in seen} - {detection_id}

    def q6_chokepoints(self, limit: int = 20) -> list[tuple[str, int]]:
        """Raw fields on which the most approved detections depend."""
        counts: Counter[str] = Counter()
        for key in [k for k in self.nodes if k[0] == "LogSource"]:
            p = self.active_parser(key[1])
            if p is None:
                continue
            for rf in self._out("EXTRACTS", p):
                n = len({r.detection_id for r in self.q1_impact(key[1], self.props(rf)["raw_name"])})
                if n:
                    counts[rf[1]] = n
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]

    def detections(self, status: Status | None = None) -> list[str]:
        return sorted(k[1] for k, v in self.nodes.items()
                      if k[0] == "Detection" and (status is None or v["status"] == status))
