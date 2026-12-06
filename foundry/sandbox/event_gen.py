"""Generate positive and near-miss test events from a Sigma condition (design Section 10.4).

The condition is normalized to disjunctive normal form over literals. Each conjunct
yields a positive event built on a real development event; each literal yields a
near-miss in which exactly that literal is flipped by the smallest change. Near-misses
that still satisfy some other conjunct are discarded.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass
from typing import Any

from .sigma_eval import And, Not, Or, Pred, Quant, Ref, SigmaError, SigmaRule, expand_quant, value_matches

MAX_CONJUNCTS = 128


@dataclass(frozen=True)
class Lit:
    field: str
    op: str
    value: Any
    negated: bool = False

    def holds(self, event: dict[str, Any]) -> bool:
        return value_matches(self.op, event.get(self.field), self.value) != self.negated

    def flip(self) -> Lit:
        return Lit(self.field, self.op, self.value, not self.negated)


Conjunct = tuple[Lit, ...]


def _pred_formula(p: Pred) -> Any:
    lits = [Lit(p.field, p.op, v) for v in p.values]
    return ("and" if p.all else "or", lits)


def _formula(node: Any, rule: SigmaRule) -> Any:
    if isinstance(node, Ref):
        sel = rule.selections[node.name]
        return ("or", [("and", [_pred_formula(p) for p in m]) for m in sel])
    if isinstance(node, Not):
        return ("not", _formula(node.child, rule))
    if isinstance(node, And | Or):
        return ("and" if isinstance(node, And) else "or", [_formula(c, rule) for c in node.children])
    if isinstance(node, Quant):
        refs = [Ref(n) for n in expand_quant(node, rule)]
        return ("or" if node.kind == "1" else "and", [_formula(r, rule) for r in refs])
    raise SigmaError(f"bad node {node!r}")


def _dnf(f: Any, negate: bool = False) -> list[Conjunct]:
    if isinstance(f, Lit):
        return [(f.flip(),)] if negate else [(f,)]
    op, children = f
    if op == "not":
        return _dnf(children, not negate)
    if negate:
        op = "or" if op == "and" else "and"
    parts = [_dnf(c, negate) for c in children]
    if op == "or":
        return [c for p in parts for c in p]
    out: list[Conjunct] = [()]
    for p in parts:
        out = [a + b for a, b in itertools.product(out, p)]
        if len(out) > MAX_CONJUNCTS:
            raise SigmaError("condition too large to expand")
    return out


def to_dnf(rule: SigmaRule) -> list[Conjunct]:
    """DNF of the rule; contradictory conjuncts are dropped later when no event satisfies them."""
    seen, out = set(), []
    for conj in _dnf(_formula(rule.condition, rule)):
        key = tuple(sorted(set(conj), key=repr))
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def dnf_holds(dnf: list[Conjunct], event: dict[str, Any]) -> bool:
    return any(all(lit.holds(event) for lit in conj) for conj in dnf)


def _satisfy(op: str, value: Any, current: Any) -> Any:
    if value is None:
        return None
    if op == "eq":
        return value
    base = "" if current is None else str(current)
    if op == "startswith":
        return base if value_matches(op, base, value) else f"{value}{base}"
    if op == "endswith":
        return base if value_matches(op, base, value) else f"{base}{value}"
    return base if value_matches(op, base, value) else f"{value}{base}"


def _violate(lit: Lit, current: Any) -> list[Any]:
    """Smallest changes that make `lit` (non-negated) false."""
    if lit.value is None:
        return ["present"]
    s, v = ("" if current is None else str(current)), str(lit.value)
    if lit.op == "startswith":
        return [f"x{s}"]
    if lit.op == "endswith":
        return [f"{s}x"]
    if lit.op == "contains":
        mangled = v[:-1] + ("_" if v[-1:] != "_" else "-")
        return [s.lower().replace(v.lower(), mangled), mangled]
    return [f"{v}-x", None]


class EventGenerator:
    def __init__(self, rule: SigmaRule, base_events: list[dict[str, Any]]):
        self.rule = rule
        self.dnf = to_dnf(rule)
        self.base = base_events or [{}]
        self.vocab: dict[str, list[Any]] = {}
        for ev in self.base:
            for k, val in ev.items():
                bucket = self.vocab.setdefault(k, [])
                if val not in bucket and len(bucket) < 50:
                    bucket.append(val)

    def _build(self, conj: Conjunct, base: dict[str, Any]) -> dict[str, Any] | None:
        ev = dict(base)
        for lit in (x for x in conj if not x.negated):
            val = _satisfy(lit.op, lit.value, ev.get(lit.field))
            if val is None:
                ev.pop(lit.field, None)
            else:
                ev[lit.field] = val
        for lit in (x for x in conj if x.negated):
            if lit.holds(ev):
                continue
            pool = [*self.vocab.get(lit.field, []), "zz-synthetic", None]
            for cand in pool:
                trial = dict(ev)
                if cand is None:
                    trial.pop(lit.field, None)
                else:
                    trial[lit.field] = cand
                if all(x.holds(trial) for x in conj):
                    ev = trial
                    break
        return ev if all(x.holds(ev) for x in conj) else None

    def positives(self) -> list[dict[str, Any]]:
        out = []
        for i, conj in enumerate(self.dnf):
            ev = self._build(conj, self.base[i % len(self.base)])
            if ev is not None and self.rule.matches(ev):
                out.append(ev)
        return out

    def near_misses(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for i, conj in enumerate(self.dnf):
            pos = self._build(conj, self.base[i % len(self.base)])
            if pos is None:
                continue
            for lit in conj:
                if lit.negated:      # hit the exclusion: make the negated literal true
                    cands = [_satisfy(lit.op, lit.value, pos.get(lit.field))]
                else:
                    cands = [*(v for v in self.vocab.get(lit.field, []) if not lit.holds({lit.field: v})),
                             *_violate(lit, pos.get(lit.field))]
                for cand in cands:
                    ev = dict(pos)
                    if cand is None:
                        ev.pop(lit.field, None)
                    else:
                        ev[lit.field] = cand
                    if not dnf_holds(self.dnf, ev) and ev not in out:
                        out.append(ev)
                        break
        return out
