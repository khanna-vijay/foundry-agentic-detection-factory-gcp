"""Mutation operators for parser specs and Sigma rules (design Section 10.4).

A mutant is a small, plausible fault. The mutation score of a test suite is the share of
non-equivalent mutants that make at least one test fail.
"""
from __future__ import annotations

import copy
import re
from dataclasses import replace
from typing import Any

from .sigma_eval import And, Not, Or, Pred, Quant, Ref, SigmaRule

_NAMED = re.compile(r"\(\?P<([A-Za-z_][A-Za-z0-9_]*)>")
_GROK_FIELD = re.compile(r"%\{([A-Z0-9_]+):([A-Za-z_][A-Za-z0-9_.]*)\}")
_WIDEN = [(r"\d", r"\S"), (r"\w", r"\S"), ("%{INT", "%{NOTSPACE"), ("%{WORD", "%{NOTSPACE"),
          ("%{IP", "%{NOTSPACE")]


def spec_mutants(spec: dict[str, Any], limit: int = 60) -> list[tuple[str, dict[str, Any]]]:
    out: list[tuple[str, dict[str, Any]]] = []

    def add(label: str, i: int | None = None, **changes: Any) -> None:
        m = copy.deepcopy(spec)
        if i is not None:
            m["rules"][i].update(changes)
        out.append((label, m))

    for i, rule in enumerate(spec["rules"]):
        rtype, pat = rule["type"], rule.get("pattern", "")
        if rtype == "regex":
            names = _NAMED.findall(pat)
            for n in names:
                add(f"drop group {n}", i, pattern=pat.replace(f"(?P<{n}>", "(?:", 1))
            if len(names) >= 2:
                a, b = names[0], names[1]
                swapped = pat.replace(f"<{a}>", "<__a__>").replace(f"<{b}>", f"<{a}>").replace("<__a__>", f"<{b}>")
                add(f"swap groups {a}/{b}", i, pattern=swapped)
        if rtype == "grok":
            fields = _GROK_FIELD.findall(pat)
            for kind, f in fields:
                add(f"drop group {f}", i, pattern=pat.replace(f"%{{{kind}:{f}}}", f"%{{{kind}}}", 1))
            if len(fields) >= 2:
                (ka, a), (kb, b) = fields[0], fields[1]
                swapped = pat.replace(f"%{{{ka}:{a}}}", "\0").replace(f"%{{{kb}:{b}}}", f"%{{{kb}:{a}}}")
                add(f"swap groups {a}/{b}", i, pattern=swapped.replace("\0", f"%{{{ka}:{b}}}"))
        if rtype in ("regex", "grok"):
            for old, new in _WIDEN:
                if old in pat:
                    add(f"widen {old}", i, pattern=pat.replace(old, new, 1))
        if rtype == "json":
            for name, path in rule.get("paths", {}).items():
                paths = dict(rule["paths"], **{name: path + "x"})
                add(f"jsonpath key {name}", i, paths=paths)
        if rtype == "kv":
            add("shift pair delimiter", i, pair_sep="," if rule.get("pair_sep", " ") != "," else ";")
            keys = rule.get("keys") or {}
            for k in keys:
                add(f"drop key {k}", i, keys={kk: v for kk, v in keys.items() if kk != k})
            if len(keys) >= 2:
                (k1, v1), (k2, v2) = list(keys.items())[:2]
                add(f"swap keys {k1}/{k2}", i, keys=dict(keys, **{k1: v2, k2: v1}))
        if rtype == "csv":
            add("shift delimiter", i, delimiter=";" if rule.get("delimiter", ",") != ";" else ",")
            cols = list(rule["columns"])
            for j in range(len(cols) - 1):
                sw = cols[:]
                sw[j], sw[j + 1] = sw[j + 1], sw[j]
                add(f"swap columns {cols[j]}/{cols[j + 1]}", i, columns=sw)
    for name, t in (spec.get("types") or {}).items():
        if t != "string":
            m = copy.deepcopy(spec)
            m["types"][name] = "string"
            out.append((f"type {name}->string", m))
    return out[:limit]


def _map_nodes(node: Any, fn) -> list[Any]:
    """All variants of `node` produced by applying `fn` at exactly one position."""
    variants = list(fn(node))
    if isinstance(node, Not):
        variants += [Not(v) for v in _map_nodes(node.child, fn)]
    elif isinstance(node, And | Or):
        cls = type(node)
        for i, child in enumerate(node.children):
            for v in _map_nodes(child, fn):
                variants.append(cls(node.children[:i] + (v,) + node.children[i + 1:]))
    return variants


def _cond_ops(node: Any) -> list[Any]:
    out: list[Any] = []
    if isinstance(node, Ref):
        out.append(Not(node))                                     # negate a selection
    if isinstance(node, Not) and isinstance(node.child, Ref):
        out.append(node.child)                                    # drop a negation
    if isinstance(node, And | Or) and len(node.children) >= 2:
        for i in range(len(node.children)):                       # drop a selection
            rest = node.children[:i] + node.children[i + 1:]
            out.append(rest[0] if len(rest) == 1 else type(node)(rest))
    if isinstance(node, Quant):
        out.append(Quant("all" if node.kind == "1" else "1", node.pattern))
    return out


_MOD_SWAP = {"contains": "startswith", "startswith": "contains", "endswith": "contains"}


def sigma_mutants(rule: SigmaRule) -> list[tuple[str, SigmaRule]]:
    out = [(f"condition {i}", replace(rule, condition=c))
           for i, c in enumerate(_map_nodes(rule.condition, _cond_ops))]
    for name, sel in rule.selections.items():
        for mi, m in enumerate(sel):
            for pi, p in enumerate(m):
                def put(new_map: list[Pred], mi=mi, name=name, sel=sel) -> SigmaRule:
                    sels = dict(rule.selections)
                    sels[name] = [*sel[:mi], new_map, *sel[mi + 1:]]
                    return replace(rule, selections=sels)
                if len(m) > 1:
                    out.append((f"drop {name}.{p.field}", put(m[:pi] + m[pi + 1:])))
                if p.op in _MOD_SWAP:
                    out.append((f"modifier {name}.{p.field}", put([*m[:pi], replace(p, op=_MOD_SWAP[p.op]),
                                                                   *m[pi + 1:]])))
                for vi, v in enumerate(p.values):
                    vals = p.values[:vi] + (f"{v}_mut",) + p.values[vi + 1:]
                    out.append((f"value {name}.{p.field}[{vi}]", put([*m[:pi], replace(p, values=vals),
                                                                      *m[pi + 1:]])))
    return out

