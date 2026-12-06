"""Sigma subset: selection maps and lists, modifiers contains/startswith/endswith/all,
and conditions with and/or/not, parentheses, `1 of x*`, `all of x*` and `them`.

Evaluation is pure Python over normalized (CIM) events; values are compared, never
spliced into a query.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

MODIFIERS = {"contains", "startswith", "endswith", "all"}


class SigmaError(ValueError):
    pass


@dataclass(frozen=True)
class Pred:
    field: str
    op: str                         # eq | contains | startswith | endswith
    values: tuple[Any, ...]
    all: bool = False


Selection = list[list[Pred]]        # OR of maps, each map an AND of predicates


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class Not:
    child: Any


@dataclass(frozen=True)
class And:
    children: tuple[Any, ...]


@dataclass(frozen=True)
class Or:
    children: tuple[Any, ...]


@dataclass(frozen=True)
class Quant:
    kind: str                       # "1" | "all"
    pattern: str


@dataclass
class SigmaRule:
    title: str
    rule_id: str
    product: str
    selections: dict[str, Selection]
    condition: Any
    technique: str | None = None
    description: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def fields(self) -> set[str]:
        return {p.field for sel in self.selections.values() for m in sel for p in m}

    def matches(self, event: dict[str, Any]) -> bool:
        return _eval(self.condition, self, event)


def norm(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).lower()


def value_matches(op: str, actual: Any, expected: Any) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    a, e = norm(actual), norm(expected)
    if op == "eq":
        return a == e
    if op == "contains":
        return e in a
    if op == "startswith":
        return a.startswith(e)
    if op == "endswith":
        return a.endswith(e)
    raise SigmaError(f"unsupported operator {op}")


def pred_matches(p: Pred, event: dict[str, Any]) -> bool:
    actual = event.get(p.field)
    hits = (value_matches(p.op, actual, v) for v in p.values)
    return all(hits) if p.all else any(hits)


def selection_matches(sel: Selection, event: dict[str, Any]) -> bool:
    return any(all(pred_matches(p, event) for p in m) for m in sel)


def expand_quant(q: Quant, rule: SigmaRule) -> list[str]:
    names = sorted(rule.selections)
    if q.pattern != "them":
        names = [n for n in names if fnmatch.fnmatchcase(n, q.pattern)]
    if not names:
        raise SigmaError(f"'{q.kind} of {q.pattern}' matches no selection")
    return names


def _eval(node: Any, rule: SigmaRule, event: dict[str, Any]) -> bool:
    if isinstance(node, Ref):
        return selection_matches(rule.selections[node.name], event)
    if isinstance(node, Not):
        return not _eval(node.child, rule, event)
    if isinstance(node, And):
        return all(_eval(c, rule, event) for c in node.children)
    if isinstance(node, Or):
        return any(_eval(c, rule, event) for c in node.children)
    if isinstance(node, Quant):
        hits = (selection_matches(rule.selections[n], event) for n in expand_quant(node, rule))
        return any(hits) if node.kind == "1" else all(hits)
    raise SigmaError(f"bad node {node!r}")


_TOKENS = re.compile(r"\s*(\(|\)|\b1 of\b|\ball of\b|\band\b|\bor\b|\bnot\b|[A-Za-z_*][A-Za-z0-9_*]*)")


def parse_condition(text: str) -> Any:
    tokens, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKENS.match(text, pos)
        if not m or m.end() == pos:
            raise SigmaError(f"cannot parse condition at: {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    i = 0

    def peek() -> str | None:
        return tokens[i] if i < len(tokens) else None

    def take() -> str:
        nonlocal i
        i += 1
        return tokens[i - 1]

    def p_or() -> Any:
        items = [p_and()]
        while peek() == "or":
            take()
            items.append(p_and())
        return items[0] if len(items) == 1 else Or(tuple(items))

    def p_and() -> Any:
        items = [p_not()]
        while peek() == "and":
            take()
            items.append(p_not())
        return items[0] if len(items) == 1 else And(tuple(items))

    def p_not() -> Any:
        if peek() == "not":
            take()
            return Not(p_not())
        return p_atom()

    def p_atom() -> Any:
        tok = peek()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        take()
        if tok == "(":
            node = p_or()
            if peek() != ")":
                raise SigmaError("missing )")
            take()
            return node
        if tok in ("1 of", "all of"):
            target = peek()
            if target is None or target in ("(", ")", "and", "or", "not"):
                raise SigmaError(f"'{tok}' needs a selection pattern")
            take()
            return Quant(tok.split()[0], target)
        if tok in (")", "and", "or", "not"):
            raise SigmaError(f"unexpected {tok!r}")
        return Ref(tok)

    node = p_or()
    if i != len(tokens):
        raise SigmaError(f"trailing tokens: {tokens[i:]}")
    return node


def _parse_selection(name: str, body: Any) -> Selection:
    maps = body if isinstance(body, list) else [body]
    out: Selection = []
    for m in maps:
        if not isinstance(m, dict):
            raise SigmaError(f"selection {name}: keyword lists are not supported")
        preds = []
        for key, value in m.items():
            fld, *mods = str(key).split("|")
            unknown = set(mods) - MODIFIERS
            if unknown:
                raise SigmaError(f"selection {name}: unsupported modifier {sorted(unknown)}")
            ops = [x for x in mods if x != "all"]
            if len(ops) > 1:
                raise SigmaError(f"selection {name}: more than one operator on {fld}")
            values = tuple(value) if isinstance(value, list) else (value,)
            if not values:
                raise SigmaError(f"selection {name}: empty value list for {fld}")
            preds.append(Pred(fld, ops[0] if ops else "eq", values, "all" in mods))
        out.append(preds)
    return out


def _refs(node: Any) -> set[str]:
    if isinstance(node, Ref):
        return {node.name}
    if isinstance(node, Not):
        return _refs(node.child)
    if isinstance(node, And | Or):
        return set().union(*(_refs(c) for c in node.children))
    return set()


def parse_rule(text_or_dict: str | dict[str, Any]) -> SigmaRule:
    """Parse and validate a Sigma rule from YAML text or a dict."""
    doc = yaml.safe_load(text_or_dict) if isinstance(text_or_dict, str) else text_or_dict
    if not isinstance(doc, dict):
        raise SigmaError("rule must be a mapping")
    for key in ("title", "logsource", "detection"):
        if key not in doc:
            raise SigmaError(f"missing {key}")
    det = dict(doc["detection"])
    cond = det.pop("condition", None)
    if not isinstance(cond, str):
        raise SigmaError("detection.condition must be a single string")
    if not det:
        raise SigmaError("no selections")
    selections = {name: _parse_selection(name, body) for name, body in det.items()}
    node = parse_condition(cond)
    missing = _refs(node) - set(selections)
    if missing:
        raise SigmaError(f"condition references unknown selections {sorted(missing)}")
    technique = doc.get("technique")
    if not technique:
        tags = [t for t in doc.get("tags", []) if str(t).startswith(("attack.t", "owasp.asi"))]
        technique = tags[0].split(".", 1)[1].upper() if tags else None
    rule = SigmaRule(str(doc["title"]), str(doc.get("id", "")), str(doc["logsource"].get("product", "")),
                     selections, node, technique, str(doc.get("description", "")), doc)
    _validate_quants(node, rule)
    return rule


def _validate_quants(node: Any, rule: SigmaRule) -> None:
    if isinstance(node, Quant):
        expand_quant(node, rule)
    elif isinstance(node, Not):
        _validate_quants(node.child, rule)
    elif isinstance(node, And | Or):
        for c in node.children:
            _validate_quants(c, rule)
