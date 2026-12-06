"""Interpret a declarative ParserSpec (design Section 8.5). Specs are data; nothing is executed.

Rule types: `regex` (RE2 subset), `grok`, `json` (JSONPath subset), `kv`, `csv`.
Each rule reads `from` (default `_raw`, the whole line) and writes fields. A field that
another rule consumes via `from` is intermediate and is not emitted as a raw field.
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..cim import CIM_FIELDS, VALUE_TYPES, TypeErrorValue, coerce
from ..config import MAPPING_MIN_CONFIDENCE
from . import jsonpath
from .grok import field_name, grok_to_regex
from .re2compat import SpecError, compile_pattern

RULE_TYPES = {"regex", "grok", "json", "kv", "csv"}
RAW = "_raw"


@dataclass
class ParsedLine:
    fields: dict[str, Any]
    matched: bool
    typed: int = 0
    type_errors: list[str] = field(default_factory=list)


def validate_spec(spec: dict[str, Any]) -> list[str]:
    """Schema and safety checks. Returns a list of problems (empty means valid)."""
    errors: list[str] = []
    for key in ("source_id", "format", "rules", "cim_map"):
        if key not in spec:
            errors.append(f"missing {key}")
    rules = spec.get("rules") or []
    if not rules:
        errors.append("no rules")
    for i, rule in enumerate(rules):
        rtype = rule.get("type")
        if rtype not in RULE_TYPES:
            errors.append(f"rule {i}: unknown type {rtype!r}")
            continue
        try:
            _compile_rule(rule)
        except SpecError as exc:
            errors.append(f"rule {i} ({rule.get('name', rtype)}): {exc}")
    for name, t in (spec.get("types") or {}).items():
        if t not in VALUE_TYPES:
            errors.append(f"type of {name}: unknown {t!r}")
    for m in spec.get("cim_map") or []:
        if m.get("cim") not in CIM_FIELDS:
            errors.append(f"cim_map: unknown CIM field {m.get('cim')!r}")
    return errors


def _compile_rule(rule: dict[str, Any]) -> Any:
    rtype = rule["type"]
    if rtype in ("regex", "grok"):
        pattern = rule.get("pattern", "")
        return compile_pattern(grok_to_regex(pattern) if rtype == "grok" else pattern)
    if rtype == "json":
        return {name: jsonpath.parse_path(p) for name, p in (rule.get("paths") or {}).items()}
    if rtype == "kv":
        ps, ks = rule.get("pair_sep", " "), rule.get("kv_sep", "=")
        if not ps or not ks or len(ps) > 3 or len(ks) > 3:
            raise SpecError("kv separators must be 1-3 characters")
        p, k = re.escape(ps), re.escape(ks)
        return compile_pattern(f'([^{k}{p}]+){k}("[^"]*"|[^{p}]*)')
    if rtype == "csv":
        if len(rule.get("delimiter", ",")) != 1 or not rule.get("columns"):
            raise SpecError("csv needs a one-character delimiter and columns")
        return None
    raise SpecError(f"unknown rule type {rtype}")


class SpecRunner:
    """Compiled, reusable interpreter for one spec."""

    def __init__(self, spec: dict[str, Any]):
        errors = validate_spec(spec)
        if errors:
            raise SpecError("; ".join(errors))
        self.spec = spec
        self.rules = [(r, _compile_rule(r)) for r in spec["rules"]]
        self.types: dict[str, str] = dict(spec.get("types") or {})
        self.consumed = {r.get("from") for r in spec["rules"] if r.get("from", RAW) != RAW}

    def parse(self, line: str) -> ParsedLine:
        values: dict[str, Any] = {RAW: line}
        matched = True
        for rule, compiled in self.rules:
            ok = self._apply(rule, compiled, values)
            if not ok and not rule.get("optional"):
                matched = False
        out = {k: v for k, v in values.items() if k != RAW and k not in self.consumed}
        result = ParsedLine(out, matched)
        for name, tname in self.types.items():
            if name in out:
                result.typed += 1
                try:
                    out[name] = coerce(out[name], tname)
                except TypeErrorValue as exc:
                    result.type_errors.append(f"{name}: {exc}")
        return result

    def _apply(self, rule: dict[str, Any], compiled: Any, values: dict[str, Any]) -> bool:
        src = values.get(rule.get("from", RAW))
        if not isinstance(src, str):
            return False
        rtype = rule["type"]
        got: dict[str, Any] = {}
        if rtype in ("regex", "grok"):
            m = compiled.search(src)
            if not m:
                return False
            got = {field_name(k): v for k, v in m.groupdict().items() if v is not None}
        elif rtype == "json":
            try:
                doc = json.loads(src)
            except ValueError:
                return False
            if not isinstance(doc, dict):
                return False
            for name, steps in compiled.items():
                v = jsonpath.resolve(doc, steps)
                if not jsonpath.is_missing(v) and v is not None:
                    got[name] = v
        elif rtype == "kv":
            pairs = {k.strip(): v.strip('"') for k, v in compiled.findall(src)}
            keys = rule.get("keys")
            got = {keys[k]: v for k, v in pairs.items() if k in keys} if keys else pairs
        elif rtype == "csv":
            row = next(csv.reader([src], delimiter=rule.get("delimiter", ",")), [])
            if len(row) != len(rule["columns"]):
                return False
            got = {c: v for c, v in zip(rule["columns"], row, strict=True) if c and c != "_"}
        if any(r not in got for r in rule.get("required", [])):
            values.update(got)
            return False
        values.update(got)
        return bool(got) or rtype == "json"


def to_cim(fields: dict[str, Any], cim_map: list[dict[str, Any]],
           min_confidence: float = MAPPING_MIN_CONFIDENCE) -> dict[str, Any]:
    """Project raw fields onto CIM names. Low-confidence mappings count only once approved."""
    out: dict[str, Any] = {}
    for m in cim_map:
        if m["raw"] in fields and (m.get("confidence", 1.0) >= min_confidence or m.get("approved")):
            out.setdefault(m["cim"], fields[m["raw"]])
    return out


def raw_fields(spec: dict[str, Any]) -> dict[str, str]:
    """Raw field names the spec can emit, with their declared types (default string)."""
    names: set[str] = set()
    consumed = {r.get("from") for r in spec["rules"] if r.get("from", RAW) != RAW}
    for rule in spec["rules"]:
        rtype = rule["type"]
        if rtype in ("regex", "grok"):
            names |= {field_name(g) for g in _compile_rule(rule).groupindex}
        elif rtype == "json":
            names |= set(rule.get("paths") or {})
        elif rtype == "kv":
            names |= set((rule.get("keys") or {}).values())
        elif rtype == "csv":
            names |= {c for c in rule["columns"] if c and c != "_"}
    types = spec.get("types") or {}
    return {n: types.get(n, "string") for n in sorted(names - consumed)}
