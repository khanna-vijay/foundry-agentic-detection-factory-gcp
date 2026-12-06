"""JSONPath subset: `$.a.b`, `$.a[0]`, `$['key with space']`. No filters, wildcards or recursion."""
from __future__ import annotations

import re

from .re2compat import SpecError

_TOKEN = re.compile(r"\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d+)\]|\['([^']+)'\]")
_MISSING = object()


def parse_path(path: str) -> list[str | int]:
    if not path.startswith("$"):
        raise SpecError(f"JSONPath must start with $: {path}")
    if any(tok in path for tok in ("?(", "*", "..")):
        raise SpecError(f"JSONPath filters, wildcards and recursion are not supported: {path}")
    steps: list[str | int] = []
    pos = 1
    while pos < len(path):
        m = _TOKEN.match(path, pos)
        if not m:
            raise SpecError(f"bad JSONPath at offset {pos}: {path}")
        steps.append(int(m.group(2)) if m.group(2) else (m.group(1) or m.group(3)))
        pos = m.end()
    return steps


def resolve(doc: object, steps: list[str | int]) -> object:
    cur = doc
    for step in steps:
        in_list = isinstance(step, int) and isinstance(cur, list) and step < len(cur)
        in_dict = isinstance(step, str) and isinstance(cur, dict) and step in cur
        if not (in_list or in_dict):
            return _MISSING
        cur = cur[step]
    return cur


def is_missing(value: object) -> bool:
    return value is _MISSING
