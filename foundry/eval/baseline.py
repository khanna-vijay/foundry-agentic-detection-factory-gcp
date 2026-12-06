"""Deterministic, model-free baseline parser stack for E1 (design Section 10.8).

JSON flattening and a key-value splitter. It has no answer for syslog headers, mixed
syslog+JSON lines or headerless CSV, which is where an inferred spec should earn its keep.
"""
from __future__ import annotations

import json
import re
from typing import Any

_KV = re.compile(r'([\w.]+)=("[^"]*"|\S+)')


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            out.update(_flatten(v, f"{prefix}{k}."))
        return out
    return {prefix[:-1]: obj}


def baseline_parse(line: str) -> dict[str, Any]:
    try:
        doc = json.loads(line)
        if isinstance(doc, dict):
            return _flatten(doc)
    except ValueError:
        pass
    pairs = _KV.findall(line)
    if len(pairs) >= 3:
        return {k: v.strip('"') for k, v in pairs}
    return {}
