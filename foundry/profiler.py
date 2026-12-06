"""Deterministic format sniffing and profiling of development lines (design Section 8.2)."""
from __future__ import annotations

import csv
import json
import re
from collections import Counter
from typing import Any

from .datagen.splits import token_shape

_SYSLOG = re.compile(r"^(<\d{1,3}>)?\d{4}-\d{2}-\d{2}T\S+ \S+ [\w.-]+\[\d+\]: ")
_KV = re.compile(r"\b[\w.]+=(\"[^\"]*\"|\S+)")


def _is_json(line: str) -> bool:
    try:
        return isinstance(json.loads(line), dict)
    except ValueError:
        return False


def sniff_format(lines: list[str]) -> str:
    """Ordered detectors: JSON lines, syslog (+JSON payload), key-value, CSV, otherwise text."""
    sample = [ln for ln in lines[:200] if ln.strip()]
    if not sample:
        return "text"

    def share(pred) -> float:
        return sum(1 for ln in sample if pred(ln)) / len(sample)

    if share(_is_json) > 0.9:
        return "json"
    if share(lambda ln: bool(_SYSLOG.match(ln))) > 0.9:
        return "syslog+json" if share(lambda ln: ln.rstrip().endswith("}")) > 0.9 else "syslog"
    if share(lambda ln: len(_KV.findall(ln)) >= 3) > 0.9:
        return "kv"
    widths = Counter(len(next(csv.reader([ln]))) for ln in sample)
    width, count = widths.most_common(1)[0]
    if width >= 3 and count / len(sample) > 0.9:
        return "csv"
    return "text"


def json_key_paths(obj: Any, prefix: str = "$") -> list[str]:
    if isinstance(obj, dict):
        return [p for k, v in obj.items() for p in json_key_paths(v, f"{prefix}.{k}")]
    return [prefix]


def profile(lines: list[str]) -> dict[str, Any]:
    fmt = sniff_format(lines)
    shapes = Counter(token_shape(ln, 4) for ln in lines)
    prof: dict[str, Any] = {"format": fmt, "lines": len(lines), "top_shapes": shapes.most_common(5)}
    if fmt == "json":
        keys = Counter(p for ln in lines[:500] for p in json_key_paths(json.loads(ln)))
        prof["json_paths"] = {k: round(v / min(len(lines), 500), 3) for k, v in keys.most_common()}
    if fmt == "kv":
        keys = Counter(m.split("=", 1)[0] for ln in lines[:500] for m in re.findall(r"\b[\w.]+=", ln))
        prof["kv_keys"] = dict(keys.most_common())
    return prof
