"""Deterministic stand-ins for the three LLM agents, backed by the content/ library.

They behave like a reasonable author: the Parser Agent's first draft for some sources
is incomplete and is fixed only once the Critic supplies hints; the Detection Agent
applies Critic exclusions to its rule. Nothing here can influence a gate.
"""
from __future__ import annotations

import copy
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

from ..datagen.splits import token_shape
from .base import Agents, CriticHints, CriticInput, DetectionContext, DetectionDraft, ParserContext

CONTENT = Path(__file__).resolve().parent.parent / "content"
# Fields an attacker cannot trivially set from inside the event (design Section 10.2).
ANCHOR_FIELDS = ("process.working_directory", "user.id", "observer.name", "host.name")


class FakeParserAgent:
    def __init__(self, content: Path = CONTENT):
        self.dir = content / "parsers"

    def draft(self, ctx: ParserContext) -> dict[str, Any]:
        sid = ctx.source_id
        if ctx.mode == "repair" and (self.dir / f"{sid}.v2.json").exists():
            return json.loads((self.dir / f"{sid}.v2.json").read_text())
        first = self.dir / "drafts" / f"{sid}.json"
        if first.exists() and not (ctx.hints and ctx.hints.hints):
            return json.loads(first.read_text())
        return json.loads((self.dir / f"{sid}.json").read_text())


class FakeDetectionAgent:
    def __init__(self, content: Path = CONTENT):
        self.dir = content / "detections"

    def draft(self, ctx: DetectionContext) -> DetectionDraft | None:
        matches = [p for p in sorted(self.dir.glob("*.yml"))
                   if (doc := yaml.safe_load(p.read_text()))["logsource"]["product"] == ctx.source_id
                   and any(str(t).split(".", 1)[1].upper() == ctx.technique_id for t in doc.get("tags", []))]
        if not matches:
            return None
        doc = yaml.safe_load(ctx.previous_sigma or matches[0].read_text())
        if ctx.hints and ctx.hints.exclusions:
            doc = _apply_exclusions(doc, ctx.hints.exclusions)
        return DetectionDraft(yaml.safe_dump(doc, sort_keys=False), doc["title"], doc["description"],
                              ctx.technique_id, rationale=f"targets {ctx.technique_name}")


def _apply_exclusions(doc: dict[str, Any], exclusions: list[dict[str, str]]) -> dict[str, Any]:
    doc = copy.deepcopy(doc)
    det = doc["detection"]
    filt = {f"{e['field']}|{e['op']}" if e["op"] != "eq" else e["field"]: e["value"] for e in exclusions}
    det["filter_critic"] = filt
    det["condition"] = f"({det['condition']}) and not filter_critic"
    return doc


def _common_dir_prefix(values: list[str], min_share: float = 0.8) -> str | None:
    counts: Counter[str] = Counter()
    for v in values:
        parts = v.split("/")
        for i in range(2, len(parts)):
            counts["/".join(parts[:i]) + "/"] += 1
    good = [p for p, c in counts.items() if c / len(values) >= min_share]
    return max(good, key=len) if good else None


class FakeCritic:
    def hints(self, inp: CriticInput) -> CriticHints:
        failed = ", ".join(f"{g['name']}={g['value']}" for g in inp.failed_gates)
        if inp.kind == "parser":
            shapes = Counter(token_shape(ex.text, 12) for ex in inp.examples)
            if not shapes:
                return CriticHints(f"failed: {failed}; no failing development lines to show")
            shape, n = shapes.most_common(1)[0]
            return CriticHints(
                f"failed: {failed}; {n} of {len(inp.examples)} failing development lines share one shape",
                [f"lines shaped like `{shape}` are not fully matched; extend the rule to cover them"])
        hits = [ex.fields for ex in inp.examples if ex.fields]
        for fld in ANCHOR_FIELDS:
            values = [str(h[fld]) for h in hits if fld in h]
            if hits and len(values) == len(hits) and (prefix := _common_dir_prefix(values)):
                return CriticHints(
                    f"failed: {failed}; benign feedback hits share {fld} under {prefix}",
                    [f"exclude events where {fld} starts with {prefix}"],
                    [{"field": fld, "op": "startswith", "value": prefix}])
        return CriticHints(f"failed: {failed}; no anchored exclusion found",
                           ["tighten the selection using a field the attacker does not control"])


def build_agents() -> Agents:
    """Deterministic fakes unless FOUNDRY_USE_GEMINI=1 (never set in tests)."""
    if os.environ.get("FOUNDRY_USE_GEMINI") == "1":
        from .genai_agents import build_gemini_agents
        return build_gemini_agents()
    return Agents(FakeParserAgent(), FakeDetectionAgent(), FakeCritic())
