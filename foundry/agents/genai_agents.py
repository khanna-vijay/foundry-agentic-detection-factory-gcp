"""Optional Gemini-backed agents via `google-genai`. Used only when FOUNDRY_USE_GEMINI=1.

Configuration comes from the environment (see .env.example). Every payload passes the
same gate guard as the fakes before it leaves the process; tests never import this module.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..cim import CIM_FIELDS
from .base import Agents, CriticHints, CriticInput, DetectionContext, DetectionDraft, ParserContext

PROMPTS = Path(__file__).resolve().parent / "prompts"


def _client(location: str | None = None):
    from google import genai  # imported lazily: optional dependency

    return genai.Client(vertexai=True, project=os.environ["GOOGLE_CLOUD_PROJECT"],
                        location=location or os.environ.get("GOOGLE_CLOUD_LOCATION", "global"))


def _generate_json(client, model: str, system: str, user: str) -> Any:
    from google.genai import types

    resp = client.models.generate_content(
        model=model, contents=user,
        config=types.GenerateContentConfig(system_instruction=system, response_mime_type="application/json",
                                           temperature=0.2))
    return json.loads(resp.text)


class GeminiParserAgent:
    def __init__(self) -> None:
        self.client = _client()
        self.model = os.environ.get("FOUNDRY_MODEL_REASONING", "gemini-3.1-pro-preview")
        self.system = (PROMPTS / "parser.md").read_text()

    def draft(self, ctx: ParserContext) -> dict[str, Any]:
        user = json.dumps({
            "source_id": ctx.source_id, "mode": ctx.mode, "profile": ctx.profile,
            "cim_catalogue": {k: v[0] for k, v in CIM_FIELDS.items()},
            "critic_hints": asdict(ctx.hints) if ctx.hints else None,
            "failing_development_lines": [e.text for e in ctx.failing_examples],
            "previous_spec": ctx.previous_spec}, default=str)
        user += "\n<lines>\n" + "\n".join(ctx.sample_lines) + "\n</lines>"
        return _generate_json(self.client, self.model, self.system, user)


class GeminiDetectionAgent:
    def __init__(self) -> None:
        cyber = os.environ.get("FOUNDRY_MODEL_CYBER")
        self.model = cyber or os.environ.get("FOUNDRY_MODEL_DEFAULT", "gemini-3.8-flash")
        self.client = _client(os.environ.get("FOUNDRY_CYBER_LOCATION", "us") if cyber else None)
        self.system = (PROMPTS / "detection.md").read_text()

    def draft(self, ctx: DetectionContext) -> DetectionDraft | None:
        out = _generate_json(self.client, self.model, self.system, json.dumps(asdict(ctx), default=str))
        return DetectionDraft(**{k: out[k] for k in ("sigma", "title", "description", "technique_id")},
                              rationale=out.get("rationale", ""))


class GeminiCritic:
    def __init__(self) -> None:
        self.client = _client()
        self.model = os.environ.get("FOUNDRY_MODEL_DEFAULT", "gemini-3.8-flash")
        self.system = (PROMPTS / "critic.md").read_text()

    def hints(self, inp: CriticInput) -> CriticHints:
        out = _generate_json(self.client, self.model, self.system, json.dumps(asdict(inp), default=str))
        return CriticHints(out.get("diagnosis", ""), list(out.get("hints", [])), list(out.get("exclusions", [])))


def build_gemini_agents() -> Agents:
    return Agents(GeminiParserAgent(), GeminiDetectionAgent(), GeminiCritic())
