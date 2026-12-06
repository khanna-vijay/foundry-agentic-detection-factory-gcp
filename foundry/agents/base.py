"""Agent interfaces and the data each agent may see.

Contexts are built only from development lines, the benign feedback split, the CIM
catalogue and code-computed metrics. Agents never decide a gate or a status.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Protocol

from ..feedback import Example


@dataclass
class CriticHints:
    diagnosis: str
    hints: list[str] = field(default_factory=list)
    exclusions: list[dict[str, str]] = field(default_factory=list)   # {"field", "op", "value"}


@dataclass
class ParserContext:
    source_id: str
    attempt: int
    profile: dict[str, Any]
    sample_lines: list[str]
    cim_catalogue: dict[str, str]
    hints: CriticHints | None = None
    failing_examples: list[Example] = field(default_factory=list)
    previous_spec: dict[str, Any] | None = None
    mode: str = "new"                      # "new" | "repair"


@dataclass
class DetectionContext:
    source_id: str
    attempt: int
    technique_id: str
    technique_name: str
    cim_fields: dict[str, list[str]]       # field -> example values from development lines
    nearest: list[dict[str, Any]] = field(default_factory=list)
    hints: CriticHints | None = None
    previous_sigma: str | None = None


@dataclass
class DetectionDraft:
    sigma: str
    title: str
    description: str
    technique_id: str
    rationale: str = ""


@dataclass
class CriticInput:
    kind: str                              # "parser" | "detection"
    artefact_id: str
    failed_gates: list[dict[str, Any]]
    examples: list[Example]


def payload(obj: Any) -> str:
    """Serialized form of whatever is about to be sent to a model (used by the gate guard)."""
    return json.dumps(asdict(obj), default=str, sort_keys=True)


class ParserAgent(Protocol):
    def draft(self, ctx: ParserContext) -> dict[str, Any]: ...


class DetectionAgent(Protocol):
    def draft(self, ctx: DetectionContext) -> DetectionDraft | None: ...


class Critic(Protocol):
    def hints(self, inp: CriticInput) -> CriticHints: ...


@dataclass
class Agents:
    parser: ParserAgent
    detection: DetectionAgent
    critic: Critic
