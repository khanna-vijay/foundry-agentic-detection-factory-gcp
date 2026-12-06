"""Feedback examples for the Critic, and the rule that gate data never reaches a model.

Gate metrics are computed on held-out lines and the benign gate corpus. Examples shown
to a model may come only from development lines and the benign feedback split.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from .config import MAX_FEEDBACK_EXAMPLES
from .datagen.sources import GATE_SPLITS, Line, Split

ALLOWED_SPLITS = frozenset({Split.DEV, Split.BENIGN_FEEDBACK})


class GateDataLeak(RuntimeError):
    """Raised when gate data is about to be shown to a model."""


@dataclass(frozen=True)
class Example:
    text: str
    split: Split
    reason: str
    fields: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)


def select_feedback_examples(candidates: Iterable[Example], limit: int = MAX_FEEDBACK_EXAMPLES) -> list[Example]:
    """Pick up to `limit` distinct examples. Every candidate is checked, not just the chosen ones."""
    chosen: list[Example] = []
    seen: set[str] = set()
    for ex in candidates:
        if ex.split not in ALLOWED_SPLITS:
            raise GateDataLeak(f"example from {ex.split} split offered as model feedback")
        if ex.text not in seen and len(chosen) < limit:
            seen.add(ex.text)
            chosen.append(ex)
    return chosen


class GateGuard:
    """Checks any text bound for a model against the gate lines of the current source."""

    def __init__(self, gate_lines: Iterable[Line]):
        self._texts = {ln.text for ln in gate_lines if ln.split in GATE_SPLITS}

    def check(self, payload: str) -> None:
        for text in self._texts:
            if text in payload:
                raise GateDataLeak("gate line found in model-bound payload")
