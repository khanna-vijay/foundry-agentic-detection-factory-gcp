"""Gate thresholds and limits (design Sections 8.4 and 10.3)."""
from __future__ import annotations

from dataclasses import dataclass

MAX_ATTEMPTS = 3
MAX_FEEDBACK_EXAMPLES = 10
MAX_PROMPT_LINES = 40
SNAPSHOT_LINES = 20
MAPPING_MIN_CONFIDENCE = 0.80

MAX_PATTERN_BYTES = 2048
MAX_CAPTURE_GROUPS = 64


@dataclass(frozen=True)
class Soft:
    """A soft gate: `target` passes, `margin` is NEEDS_WORK, anything worse fails."""

    target: float
    margin: float
    higher_is_better: bool = True


PARSER_COVERAGE = Soft(0.90, 0.80)
PARSER_TYPE_VALIDITY = 0.99
PARSER_MUTATION = Soft(0.90, 0.80)
CATCH_ALL_MAX_SHARE = 0.50

DETECTION_FIELD_AVAILABILITY = 0.50
DETECTION_BENIGN_RATE = Soft(0.0025, 0.01, higher_is_better=False)
DETECTION_MUTATION = Soft(0.90, 0.80)
DETECTION_PARITY_F1 = 0.98

DRIFT_COVERAGE_DROP = 0.05
DRIFT_PRESENCE_RELATIVE_DROP = 0.50

# Design value for 768-d text embeddings. The offline TF-IDF stand-in tunes its own
# distance threshold on the tuning set (see foundry.dedup).
DEDUP_EMBEDDING_DISTANCE = 0.08
DEDUP_FIELD_JACCARD = 0.50
