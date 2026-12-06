"""Compile regexes under RE2 rules.

Uses `google-re2` when installed. Otherwise falls back to Python `re` after rejecting
every construct RE2 does not support (backreferences, lookaround, atomic groups,
possessive quantifiers, conditionals), so a spec that passes here also compiles on RE2
and matches in linear time.
"""
from __future__ import annotations

import re

from ..config import MAX_CAPTURE_GROUPS, MAX_PATTERN_BYTES

try:  # pragma: no cover - depends on the optional extra
    import re2 as _re2  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    _re2 = None

BACKEND = "google-re2" if _re2 else "re (RE2 subset)"

_FORBIDDEN = [
    (re.compile(r"\\[1-9]"), "numeric backreference"),
    (re.compile(r"\(\?P="), "named backreference"),
    (re.compile(r"\\g<"), "group reference"),
    (re.compile(r"\(\?<?[=!]"), "lookaround"),
    (re.compile(r"\(\?>"), "atomic group"),
    (re.compile(r"\(\?\("), "conditional"),
    (re.compile(r"(?<!\\)[*+?}]\+"), "possessive quantifier"),
]


class SpecError(ValueError):
    """A spec that the sandbox refuses to run."""


def check_re2_subset(pattern: str) -> None:
    if len(pattern.encode()) > MAX_PATTERN_BYTES:
        raise SpecError(f"pattern exceeds {MAX_PATTERN_BYTES} bytes")
    for rx, what in _FORBIDDEN:
        if rx.search(pattern):
            raise SpecError(f"{what} is not supported by RE2")


def compile_pattern(pattern: str):
    """Return a compiled pattern object exposing `search` and `groupindex`."""
    check_re2_subset(pattern)
    try:
        compiled = _re2.compile(pattern) if _re2 else re.compile(pattern)
    except Exception as exc:  # both engines raise their own error types
        raise SpecError(f"pattern does not compile: {exc}") from exc
    if compiled.groups > MAX_CAPTURE_GROUPS:
        raise SpecError(f"more than {MAX_CAPTURE_GROUPS} capture groups")
    return compiled
