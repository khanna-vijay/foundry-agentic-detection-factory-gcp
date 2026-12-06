"""A small grok library compiled to RE2-compatible regex."""
from __future__ import annotations

import re

from .re2compat import SpecError

PATTERNS = {
    "INT": r"[+-]?\d+",
    "NUMBER": r"[+-]?\d+(?:\.\d+)?",
    "WORD": r"\w+",
    "NOTSPACE": r"\S+",
    "DATA": r".*?",
    "GREEDYDATA": r".*",
    "QS": r'"[^"]*"',
    "IP": r"(?:\d{1,3}\.){3}\d{1,3}",
    "HOSTNAME": r"[A-Za-z0-9][A-Za-z0-9.-]*",
    "USER": r"[A-Za-z0-9._-]+",
    "EMAILADDRESS": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    "TIMESTAMP_ISO8601": r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
    "SYSLOGPRI": r"<\d{1,3}>",
}
_REF = re.compile(r"%\{([A-Z0-9_]+)(?::([A-Za-z_][A-Za-z0-9_.]*))?\}")
DOT = "_DOT_"


def group_name(field: str) -> str:
    return field.replace(".", DOT)


def field_name(group: str) -> str:
    return group.replace(DOT, ".")


def grok_to_regex(grok: str) -> str:
    def repl(m: re.Match[str]) -> str:
        name, fld = m.group(1), m.group(2)
        if name not in PATTERNS:
            raise SpecError(f"unknown grok pattern {name}")
        body = PATTERNS[name]
        return f"(?P<{group_name(fld)}>{body})" if fld else f"(?:{body})"

    return _REF.sub(repl, grok)
