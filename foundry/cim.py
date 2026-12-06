"""A neutral, ECS-inspired CIM catalogue slice and the value type system."""
from __future__ import annotations

import ipaddress
import re

CIM_FIELDS: dict[str, tuple[str, str]] = {
    "@timestamp": ("timestamp", "Event time"),
    "event.action": ("string", "Action the event describes"),
    "event.outcome": ("string", "Outcome: success, failure, allow, deny"),
    "source.ip": ("ip", "Address the activity came from"),
    "destination.ip": ("ip", "Address the activity was sent to"),
    "destination.port": ("int", "Destination transport port"),
    "network.transport": ("string", "Transport protocol"),
    "network.bytes": ("int", "Bytes transferred"),
    "user.name": ("string", "Account name"),
    "user.email": ("email", "Account email address"),
    "user.id": ("string", "Stable account or badge identifier"),
    "auth.mfa": ("bool", "Whether multi-factor authentication was used"),
    "service.name": ("string", "Application or service name"),
    "host.name": ("string", "Reporting host"),
    "process.pid": ("int", "Process identifier"),
    "process.command_line": ("string", "Full command line"),
    "process.working_directory": ("string", "Working directory of the process"),
    "tool.name": ("string", "Agent tool that was invoked"),
    "session.duration": ("int", "Session length in seconds"),
    "observer.name": ("string", "Physical or logical observation point"),
}

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
VALUE_TYPES = {"string", "int", "float", "bool", "ip", "email", "timestamp:rfc3339"}


class TypeErrorValue(ValueError):
    pass


def coerce(value: object, type_name: str) -> object:
    """Coerce a raw value to `type_name`; raise TypeErrorValue if it does not parse."""
    s = str(value).strip()
    try:
        if type_name == "int":
            if isinstance(value, bool):
                raise ValueError
            return int(s)
        if type_name == "float":
            return float(s)
        if type_name == "bool":
            if isinstance(value, bool):
                return value
            if s.lower() in ("true", "false"):
                return s.lower() == "true"
            raise ValueError
        if type_name == "ip":
            ipaddress.ip_address(s)
            return s
        if type_name == "email":
            if not _EMAIL.match(s):
                raise ValueError
            return s
        if type_name == "timestamp:rfc3339":
            if not _RFC3339.match(s):
                raise ValueError
            return s
        if type_name == "string":
            return value if isinstance(value, str) else s
    except ValueError as exc:
        raise TypeErrorValue(f"{s!r} is not {type_name}") from exc
    raise TypeErrorValue(f"unknown type {type_name}")


def cim_type(type_name: str) -> str:
    return "timestamp" if type_name.startswith("timestamp") else type_name


def compatible(raw_type: str, cim_name: str) -> bool:
    """A raw type maps only to a CIM field of the same kind (an ip cannot become user.name)."""
    if cim_name not in CIM_FIELDS:
        return False
    return cim_type(raw_type) == CIM_FIELDS[cim_name][0]
