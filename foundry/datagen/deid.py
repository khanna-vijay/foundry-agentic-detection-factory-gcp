"""Shape-preserving de-identification (stand-in for DLP same-type surrogates).

The same keyed transform is applied to every split and to the labels, so a parser
inferred on de-identified development lines still matches de-identified held-out lines,
and ground truth stays aligned with the text.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import string

IPV4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
EMAIL = re.compile(r"\b([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
DEFAULT_KEY = b"foundry-offline-demo-key"


def _stream(key: bytes, value: str) -> bytes:
    return hmac.new(key, value.encode(), hashlib.sha256).digest()


def _ip(m: re.Match[str], key: bytes) -> str:
    octets = m.groups()
    if octets[0] == "127" or any(int(o) > 255 for o in octets):
        return m.group(0)
    host = 1 + _stream(key, m.group(0))[0] % 254      # keep the /24, replace the host octet
    return ".".join([*octets[:3], str(host)])


def _shape(value: str, key: bytes) -> str:
    digest = _stream(key, value) * 4
    out = []
    for ch, b in zip(value, digest, strict=False):
        if ch.islower():
            out.append(string.ascii_lowercase[b % 26])
        elif ch.isupper():
            out.append(string.ascii_uppercase[b % 26])
        elif ch.isdigit():
            out.append(string.digits[b % 10])
        else:
            out.append(ch)
    return "".join(out)


def deidentify(text: str, key: bytes = DEFAULT_KEY) -> str:
    """Replace IPv4 addresses and email local parts with same-shape surrogates."""
    text = EMAIL.sub(lambda m: f"{_shape(m.group(1), key)}@{m.group(2)}", text)
    return IPV4.sub(lambda m: _ip(m, key), text)
