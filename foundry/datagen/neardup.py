"""Near-duplicate tuning and evaluation sets (design Section 9.7): seeded paraphrases and
distinct pairs, built from disjoint concept pools so tuning never sees evaluation items."""
from __future__ import annotations

import random

from ..dedup import DetDoc, Pair

CONCEPTS = [
    ("T1110", {"user.name", "event.outcome"}, "repeated failed sign in attempts for one account from a single address"),
    ("T1110", {"user.name", "event.outcome", "auth.mfa"}, "admin login failure without multi factor auth"),
    ("T1046", {"destination.port", "source.ip"}, "external host probing many internal ports in a short window"),
    ("T1046", {"destination.port", "event.outcome"}, "inbound telnet or smb connection allowed from outside"),
    ("T1071", {"destination.port", "source.ip"}, "internal workstation connecting out to a known implant port"),
    ("T1071", {"destination.ip", "network.bytes"}, "large outbound transfer to a rarely seen external address"),
    ("T1133", {"user.name", "source.ip"}, "service account vpn session from an address outside the corporate range"),
    ("T1078", {"user.name", "source.ip"}, "dormant account suddenly signing in from a new country"),
    ("ASI02", {"tool.name", "process.command_line"}, "assistant shell tool downloading and piping a remote script"),
    ("ASI02", {"tool.name", "process.working_directory"}, "agent editing files outside its assigned workspace"),
    ("ASI03", {"tool.name", "event.outcome"}, "agent denied when reading production secrets"),
    ("ASI03", {"user.email", "tool.name"}, "agent acting with a human user's credentials on an admin tool"),
    ("T1110", {"source.ip", "event.outcome"}, "password spraying across many accounts from one source"),
    ("T1046", {"destination.ip", "destination.port"}, "sequential scan of a subnet on remote desktop port"),
    ("T1071", {"destination.port", "network.transport"}, "dns tunnelling with unusually long query names"),
    ("ASI02", {"tool.name", "process.command_line"}, "agent tool invoking package install from an untrusted index"),
]
SYNONYMS = {
    "repeated": "multiple", "failed": "unsuccessful", "attempts": "tries", "account": "user",
    "address": "ip", "administrator": "admin", "login": "sign in", "external": "outside", "host": "machine",
    "probing": "scanning", "short": "brief", "window": "period", "connection": "session",
    "allowed": "permitted", "workstation": "endpoint", "connecting": "reaching", "known": "common",
    "large": "big", "transfer": "upload", "rarely": "seldom", "suddenly": "unexpectedly", "new": "different",
    "downloading": "fetching", "piping": "executing", "editing": "modifying", "assigned": "allotted",
    "denied": "blocked", "reading": "accessing", "credentials": "identity", "spraying": "guessing",
    "sequential": "systematic", "unusually": "abnormally", "invoking": "running", "untrusted": "unknown",
}


def paraphrase(text: str, rng: random.Random, share: float = 0.3) -> str:
    words = text.split()
    out = [SYNONYMS[w] if w in SYNONYMS and rng.random() < share else w for w in words]
    return " ".join(out)


def _pairs(concepts: list, n_dup: int, n_distinct: int, rng: random.Random, tag: str) -> list[Pair]:
    pairs = []
    for i in range(n_dup):
        tech, fields, text = concepts[i % len(concepts)]
        a = DetDoc(f"{tag}-d{i}a", paraphrase(text, rng, 0.2), tech, frozenset(fields))
        b = DetDoc(f"{tag}-d{i}b", paraphrase(text, rng, 0.5), tech, frozenset(fields))
        pairs.append(Pair(a, b, True))
    for i in range(n_distinct):
        (t1, f1, x1), (t2, f2, x2) = rng.sample(concepts, 2)
        pairs.append(Pair(DetDoc(f"{tag}-n{i}a", paraphrase(x1, rng), t1, frozenset(f1)),
                          DetDoc(f"{tag}-n{i}b", paraphrase(x2, rng), t2, frozenset(f2)), False))
    return pairs


def build_dedup_sets(seed: int = 5) -> tuple[list[Pair], list[Pair]]:
    """Return (tuning, evaluation): 15+50 and 30+100 pairs over disjoint concept pools."""
    rng = random.Random(seed)
    concepts = CONCEPTS[:]
    rng.shuffle(concepts)
    tune_pool, eval_pool = concepts[:6], concepts[6:]
    return _pairs(tune_pool, 15, 50, rng, "tune"), _pairs(eval_pool, 30, 100, rng, "eval")
