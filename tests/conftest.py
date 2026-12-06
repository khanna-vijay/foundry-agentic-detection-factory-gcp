import json

import pytest

from foundry.agents.fakes import CONTENT
from foundry.datagen.sources import SOURCES, build_bundle


@pytest.fixture(scope="session")
def bundles():
    return {sid: build_bundle(sid, n_sample=500, n_benign=600) for sid in SOURCES}


@pytest.fixture(scope="session")
def specs():
    return {sid: json.loads((CONTENT / "parsers" / f"{sid}.json").read_text()) for sid in SOURCES}


@pytest.fixture
def rule_text():
    def load(name: str) -> str:
        return (CONTENT / "detections" / f"{name}.yml").read_text()
    return load
