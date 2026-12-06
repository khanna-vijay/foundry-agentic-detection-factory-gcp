import re

from foundry.datagen.deid import deidentify
from foundry.datagen.sources import SOURCES, Split, build_bundle
from foundry.profiler import sniff_format


def test_split_sizes_and_roles(bundles):
    b = bundles["src-fw-03"]
    assert len(b.dev) + len(b.heldout) == 500
    assert abs(len(b.heldout) - 100) <= 3
    assert (len(b.benign_gate), len(b.benign_feedback)) == (400, 200)
    for split in Split:
        assert {ln.split for ln in b.lines(split)} == {split}


def test_lines_are_unique_across_splits(bundles):
    for b in bundles.values():
        texts = [ln.text for s in Split for ln in b.lines(s)]
        assert len(texts) == len(set(texts)), b.source_id


def test_generation_is_deterministic():
    a = build_bundle("src-aicode-01", n_sample=200, n_benign=60)
    b = build_bundle("src-aicode-01", n_sample=200, n_benign=60)
    assert [ln.text for ln in a.heldout] == [ln.text for ln in b.heldout]


def test_attacks_only_in_samples(bundles):
    b = bundles["src-aicode-01"]
    assert any(ln.attack for ln in b.dev + b.heldout)
    assert not any(ln.attack for ln in b.benign_gate + b.benign_feedback)


def test_deid_preserves_shape_and_network():
    line = "src_ip=203.0.113.7 user=dana.k42@cymbal.example loop=127.0.0.1"
    out = deidentify(line)
    assert out == deidentify(line)
    ip = re.search(r"src_ip=(\S+)", out).group(1)
    assert ip.startswith("203.0.113.") and ip != "203.0.113.7"
    local = re.search(r"user=(\S+)@cymbal\.example", out).group(1)
    assert re.fullmatch(r"[a-z]{4}\.[a-z]\d{2}", local) and local != "dana.k42"
    assert "loop=127.0.0.1" in out


def test_labels_follow_deidentified_text(bundles):
    for ln in bundles["src-idp-01"].heldout[:50]:
        assert ln.labels["client.ip"] in ln.text
        assert ln.labels["actor.email"] in ln.text


def test_stratified_split_keeps_rare_shapes(bundles):
    held = bundles["src-vpn-02"].heldout
    assert any("disconnected" in ln.text for ln in held)
    assert any("connected from" in ln.text and "disconnected" not in ln.text for ln in held)


def test_format_sniffing(bundles):
    want = {sid: sd.fmt for sid, sd in SOURCES.items()}
    got = {sid: sniff_format([ln.text for ln in b.dev]) for sid, b in bundles.items()}
    assert got == want
