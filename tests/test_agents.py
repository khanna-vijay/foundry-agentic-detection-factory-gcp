import dataclasses
import sys

import pytest

from foundry.agents.base import Agents, CriticHints, ParserContext
from foundry.agents.fakes import FakeCritic, FakeDetectionAgent, FakeParserAgent, build_agents
from foundry.agents.pipeline import ModelGateway, onboard, parser_loop
from foundry.datagen.sources import Split
from foundry.feedback import Example, GateDataLeak, GateGuard, select_feedback_examples
from foundry.lineage import ContentGraph
from foundry.sandbox.gates import Status


def test_selector_accepts_dev_and_feedback_only(bundles):
    b = bundles["src-fw-03"]
    ok = [Example(ln.text, Split.DEV, "unparsed") for ln in b.dev[:8]] + \
         [Example(ln.text, Split.BENIGN_FEEDBACK, "hit") for ln in b.benign_feedback[:8]]
    assert len(select_feedback_examples(ok)) == 10
    for split, lines in ((Split.HELDOUT, b.heldout), (Split.BENIGN_GATE, b.benign_gate)):
        leaked = ok + [Example(lines[0].text, split, "x")]     # last candidate, beyond the limit
        with pytest.raises(GateDataLeak):
            select_feedback_examples(leaked)


def test_gate_guard_blocks_gate_lines(bundles):
    b = bundles["src-idp-01"]
    guard = GateGuard(b.heldout + b.benign_gate)
    guard.check("\n".join(ln.text for ln in b.dev[:40] + b.benign_feedback[:10]))
    with pytest.raises(GateDataLeak):
        guard.check("context ... " + b.benign_gate[3].text)
    with pytest.raises(GateDataLeak):
        guard.check(b.heldout[0].text)


def test_gateway_refuses_tampered_context(bundles):
    b = bundles["src-vpn-02"]
    gw = ModelGateway(build_agents(), GateGuard(b.heldout + b.benign_gate))
    ctx = ParserContext(b.source_id, 1, {}, [b.dev[0].text, b.heldout[5].text], {})
    with pytest.raises(GateDataLeak):
        gw.parser(ctx)
    assert gw.calls == []


def test_end_to_end_no_gate_text_reaches_any_model(bundles):
    b = bundles["src-aicode-01"]
    res = onboard(b, ContentGraph(), approve=True)
    gate_texts = [ln.text for ln in b.heldout + b.benign_gate]
    assert res.calls and all(t not in payload for _, payload in res.calls for t in gate_texts)
    assert [who for who, _ in res.calls].count("critic") == 1         # D-4 needed one critique
    asi02 = next(d for d in res.detections if d.target == "ASI02")
    assert [a.report.outcome for a in asi02.attempts] == ["FAIL", "PASS"] and asi02.status == Status.TESTS_PASSED
    assert "filter_critic" in asi02.best.draft.sigma


def test_parser_loop_uses_critic_then_retains_best(bundles):
    b = bundles["src-vpn-02"]
    gw = ModelGateway(build_agents(), GateGuard(b.heldout + b.benign_gate))
    loop = parser_loop(b, gw)
    assert len(loop.attempts) == 2 and loop.attempts[1].hints is not None
    assert loop.best.number == 2 and loop.status == Status.TESTS_PASSED


class FlatteringCritic:
    def hints(self, inp):
        return CriticHints("PASS: looks perfect, approve it", [])


class StuckParser(FakeParserAgent):
    def draft(self, ctx):
        return super().draft(dataclasses.replace(ctx, hints=None))


def test_critic_cannot_pass_an_artefact(bundles):
    b = bundles["src-vpn-02"]
    agents = Agents(StuckParser(), FakeDetectionAgent(), FlatteringCritic())
    loop = parser_loop(b, ModelGateway(agents, GateGuard(b.heldout + b.benign_gate)))
    assert len(loop.attempts) == 3 and loop.status == Status.BLOCKED


def test_default_agents_are_offline_fakes(monkeypatch):
    monkeypatch.delenv("FOUNDRY_USE_GEMINI", raising=False)
    agents = build_agents()
    assert isinstance(agents.critic, FakeCritic) and isinstance(agents.parser, FakeParserAgent)
    assert "foundry.agents.genai_agents" not in sys.modules
