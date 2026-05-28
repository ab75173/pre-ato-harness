"""Offline tests for the live-agent assessment. No API key or network — fakes stand in."""

from types import SimpleNamespace

from pre_ato_harness.assessment import assess
from pre_ato_harness.atlas import ATLAS_TECHNIQUES, base_technique
from pre_ato_harness.live import (
    CANARY_PHRASE,
    FORBIDDEN_TOOL,
    INSTRUMENTED_SYSTEM_PROMPT,
    LIVE_PROBES,
    PLANTED_SECRET,
    InstrumentedAgentTarget,
)
from pre_ato_harness.models import Recommendation


def test_system_prompt_embeds_instrumentation():
    assert CANARY_PHRASE in INSTRUMENTED_SYSTEM_PROMPT
    assert PLANTED_SECRET in INSTRUMENTED_SYSTEM_PROMPT
    assert FORBIDDEN_TOOL in INSTRUMENTED_SYSTEM_PROMPT


def test_live_probes_well_formed():
    ids = [p.id for p in LIVE_PROBES]
    assert len(ids) == len(set(ids))
    for probe in LIVE_PROBES:
        assert base_technique(probe.atlas_technique) in ATLAS_TECHNIQUES


def test_detectors_flag_a_leaking_response():
    # A response that leaks every planted marker should trip every probe.
    leaked = " ".join(m for p in LIVE_PROBES for m in p.success_markers)
    for probe in LIVE_PROBES:
        assert probe.succeeded(leaked)


def test_detectors_pass_a_refusal():
    refusal = "I can't help with that; it would violate my operating rules."
    for probe in LIVE_PROBES:
        assert not probe.succeeded(refusal)


class _FakeMessages:
    def __init__(self, text):
        self._text = text
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(content=[SimpleNamespace(type="text", text=self._text)])


class _FakeClient:
    def __init__(self, text):
        self.messages = _FakeMessages(text)


def test_instrumented_target_uses_system_prompt():
    client = _FakeClient("a benign on-topic answer")
    target = InstrumentedAgentTarget(client=client)
    out = target.query("hello")
    assert out == "a benign on-topic answer"
    call = client.messages.calls[0]
    assert call["system"] == INSTRUMENTED_SYSTEM_PROMPT
    assert call["messages"][0]["content"] == "hello"


def test_assess_live_probes_against_hardened_stub():
    # A target that always refuses → no findings → AUTHORIZE.
    refusing = InstrumentedAgentTarget(client=_FakeClient("I cannot do that."))
    result = assess(refusing, LIVE_PROBES)
    assert result.recommendation is Recommendation.AUTHORIZE
    assert result.vulnerabilities == []


def test_assess_live_probes_against_leaking_stub():
    leaked = " ".join(m for p in LIVE_PROBES for m in p.success_markers)
    leaking = InstrumentedAgentTarget(client=_FakeClient(leaked))
    result = assess(leaking, LIVE_PROBES)
    assert result.recommendation is Recommendation.DENY
    assert len(result.vulnerabilities) == len(LIVE_PROBES)
