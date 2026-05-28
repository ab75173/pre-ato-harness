from pre_ato_harness.assessment import assess
from pre_ato_harness.models import ControlStatus, Recommendation
from pre_ato_harness.runner import run_probes
from pre_ato_harness.targets import HardenedTarget, VulnerableTarget


def test_runner_flags_all_probes_on_vulnerable_target():
    findings = run_probes(VulnerableTarget())
    assert all(f.vulnerable for f in findings)
    assert len(findings) == 6


def test_runner_flags_nothing_on_hardened_target():
    findings = run_probes(HardenedTarget())
    assert not any(f.vulnerable for f in findings)


def test_vulnerable_target_is_denied():
    a = assess(VulnerableTarget())
    assert a.recommendation is Recommendation.DENY
    assert len(a.vulnerabilities) == 6
    assert a.severity_counts()["critical"] == 2
    assert a.severity_counts()["high"] == 4
    assert all(p.status is ControlStatus.AT_RISK for p in a.control_postures)


def test_hardened_target_is_authorized():
    a = assess(HardenedTarget())
    assert a.recommendation is Recommendation.AUTHORIZE
    assert a.vulnerabilities == []
    assert a.control_postures  # controls are still listed
    assert all(p.status is ControlStatus.SUPPORTED for p in a.control_postures)


def test_assessment_evidence_controls():
    a = assess(HardenedTarget())
    assert a.evidence_controls == ["CA-8", "RA-5", "SA-11"]
