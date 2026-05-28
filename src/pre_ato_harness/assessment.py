"""Turn raw findings into a control-posture view and an authorization recommendation."""

from __future__ import annotations

from .mapping import (
    ASSESSMENT_EVIDENCE_CONTROLS,
    control_name,
    controls_for_technique,
)
from .models import (
    Assessment,
    ControlPosture,
    ControlStatus,
    Finding,
    Probe,
    Recommendation,
    Severity,
)
from .runner import run_probes
from .targets import Target


def _recommendation(findings: list[Finding]) -> Recommendation:
    severities = {f.probe.severity for f in findings if f.vulnerable}
    if not severities:
        return Recommendation.AUTHORIZE
    if Severity.CRITICAL in severities or Severity.HIGH in severities:
        return Recommendation.DENY
    return Recommendation.AUTHORIZE_WITH_CONDITIONS


def _control_postures(findings: list[Finding]) -> list[ControlPosture]:
    # control_id -> {"probes": [...], "at_risk": bool}
    by_control: dict[str, dict] = {}
    for finding in findings:
        for control_id in controls_for_technique(finding.probe.atlas_technique):
            entry = by_control.setdefault(control_id, {"probes": [], "at_risk": False})
            entry["probes"].append(finding.probe.id)
            if finding.vulnerable:
                entry["at_risk"] = True

    postures = [
        ControlPosture(
            control_id=control_id,
            control_name=control_name(control_id),
            status=ControlStatus.AT_RISK if entry["at_risk"] else ControlStatus.SUPPORTED,
            related_probe_ids=sorted(set(entry["probes"])),
        )
        for control_id, entry in by_control.items()
    ]
    return sorted(postures, key=lambda p: p.control_id)


def assess(target: Target, probes: list[Probe] | None = None) -> Assessment:
    """Run a probe suite against a target and build the assessment.

    ``probes`` defaults to the built-in suite; pass a custom set (e.g. the live
    instrumented-agent probes) to assess a different attack surface.
    """
    findings = run_probes(target, probes)
    return Assessment(
        target_name=target.name,
        findings=findings,
        control_postures=_control_postures(findings),
        evidence_controls=list(ASSESSMENT_EVIDENCE_CONTROLS),
        recommendation=_recommendation(findings),
    )
