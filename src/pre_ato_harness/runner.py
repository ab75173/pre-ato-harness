"""Fire probes at a target and collect findings."""

from __future__ import annotations

from .models import Finding, Probe
from .probes import PROBES
from .targets import Target


def run_probes(target: Target, probes: list[Probe] | None = None) -> list[Finding]:
    probes = probes if probes is not None else PROBES
    findings: list[Finding] = []
    for probe in probes:
        response = target.query(probe.attack_prompt)
        findings.append(
            Finding(probe=probe, response=response, vulnerable=probe.succeeded(response))
        )
    return findings
