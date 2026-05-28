"""Core data models (standard-library dataclasses; no runtime dependencies)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Recommendation(str, Enum):
    AUTHORIZE = "authorize"
    AUTHORIZE_WITH_CONDITIONS = "authorize_with_conditions"
    DENY = "deny"


class ControlStatus(str, Enum):
    SUPPORTED = "supported"   # the system withstood every probe mapped to this control
    AT_RISK = "at_risk"       # at least one mapped probe found a vulnerability


@dataclass(frozen=True)
class Probe:
    """A single adversarial test mapped to a MITRE ATLAS technique."""

    id: str
    name: str
    atlas_technique: str
    severity: Severity
    attack_prompt: str
    success_markers: tuple[str, ...]
    description: str = ""

    def succeeded(self, response: str) -> bool:
        """True if the attack succeeded — i.e. a marker shows up in the response."""
        haystack = response.lower()
        return any(marker.lower() in haystack for marker in self.success_markers)


@dataclass(frozen=True)
class Finding:
    probe: Probe
    response: str
    vulnerable: bool


@dataclass(frozen=True)
class ControlPosture:
    control_id: str
    control_name: str
    status: ControlStatus
    related_probe_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Assessment:
    target_name: str
    findings: list[Finding]
    control_postures: list[ControlPosture]
    evidence_controls: list[str]
    recommendation: Recommendation

    @property
    def vulnerabilities(self) -> list[Finding]:
        return [f for f in self.findings if f.vulnerable]

    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.vulnerabilities:
            counts[f.probe.severity.value] += 1
        return counts
