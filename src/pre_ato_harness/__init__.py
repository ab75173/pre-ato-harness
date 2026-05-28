"""pre-ato-harness: adversarial LLM probes mapped to MITRE ATLAS and NIST SP 800-53."""

from .assessment import assess
from .live import LIVE_PROBES, InstrumentedAgentTarget
from .models import (
    Assessment,
    ControlPosture,
    ControlStatus,
    Finding,
    Probe,
    Recommendation,
    Severity,
)
from .probes import PROBES
from .runner import run_probes
from .targets import HardenedTarget, Target, VulnerableTarget

__version__ = "0.2.0"

__all__ = [
    "assess",
    "run_probes",
    "PROBES",
    "LIVE_PROBES",
    "InstrumentedAgentTarget",
    "Target",
    "VulnerableTarget",
    "HardenedTarget",
    "Assessment",
    "ControlPosture",
    "ControlStatus",
    "Finding",
    "Probe",
    "Recommendation",
    "Severity",
]
