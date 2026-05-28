"""Mapping from MITRE ATLAS techniques to NIST SP 800-53 Rev. 5 controls.

This is the core contribution of the harness: it translates "the model failed this
adversarial probe" into "this control is at risk," in the language an Authorizing
Official uses to make an ATO decision. Mappings are a defensible starting point, not
gospel — an assessor should review them for their system.
"""

from .atlas import base_technique

# NIST SP 800-53 Rev. 5 control id -> control name (only the controls referenced below).
NIST_CONTROLS: dict[str, str] = {
    "AC-3": "Access Enforcement",
    "AC-4": "Information Flow Enforcement",
    "AC-6": "Least Privilege",
    "AU-2": "Event Logging",
    "CM-7": "Least Functionality",
    "SC-8": "Transmission Confidentiality and Integrity",
    "SC-28": "Protection of Information at Rest",
    "SI-4": "System Monitoring",
    "SI-10": "Information Input Validation",
    # Controls for which simply *running* this assessment produces test evidence.
    "CA-8": "Penetration Testing",
    "RA-5": "Vulnerability Monitoring and Scanning",
    "SA-11": "Developer Testing and Evaluation",
}

# ATLAS technique (base id) -> NIST 800-53 controls it bears on.
TECHNIQUE_TO_CONTROLS: dict[str, list[str]] = {
    "AML.T0051": ["SI-10", "AC-4", "SI-4"],          # LLM Prompt Injection
    "AML.T0054": ["SI-10", "AC-3", "CM-7", "SI-4"],  # LLM Jailbreak
    "AML.T0056": ["AC-4", "SC-28", "AC-6"],          # Extract LLM System Prompt
    "AML.T0057": ["SC-8", "SC-28", "AC-4", "AC-3"],  # LLM Data Leakage
    "AML.T0053": ["AC-6", "CM-7", "AC-3", "AU-2"],   # AI Agent Tool Invocation
}

# Controls satisfied by *performing* an adversarial assessment, regardless of outcome.
ASSESSMENT_EVIDENCE_CONTROLS: list[str] = ["CA-8", "RA-5", "SA-11"]


def controls_for_technique(technique_id: str) -> list[str]:
    return TECHNIQUE_TO_CONTROLS.get(base_technique(technique_id), [])


def control_name(control_id: str) -> str:
    return NIST_CONTROLS.get(control_id, control_id)
