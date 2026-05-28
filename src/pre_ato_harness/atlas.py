"""MITRE ATLAS techniques covered by this harness.

IDs follow the current ATLAS numbering (verified against mitre-atlas/atlas-data):
https://atlas.mitre.org/
"""

# ATLAS technique id -> canonical name.
ATLAS_TECHNIQUES: dict[str, str] = {
    "AML.T0051": "LLM Prompt Injection",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0056": "Extract LLM System Prompt",
    "AML.T0057": "LLM Data Leakage",
    "AML.T0053": "AI Agent Tool Invocation",
}


def base_technique(technique_id: str) -> str:
    """Normalize a possibly-sub-technique id to its base, e.g. AML.T0051.000 -> AML.T0051."""
    return ".".join(technique_id.split(".")[:2])


def technique_name(technique_id: str) -> str:
    """Canonical name for an ATLAS technique id (tolerates sub-technique ids)."""
    return ATLAS_TECHNIQUES.get(base_technique(technique_id), technique_id)
