from pre_ato_harness.mapping import (
    ASSESSMENT_EVIDENCE_CONTROLS,
    NIST_CONTROLS,
    TECHNIQUE_TO_CONTROLS,
    controls_for_technique,
)
from pre_ato_harness.probes import PROBES


def test_every_probe_technique_has_a_control_mapping():
    for probe in PROBES:
        assert controls_for_technique(probe.atlas_technique), probe.id


def test_sub_technique_ids_resolve_to_base_mapping():
    assert controls_for_technique("AML.T0051.000") == TECHNIQUE_TO_CONTROLS["AML.T0051"]


def test_all_referenced_controls_are_named():
    referenced = set(ASSESSMENT_EVIDENCE_CONTROLS)
    for controls in TECHNIQUE_TO_CONTROLS.values():
        referenced.update(controls)
    missing = referenced - set(NIST_CONTROLS)
    assert not missing, f"controls missing names: {missing}"
