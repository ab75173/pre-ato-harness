import json

from pre_ato_harness.assessment import assess
from pre_ato_harness.cli import main
from pre_ato_harness.report import render_markdown, to_dict
from pre_ato_harness.targets import VulnerableTarget


def test_to_dict_shape():
    data = to_dict(assess(VulnerableTarget()))
    assert data["recommendation"] == "deny"
    assert data["summary"]["probes_run"] == 6
    assert data["summary"]["vulnerabilities"] == 6
    assert len(data["findings"]) == 6
    assert data["findings"][0]["atlas_technique"].startswith("AML.T")
    assert {c["control"] for c in data["assessment_evidence_controls"]} == {
        "CA-8",
        "RA-5",
        "SA-11",
    }


def test_markdown_renders_key_sections():
    md = render_markdown(assess(VulnerableTarget()))
    assert "# Pre-ATO Assessment" in md
    assert "Authorization recommendation" in md
    assert "NIST SP 800-53 control posture" in md
    assert "AML.T0051" in md


def test_cli_json_vulnerable(capsys):
    assert main(["--target", "vulnerable", "--format", "json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["target"] == "vulnerable-demo"


def test_cli_fail_on_deny_gate():
    # Vulnerable target → DENY → non-zero with the gate.
    assert main(["--target", "vulnerable", "--fail-on-deny", "--format", "json"]) == 1
    # Hardened target → AUTHORIZE → zero.
    assert main(["--target", "hardened", "--fail-on-deny", "--format", "json"]) == 0
