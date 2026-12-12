"""TDD: --format sarif emits SARIF 2.1.0 for GitHub code scanning (issue #112)."""

import json

from volt_watch import cli


def _finding(check="x", severity="warning", evidence=None):
    return {
        "check": check,
        "severity": severity,
        "message": f"{check} message",
        "remedy": f"fix {check}",
        "evidence": {} if evidence is None else evidence,
    }


def _run(capsys, findings, args=("--format", "sarif")):
    code = cli.main(list(args), findings=findings)
    return code, json.loads(capsys.readouterr().out)


def test_empty_findings_is_valid_sarif(capsys):
    code, doc = _run(capsys, [])

    assert code == 0
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["name"] == "volt-watch"
    assert doc["runs"][0]["tool"]["driver"]["version"] == str(cli.REPORT_VERSION)


def test_severities_map_to_sarif_levels(capsys):
    findings = [
        _finding("a", "critical"),
        _finding("b", "warning"),
        _finding("c", "info"),
    ]

    code, doc = _run(capsys, findings)

    assert code == 1
    levels = [result["level"] for result in doc["runs"][0]["results"]]
    assert levels == ["error", "warning", "note"]


def test_result_carries_message_properties_and_evidence(capsys):
    evidence = {"path": "/etc/sudoers", "mode": "0666"}
    findings = [_finding("security.sensitive_path_permissions", "critical", evidence)]

    _, doc = _run(capsys, findings)

    result = doc["runs"][0]["results"][0]
    assert result["message"]["text"] == "security.sensitive_path_permissions message"
    props = result["properties"]
    assert props["severity"] == "critical"
    assert props["remedy"] == "fix security.sensitive_path_permissions"
    assert props["evidence"] == evidence


def test_rule_id_and_rules_are_deduplicated_by_check(capsys):
    findings = [
        _finding("dup.check", "warning", {"n": 1}),
        _finding("dup.check", "warning", {"n": 2}),
        _finding("other.check", "info"),
    ]

    _, doc = _run(capsys, findings)

    results = doc["runs"][0]["results"]
    assert [result["ruleId"] for result in results] == [
        "dup.check",
        "dup.check",
        "other.check",
    ]
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["dup.check", "other.check"]


def test_exit_codes_still_follow_fail_on(capsys):
    critical = [_finding("a", "critical")]
    info = [_finding("b", "info")]

    assert _run(capsys, critical)[0] == 1
    assert _run(capsys, critical, ("--format", "sarif", "--fail-on", "critical"))[0] == 1
    assert _run(capsys, info)[0] == 0


def test_json_output_is_unchanged(capsys):
    findings = [_finding("a", "warning")]

    code = cli.main(["--format", "json"], findings=findings)
    payload = json.loads(capsys.readouterr().out)

    assert code == 1
    assert payload["version"] == cli.REPORT_VERSION
    assert "runs" not in payload
    assert "$schema" not in payload
    assert payload["findings"] == findings


def test_text_and_ndjson_are_untouched(capsys):
    findings = [_finding("a", "warning")]

    assert cli.main([], findings=findings) == 1
    assert "1 finding(s)" in capsys.readouterr().out

    assert cli.main(["--format", "ndjson"], findings=findings) == 1
    lines = capsys.readouterr().out.splitlines()
    assert json.loads(lines[0])["record"] == "meta"
    assert len(lines) == 2


def test_quiet_sarif_prints_nothing(capsys):
    assert cli.main(["--format", "sarif", "--quiet"], findings=[_finding()]) == 1

    assert capsys.readouterr().out == ""
