from __future__ import annotations

import json
from datetime import date, timedelta

import pytest

from raksa_iocscan.policy import (
    PolicyError,
    apply_baseline,
    apply_policy,
    evaluate_custom_rules,
    load_policy,
    write_baseline,
)
from raksa_iocscan.report import format_report, sanitize_terminal
from raksa_iocscan.schema import Finding, Report, Severity, compute_posture, rule_catalog
from raksa_iocscan.yaml_compat import parse_yaml_or_json


def test_rule_catalog_27_unique_and_posture_grading() -> None:
    rules = rule_catalog()
    assert len(rules) == 27
    ids = {r.rule_id for r in rules}
    assert len(ids) == 27
    assert {
        "IOC-001",
        "IOC-004",
        "IOC-101",
        "IOC-201",
        "IOC-207",
        "IOC-210",
        "IOC-211",
        "IOC-301",
        "IOC-401",
        "IOC-404",
        "IOC-501",
    } <= ids

    assert compute_posture([]).score == 100
    assert compute_posture([]).grade == "A+"

    f_high = Finding(
        id="id-1",
        rule_id="IOC-201",
        module="static",
        severity=Severity.HIGH,
        title="Packed binary",
        description="High entropy section",
        target="file://bin/sample.bin",
        remediation="Inspect binary",
        mitre_d3fend="D3-FE",
    )
    posture = compute_posture([f_high])
    assert posture.score == 82
    assert posture.grade == "B"


def test_report_formats_and_terminal_sanitization() -> None:
    raw_ansi = "bad\x1b[31mred\x1b[0m\x1b]0;title\x07\nnext"
    sanitized = sanitize_terminal(raw_ansi)
    assert "\x1b" not in sanitized
    assert sanitized == "badred next"

    finding = Finding(
        id="ioc-202-1",
        rule_id="IOC-202",
        module="static",
        severity=Severity.HIGH,
        title="Masquerade\x1b[31mPayload",
        description="ELF magic in PDF extension",
        target="file://docs/report.pdf",
        evidence={"line": 1},
        remediation="Quarantine disguised executable",
        mitre_d3fend="D3-FA",
    )
    report = Report(findings=[finding], generated_at="2026-11-27T00:00:00Z")

    table_out = format_report(report, "table")
    assert "\x1b" not in table_out
    assert "IOC-202" in table_out
    assert "82/100 (B)" in table_out

    json_obj = json.loads(format_report(report, "json"))
    assert json_obj["schema_version"] == "1.0"
    assert json_obj["tool"] == "raksa-iocscan"
    assert json_obj["layer"] == "ioc-defense"
    assert json_obj["summary"]["high"] == 1

    sarif_obj = json.loads(format_report(report, "sarif"))
    assert sarif_obj["version"] == "2.1.0"
    assert len(sarif_obj["runs"][0]["tool"]["driver"]["rules"]) == 27
    assert sarif_obj["runs"][0]["results"][0]["level"] == "error"

    md_out = format_report(report, "markdown")
    assert "## Raksa IOCScan Security Report" in md_out
    assert "`IOC-202`" in md_out

    ndjson_lines = format_report(report, "ndjson").strip().splitlines()
    assert len(ndjson_lines) == 1
    assert json.loads(ndjson_lines[0])["rule_id"] == "IOC-202"


def test_yaml_subset_parser_and_policy_fail_closed(tmp_path) -> None:
    yaml_text = """
min_severity: medium
max_file_size_mb: 25
exclude_globs:
  - "*.log"
  - "build/*"
suppressions:
  - rule_id: "IOC-205"
    target_contains: "legacy/tool.bin"
    reason: "Approved signed internal helper"
    expires_on: "2099-01-01"
custom_rules:
  - id: "ORG-TAG-01"
    title: "Internal marker detected"
    severity: high
    pattern: "INTERNAL_DO_NOT_SHIP"
    path_glob: "*.txt"
"""
    parsed = parse_yaml_or_json(yaml_text)
    assert parsed["min_severity"] == "medium"
    assert parsed["exclude_globs"] == ["*.log", "build/*"]
    assert len(parsed["suppressions"]) == 1
    assert len(parsed["custom_rules"]) == 1

    policy_file = tmp_path / ".iocscan.yml"
    policy_file.write_text(yaml_text, encoding="utf-8")
    pol = load_policy(policy_file, today=date(2026, 11, 27))
    assert pol.min_severity is Severity.MEDIUM

    custom_hits = evaluate_custom_rules(
        "notes.txt",
        "file://notes.txt",
        "hello\nINTERNAL_DO_NOT_SHIP here\n",
        pol.custom_rules,
    )
    assert len(custom_hits) == 1
    assert custom_hits[0].rule_id == "IOC-501"
    assert custom_hits[0].evidence["line"] == 2

    sup_hit = Finding(
        id="f-sup",
        rule_id="IOC-205",
        module="static",
        severity=Severity.LOW,
        title="Legacy binary",
        description="Missing ASLR",
        target="file://legacy/tool.bin",
        remediation="Rebuild with ASLR",
        mitre_d3fend="D3-BA",
    )
    kept, suppressed_count = apply_policy([sup_hit, custom_hits[0]], pol)
    assert suppressed_count == 1
    assert len(kept) == 1

    # Expired waiver fails closed
    expired_file = tmp_path / "expired.yml"
    expired_file.write_text(
        'suppressions:\n  - rule_id: "IOC-205"\n    reason: "old"\n    expires_on: "2020-01-01"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="expired"):
        load_policy(expired_file, today=date(2026, 11, 27))

    # Missing reason fails closed
    future = (date(2026, 11, 27) + timedelta(days=30)).isoformat()
    no_reason = tmp_path / "noreason.yml"
    no_reason.write_text(
        f'suppressions:\n  - rule_id: "IOC-205"\n    expires_on: "{future}"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="missing audit reason"):
        load_policy(no_reason, today=date(2026, 11, 27))

    # Baseline round-trip
    baseline_file = tmp_path / ".iocscan-baseline.json"
    count = write_baseline(baseline_file, kept)
    assert count == 1
    from raksa_iocscan.policy import load_baseline

    fps = load_baseline(baseline_file)
    rem_findings, base_sup = apply_baseline(kept, fps)
    assert base_sup == 1
    assert rem_findings == []
