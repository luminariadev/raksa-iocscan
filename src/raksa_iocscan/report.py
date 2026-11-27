"""Report formatters (table, json, sarif 2.1.0, markdown, ndjson) with terminal sanitization."""

from __future__ import annotations

import json
import re
from typing import Any

from .schema import RULE_CATALOG, Report, Severity, normalize_target_path

_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def sanitize_terminal(text: str) -> str:
    """Strip ANSI escape sequences and control characters before terminal output."""
    if not text:
        return ""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    out: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if code in (0x09,) or (code >= 0x20 and code != 0x7F and not (0x80 <= code <= 0x9F)):
            out.append(ch)
        elif ch in ("\n", "\r"):
            out.append(" ")
    return "".join(out)


def format_report(report: Report, fmt: str = "table") -> str:
    """Render a Raksa Report in table, json, sarif, markdown, or ndjson format."""
    norm = fmt.strip().lower()
    if norm == "table":
        return format_table(report)
    if norm == "json":
        return format_json(report)
    if norm == "sarif":
        return format_sarif(report)
    if norm in ("markdown", "md"):
        return format_markdown(report)
    if norm == "ndjson":
        return format_ndjson(report)
    raise ValueError(f"unsupported output format {fmt!r}: expected table, json, sarif, markdown, or ndjson")


def format_json(report: Report) -> str:
    """Serialize report to indented Raksa Finding Schema v1 JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def format_ndjson(report: Report) -> str:
    """Emit one Finding Schema v1 JSON object per line for SIEM streaming."""
    if not report.findings:
        return ""
    lines = [json.dumps(f.to_dict(), separators=(",", ":")) for f in report.findings]
    return "\n".join(lines) + "\n"


def format_table(report: Report) -> str:
    """Render ANSI-sanitized human-readable terminal table summary."""
    from .schema import VERSION

    s = report.summary
    p = report.posture
    header = (
        f"{report.tool} v{VERSION} | layer: {report.layer} | "
        f"score: {p.score}/100 ({p.grade}) | total: {s.total} "
        f"(critical: {s.critical}, high: {s.high}, medium: {s.medium}, low: {s.low}, info: {s.info})"
    )
    lines = [header]
    if not report.findings:
        lines.append("No IoC or malware indicators detected.")
        return "\n".join(lines) + "\n"

    lines.append(f"{'RULE':<9} {'SEVERITY':<9} {'MODULE':<9} {'TARGET':<38} {'TITLE'}")
    lines.append(f"{'-' * 9} {'-' * 9} {'-' * 9} {'-' * 38} {'-' * 32}")
    for f in report.findings:
        tgt = sanitize_terminal(f.target)
        if len(tgt) > 38:
            tgt = "..." + tgt[-35:]
        title = sanitize_terminal(f.title)
        lines.append(
            f"{sanitize_terminal(f.rule_id):<9} {f.severity.value:<9} "
            f"{sanitize_terminal(f.module):<9} {tgt:<38} {title}"
        )
    return "\n".join(lines) + "\n"


def format_markdown(report: Report) -> str:
    """Render PR/triage Markdown summary table."""
    from .schema import VERSION

    s = report.summary
    p = report.posture
    lines = [
        f"## Raksa IOCScan Security Report (`v{VERSION}`)",
        "",
        f"- **Layer**: `{report.layer}`",
        f"- **Posture**: **{p.score}/100 (`{p.grade}`)**",
        f"- **Findings**: **{s.total}** "
        f"(critical: `{s.critical}`, high: `{s.high}`, medium: `{s.medium}`, low: `{s.low}`, info: `{s.info}`)",
        "",
    ]
    if not report.findings:
        lines.append("No IoC or malware indicators detected.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| Rule | Severity | Module | Target | Title |",
        "| --- | --- | --- | --- | --- |",
    ])
    for f in report.findings:
        tgt = _md_escape(sanitize_terminal(f.target))
        title = _md_escape(sanitize_terminal(f.title))
        lines.append(f"| `{f.rule_id}` | `{f.severity.value}` | `{f.module}` | `{tgt}` | {title} |")
    return "\n".join(lines) + "\n"


def format_sarif(report: Report) -> str:
    """Render valid SARIF 2.1.0 JSON for GitHub Code Scanning ingestion."""
    from .schema import VERSION

    rules_json = []
    for rule in RULE_CATALOG:
        rules_json.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "defaultConfiguration": {"level": _sarif_level(rule.default_severity)},
                "properties": {
                    "module": rule.module,
                    "standard": rule.standard,
                    "mitre_d3fend": rule.mitre_d3fend,
                    "mitre_technique": rule.mitre_technique,
                },
            }
        )

    results_json = []
    for f in report.findings:
        uri = _sarif_uri(f.target)
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        line = f.evidence.get("line") if isinstance(f.evidence, dict) else None
        if isinstance(line, int) and line > 0:
            loc["physicalLocation"]["region"] = {"startLine": line}
        results_json.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title}: {f.description} Remediation: {f.remediation}"},
                "locations": [loc],
                "partialFingerprints": {"raksaFindingId": f.id},
                "properties": {
                    "module": f.module,
                    "layer": f.layer,
                    "severity": f.severity.value,
                    "mitre_d3fend": f.mitre_d3fend,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": report.tool,
                        "version": VERSION,
                        "informationUri": "https://github.com/luminariadev/raksa-iocscan",
                        "rules": rules_json,
                    }
                },
                "results": results_json,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def _sarif_level(sev: Severity) -> str:
    if sev in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if sev is Severity.MEDIUM:
        return "warning"
    return "note"


def _sarif_uri(target: str) -> str:
    norm = normalize_target_path(target)
    if norm.startswith("file://"):
        norm = norm[len("file://") :].lstrip("/")
    return norm or "."


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("`", "'")
