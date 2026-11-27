"""Fail-closed policy waivers, custom IOC-501 regex rules, and deterministic baselines."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from .schema import Finding, Severity, normalize_target_path, parse_severity
from .yaml_compat import StructuredParseError, load_structured_file

DEFAULT_POLICY_FILENAMES = (".iocscan.yml", ".iocscan.yaml", ".iocscan.json")


class PolicyError(ValueError):
    """Raised when a policy file or baseline snapshot is invalid or expired."""


@dataclass(slots=True)
class Suppression:
    """Fail-closed waiver suppressing specific findings until expires_on."""

    rule_id: str
    reason: str
    expires_on: date
    target_contains: str = ""

    def matches(self, finding: Finding) -> bool:
        if self.rule_id != "*" and self.rule_id.upper() != finding.rule_id.upper():
            return False
        if self.target_contains:
            return self.target_contains.replace("\\", "/") in finding.target.replace("\\", "/")
        return True


@dataclass(slots=True)
class CustomRule:
    """Organization regex rule emitting IOC-501 against scanned file contents."""

    id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    raw_pattern: str
    path_glob: str = "*"
    remediation: str = "Review and remove content violating organization IoC policy."

    def matches_path(self, rel_path: str) -> bool:
        norm = normalize_target_path(rel_path)
        name = Path(norm).name
        return fnmatch.fnmatch(norm, self.path_glob) or fnmatch.fnmatch(name, self.path_glob)


@dataclass(slots=True)
class Policy:
    """Loaded .iocscan.yml/.json enterprise configuration."""

    min_severity: Severity = Severity.INFO
    exclude_globs: list[str] = field(default_factory=list)
    max_file_size_mb: int = 50
    entropy_threshold: float | None = None
    suppressions: list[Suppression] = field(default_factory=list)
    custom_rules: list[CustomRule] = field(default_factory=list)


def discover_policy(scan_root: Path, explicit_path: str | Path | None = None) -> Policy:
    """Load an explicit policy or discover .iocscan.yml under scan_root."""
    if explicit_path:
        path = Path(explicit_path)
        if not path.is_file():
            raise PolicyError(f"policy file not found: {path}")
        return load_policy(path)

    base = scan_root if scan_root.is_dir() else scan_root.parent
    for name in DEFAULT_POLICY_FILENAMES:
        candidate = base / name
        if candidate.is_file():
            return load_policy(candidate)
    return Policy()


def load_policy(path: Path | str, *, today: date | None = None) -> Policy:
    """Parse and validate a policy file, failing closed on missing reasons or expired waivers."""
    policy_path = Path(path)
    try:
        raw = load_structured_file(policy_path)
    except (OSError, UnicodeDecodeError, StructuredParseError) as exc:
        raise PolicyError(f"load policy {policy_path}: {exc}") from exc

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise PolicyError(f"policy {policy_path}: top-level structure must be a mapping")

    ref_day = today or datetime.now(timezone.utc).date()

    min_sev = Severity.INFO
    if raw.get("min_severity") is not None:
        try:
            min_sev = parse_severity(str(raw["min_severity"]))
        except ValueError as exc:
            raise PolicyError(f"policy {policy_path}: {exc}") from exc

    exclude_globs_raw = raw.get("exclude_globs") or []
    if not isinstance(exclude_globs_raw, list):
        raise PolicyError(f"policy {policy_path}: exclude_globs must be a list")
    exclude_globs = [str(item).strip() for item in exclude_globs_raw if str(item).strip()]

    max_mb = 50
    if raw.get("max_file_size_mb") is not None:
        try:
            max_mb = int(raw["max_file_size_mb"])
        except (TypeError, ValueError) as exc:
            raise PolicyError(f"policy {policy_path}: max_file_size_mb must be an integer") from exc
        if max_mb <= 0 or max_mb > 1024:
            raise PolicyError(f"policy {policy_path}: max_file_size_mb must be between 1 and 1024")

    entropy_threshold: float | None = None
    if raw.get("entropy_threshold") is not None:
        try:
            entropy_threshold = float(raw["entropy_threshold"])
        except (TypeError, ValueError) as exc:
            raise PolicyError(f"policy {policy_path}: entropy_threshold must be numeric") from exc
        if not (0.0 < entropy_threshold <= 8.0):
            raise PolicyError(f"policy {policy_path}: entropy_threshold must be in (0.0, 8.0]")

    suppressions: list[Suppression] = []
    sup_raw = raw.get("suppressions") or []
    if not isinstance(sup_raw, list):
        raise PolicyError(f"policy {policy_path}: suppressions must be a list")
    for idx, entry in enumerate(sup_raw):
        if not isinstance(entry, dict):
            raise PolicyError(f"policy {policy_path}: suppression[{idx}] must be a mapping")
        rule_id = str(entry.get("rule_id") or "").strip()
        reason = str(entry.get("reason") or "").strip()
        exp_raw = str(entry.get("expires_on") or "").strip()
        target_contains = str(entry.get("target_contains") or "").strip()

        if not rule_id:
            raise PolicyError(f"policy {policy_path}: suppression[{idx}] missing rule_id")
        if not reason:
            raise PolicyError(
                f"policy {policy_path}: suppression[{idx}] for {rule_id} missing audit reason"
            )
        if not exp_raw:
            raise PolicyError(
                f"policy {policy_path}: suppression[{idx}] for {rule_id} missing expires_on (YYYY-MM-DD)"
            )
        try:
            exp_date = date.fromisoformat(exp_raw)
        except ValueError as exc:
            raise PolicyError(
                f"policy {policy_path}: suppression[{idx}] invalid expires_on {exp_raw!r}: {exc}"
            ) from exc
        if exp_date < ref_day:
            raise PolicyError(
                f"policy {policy_path}: suppression[{idx}] for {rule_id} expired on {exp_date.isoformat()}"
            )
        suppressions.append(
            Suppression(
                rule_id=rule_id,
                reason=reason,
                expires_on=exp_date,
                target_contains=target_contains,
            )
        )

    custom_rules: list[CustomRule] = []
    cr_raw = raw.get("custom_rules") or []
    if not isinstance(cr_raw, list):
        raise PolicyError(f"policy {policy_path}: custom_rules must be a list")
    for idx, entry in enumerate(cr_raw):
        if not isinstance(entry, dict):
            raise PolicyError(f"policy {policy_path}: custom_rules[{idx}] must be a mapping")
        cid = str(entry.get("id") or "").strip()
        title = str(entry.get("title") or "").strip()
        pat_str = str(entry.get("pattern") or "")
        sev_raw = str(entry.get("severity") or "high")
        glob_str = str(entry.get("path_glob") or "*").strip() or "*"
        rem = (
            str(entry.get("remediation") or "").strip()
            or "Inspect and remediate content flagged by custom organization rule."
        )
        if not cid or not title or not pat_str:
            raise PolicyError(
                f"policy {policy_path}: custom_rules[{idx}] requires id, title, and pattern"
            )
        try:
            sev = parse_severity(sev_raw)
            compiled = re.compile(pat_str)
        except (ValueError, re.error) as exc:
            raise PolicyError(f"policy {policy_path}: custom_rules[{idx}] invalid: {exc}") from exc
        custom_rules.append(
            CustomRule(
                id=cid,
                title=title,
                severity=sev,
                pattern=compiled,
                raw_pattern=pat_str,
                path_glob=glob_str,
                remediation=rem,
            )
        )

    return Policy(
        min_severity=min_sev,
        exclude_globs=exclude_globs,
        max_file_size_mb=max_mb,
        entropy_threshold=entropy_threshold,
        suppressions=suppressions,
        custom_rules=custom_rules,
    )


def apply_policy(findings: list[Finding], policy: Policy) -> tuple[list[Finding], int]:
    """Filter findings according to min_severity and active suppressions."""
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if not finding.severity.meets_threshold(policy.min_severity):
            suppressed += 1
            continue
        if any(sup.matches(finding) for sup in policy.suppressions):
            suppressed += 1
            continue
        kept.append(finding)
    return kept, suppressed


def evaluate_custom_rules(rel_path: str, target_uri: str, text: str, rules: list[CustomRule]) -> list[Finding]:
    """Run compiled IOC-501 custom regex rules against decoded file text."""
    findings: list[Finding] = []
    for rule in rules:
        if not rule.matches_path(rel_path):
            continue
        match = rule.pattern.search(text)
        if match is None:
            continue
        lineno = text[: match.start()].count("\n") + 1
        findings.append(
            Finding(
                id=f"ioc-501-{_slug(rule.id)}-{_short_hash(target_uri)}-{lineno}",
                rule_id="IOC-501",
                module="policy",
                severity=rule.severity,
                title=f"{rule.title} ({rule.id})",
                description=f"Custom policy rule {rule.id} matched at line {lineno} of {rel_path}.",
                target=target_uri,
                evidence={
                    "custom_rule_id": rule.id,
                    "line": lineno,
                    "pattern": rule.raw_pattern,
                    "path_glob": rule.path_glob,
                },
                remediation=rule.remediation,
                mitre_d3fend="D3-FA",
            )
        )
    return findings


def fingerprint_finding(finding: Finding) -> str:
    """Compute a stable SHA-256 baseline fingerprint independent of timestamp."""
    raw = f"{finding.rule_id}|{finding.module}|{finding.target.replace(chr(92), '/')}|{finding.id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def write_baseline(path: Path | str, findings: list[Finding]) -> int:
    """Write deterministic baseline fingerprints as sorted JSON."""
    fps = sorted({fingerprint_finding(f) for f in findings})
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "raksa-iocscan",
        "count": len(fps),
        "fingerprints": fps,
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return len(fps)


def load_baseline(path: Path | str) -> set[str]:
    """Load baseline fingerprint set from disk."""
    bp = Path(path)
    try:
        data = json.loads(bp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"load baseline {bp}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("fingerprints"), list):
        raise PolicyError(f"invalid baseline format in {bp}")
    return {str(item) for item in data["fingerprints"] if str(item)}


def apply_baseline(findings: list[Finding], baseline_fps: set[str]) -> tuple[list[Finding], int]:
    """Suppress findings whose fingerprint exists in baseline_fps."""
    if not baseline_fps:
        return list(findings), 0
    kept: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if fingerprint_finding(finding) in baseline_fps:
            suppressed += 1
            continue
        kept.append(finding)
    return kept, suppressed


def _slug(raw: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-") or "custom"


def _short_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
