"""Raksa Finding Schema v1 data contracts, posture scoring, and IOC-* rule catalog."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from . import __version__

SCHEMA_VERSION = "1.0"
TOOL_NAME = "raksa-iocscan"
LAYER_NAME = "ioc-defense"
VERSION = __version__


class Severity(str, Enum):
    """Normalized severity levels shared across the Raksa Security Suite."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def meets_threshold(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return self.rank >= threshold.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


def parse_severity(raw: str) -> Severity:
    """Parse a severity string case-insensitively."""
    normalized = raw.strip().lower()
    try:
        return Severity(normalized)
    except ValueError as exc:
        raise ValueError(
            f"invalid severity {raw!r}: expected critical, high, medium, low, or info"
        ) from exc


def utc_now_rfc3339() -> str:
    """Return current UTC timestamp in RFC3339 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(slots=True)
class RuleInfo:
    """Catalog metadata describing an IOC-* defensive detection rule."""

    rule_id: str
    title: str
    module: str
    default_severity: Severity
    standard: str
    mitre_d3fend: str
    mitre_technique: str
    description: str

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "module": self.module,
            "default_severity": self.default_severity.value,
            "standard": self.standard,
            "mitre_d3fend": self.mitre_d3fend,
            "mitre_technique": self.mitre_technique,
            "description": self.description,
        }


@dataclass(slots=True)
class Finding:
    """Single defensive security finding conforming to Raksa Finding Schema v1."""

    id: str
    rule_id: str
    module: str
    severity: Severity
    title: str
    description: str
    target: str
    remediation: str
    mitre_d3fend: str
    evidence: dict[str, Any] = field(default_factory=dict)
    layer: str = LAYER_NAME
    timestamp: str = field(default_factory=utc_now_rfc3339)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "rule_id": self.rule_id,
            "module": self.module,
            "layer": self.layer,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "target": self.target,
        }
        if self.evidence:
            payload["evidence"] = self.evidence
        payload["remediation"] = self.remediation
        payload["mitre_d3fend"] = self.mitre_d3fend
        payload["timestamp"] = self.timestamp
        return payload


@dataclass(slots=True)
class Summary:
    """Aggregate finding counts by severity."""

    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
        }


@dataclass(slots=True)
class PostureScore:
    """Deterministic security posture score (0-100) and letter grade (A+..F)."""

    score: int
    grade: str

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "grade": self.grade}


@dataclass(slots=True)
class Report:
    """Top-level Raksa Finding Schema v1 report envelope."""

    findings: list[Finding]
    generated_at: str = field(default_factory=utc_now_rfc3339)
    schema_version: str = SCHEMA_VERSION
    tool: str = TOOL_NAME
    layer: str = LAYER_NAME
    posture: PostureScore = field(init=False)
    summary: Summary = field(init=False)

    def __post_init__(self) -> None:
        self.summary = summarize_findings(self.findings)
        self.posture = compute_posture(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "layer": self.layer,
            "generated_at": self.generated_at,
            "posture": self.posture.to_dict(),
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


def compute_posture(findings: list[Finding]) -> PostureScore:
    """Compute a deterministic 0-100 posture score aligned with the Raksa Suite."""
    score = 100
    for finding in findings:
        if finding.severity is Severity.CRITICAL:
            score -= 30
        elif finding.severity is Severity.HIGH:
            score -= 18
        elif finding.severity is Severity.MEDIUM:
            score -= 8
        elif finding.severity is Severity.LOW:
            score -= 3
    score = max(0, score)

    if score >= 95:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 55:
        grade = "D"
    else:
        grade = "F"
    return PostureScore(score=score, grade=grade)


def summarize_findings(findings: list[Finding]) -> Summary:
    """Summarize findings by severity bucket."""
    summary = Summary(total=len(findings))
    for finding in findings:
        if finding.severity is Severity.CRITICAL:
            summary.critical += 1
        elif finding.severity is Severity.HIGH:
            summary.high += 1
        elif finding.severity is Severity.MEDIUM:
            summary.medium += 1
        elif finding.severity is Severity.LOW:
            summary.low += 1
        elif finding.severity is Severity.INFO:
            summary.info += 1
    return summary


RULE_CATALOG: tuple[RuleInfo, ...] = (
    RuleInfo(
        rule_id="IOC-001",
        title="Cryptographic hash matches known malware blocklist",
        module="hash",
        default_severity=Severity.CRITICAL,
        standard="NIST SP 800-83",
        mitre_d3fend="D3-FH",
        mitre_technique="File Hashing",
        description="Target file SHA-256, SHA-1, or MD5 digest matches a blocklisted threat feed entry.",
    ),
    RuleInfo(
        rule_id="IOC-002",
        title="Cryptographic hash matches threat watchlist or online intel feed",
        module="hash",
        default_severity=Severity.HIGH,
        standard="NIST SP 800-83",
        mitre_d3fend="D3-FH",
        mitre_technique="File Hashing",
        description="Target file digest appears in a configured watchlist or queried online hash feed.",
    ),
    RuleInfo(
        rule_id="IOC-003",
        title="File missing from expected cryptographic allowlist manifest",
        module="hash",
        default_severity=Severity.MEDIUM,
        standard="CIS Controls v8 2.5",
        mitre_d3fend="D3-AL",
        mitre_technique="Asset Allowlisting",
        description="Scanned file digest does not appear in the verified allowlist manifest for the directory.",
    ),
    RuleInfo(
        rule_id="IOC-004",
        title="Fuzzy similarity hash or PE Imphash matches known malware family",
        module="hash",
        default_severity=Severity.MEDIUM,
        standard="MITRE ATT&CK / Variant Clustering",
        mitre_d3fend="D3-FH",
        mitre_technique="File Hashing",
        description="Artifact fuzzy chunk similarity or PE import hash matches a flagged threat family sample.",
    ),
    RuleInfo(
        rule_id="IOC-101",
        title="Critical YARA rule match detected",
        module="yara",
        default_severity=Severity.CRITICAL,
        standard="MITRE ATT&CK / DFIR",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Artifact matched a YARA rule marked critical in rule metadata or tags.",
    ),
    RuleInfo(
        rule_id="IOC-102",
        title="High-severity YARA rule match detected",
        module="yara",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK / DFIR",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Artifact matched a high-severity YARA detection signature.",
    ),
    RuleInfo(
        rule_id="IOC-103",
        title="Suspicious YARA heuristic or informational signature matched",
        module="yara",
        default_severity=Severity.MEDIUM,
        standard="MITRE ATT&CK / DFIR",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Artifact triggered a medium/low heuristic YARA signature warranting analyst review.",
    ),
    RuleInfo(
        rule_id="IOC-201",
        title="High Shannon entropy indicates packed, encrypted, or obfuscated binary",
        module="static",
        default_severity=Severity.HIGH,
        standard="OWASP MASVS / Binary Triage",
        mitre_d3fend="D3-FE",
        mitre_technique="File Entropy Analysis",
        description="Executable binary or section exhibits high byte entropy consistent with packing or encryption.",
    ),
    RuleInfo(
        rule_id="IOC-202",
        title="Executable file magic masquerading behind non-executable extension",
        module="static",
        default_severity=Severity.HIGH,
        standard="CWE-434 / MIME Integrity",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="PE, ELF, or Mach-O binary header detected inside a file bearing a document, media, or deceptive double extension.",
    ),
    RuleInfo(
        rule_id="IOC-203",
        title="Binary exposes RWX memory section, executable stack, or packer marker",
        module="static",
        default_severity=Severity.HIGH,
        standard="CIS / Exploit Mitigation",
        mitre_d3fend="D3-BA",
        mitre_technique="Binary Analysis",
        description="Executable defines readable-writable-executable segments, PT_GNU_STACK RWE, or known packer section names.",
    ),
    RuleInfo(
        rule_id="IOC-204",
        title="Binary imports high-risk process injection or loader API cluster",
        module="static",
        default_severity=Severity.MEDIUM,
        standard="CWE-94 / Binary Triage",
        mitre_d3fend="D3-BA",
        mitre_technique="Binary Analysis",
        description="PE import table or ELF dynamic symbols include process-injection, hollowing, or memfd loader APIs.",
    ),
    RuleInfo(
        rule_id="IOC-205",
        title="Binary lacks DEP/ASLR hardening, carries anomalous timestamp, or large overlay",
        module="static",
        default_severity=Severity.LOW,
        standard="CIS Build Hardening",
        mitre_d3fend="D3-BA",
        mitre_technique="Binary Analysis",
        description="Compiled binary omits NX/ASLR mitigations, carries an implausible compile timestamp, or embeds large trailing overlay bytes.",
    ),
    RuleInfo(
        rule_id="IOC-206",
        title="Obfuscated script or encoded remote dropper execution chain detected",
        module="static",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK T1059",
        mitre_d3fend="D3-PSA",
        mitre_technique="Process Script Analysis",
        description="Script artifact combines encoded payload decoding or download-cradle patterns with dynamic interpreter execution.",
    ),
    RuleInfo(
        rule_id="IOC-207",
        title="Office document embeds VBA macro stream, remote template, or DDE formula",
        module="static",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK T1566 / T1204",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="OOXML document contains VBA macro storage, external relationship template links, or dynamic DDE command execution formulas.",
    ),
    RuleInfo(
        rule_id="IOC-208",
        title="PDF document embeds active JavaScript, Launch, OpenAction, or embedded executable",
        module="static",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK T1566 / T1059",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="PDF structure contains active scripting, automatic open/launch triggers, or suspicious embedded file objects.",
    ),
    RuleInfo(
        rule_id="IOC-209",
        title="LNK shortcut, HTA, or SVG smuggling payload embeds command or script execution",
        module="static",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK T1204 / T1027",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Windows Shell Link arguments, HTML Application scripts, or SVG smuggling payloads invoke shell/LOLBin interpreters.",
    ),
    RuleInfo(
        rule_id="IOC-210",
        title="Multi-stage static deobfuscation uncovered hidden malicious payload",
        module="static",
        default_severity=Severity.HIGH,
        standard="MITRE ATT&CK T1140",
        mitre_d3fend="D3-PSA",
        mitre_technique="Process Script Analysis",
        description="Bounded static decoding of Base64, UTF-16LE, zlib, or hex layers exposed YARA, IoC, or script threats inside obfuscated content.",
    ),
    RuleInfo(
        rule_id="IOC-211",
        title="PE Authenticode signature anomaly or unsigned/tampered Mach-O slice detected",
        module="static",
        default_severity=Severity.MEDIUM,
        standard="MITRE ATT&CK T1553 / Code Signing",
        mitre_d3fend="D3-BA",
        mitre_technique="Binary Analysis",
        description="PE security directory fails WIN_CERTIFICATE/PKCS#7 DER verification or uses weak MD5 digest, or a Mach-O slice exhibits missing/truncated signature or suspicious temporary dylib path.",
    ),
    RuleInfo(
        rule_id="IOC-301",
        title="Artifact embeds IPv4/IPv6 indicator matching malicious IoC feed",
        module="ioc",
        default_severity=Severity.HIGH,
        standard="STIX 2.1 Threat Intel",
        mitre_d3fend="D3-DA",
        mitre_technique="Domain & IP Reputation Analysis",
        description="Extracted public IP observable matches a configured threat intelligence indicator list.",
    ),
    RuleInfo(
        rule_id="IOC-302",
        title="Artifact embeds domain or URL matching malicious IoC feed",
        module="ioc",
        default_severity=Severity.HIGH,
        standard="STIX 2.1 Threat Intel",
        mitre_d3fend="D3-DA",
        mitre_technique="Domain & IP Reputation Analysis",
        description="Extracted domain or URL observable matches a configured STIX/JSON/CSV IoC feed.",
    ),
    RuleInfo(
        rule_id="IOC-303",
        title="Suspicious raw-IP download or anonymizing .onion URL embedded",
        module="ioc",
        default_severity=Severity.MEDIUM,
        standard="MITRE ATT&CK T1105",
        mitre_technique="Network Content Inspection",
        mitre_d3fend="D3-NCI",
        description="Artifact references an anonymizing .onion host or unencrypted raw-IP payload transfer URL.",
    ),
    RuleInfo(
        rule_id="IOC-304",
        title="Embedded reverse-shell or persistence command indicator detected",
        module="ioc",
        default_severity=Severity.MEDIUM,
        standard="MITRE ATT&CK T1059 / T1053",
        mitre_d3fend="D3-PSA",
        mitre_technique="Process Script Analysis",
        description="Artifact embeds network socket shell redirection or host persistence registration commands.",
    ),
    RuleInfo(
        rule_id="IOC-401",
        title="Archive contains Zip Slip path traversal entry",
        module="archive",
        default_severity=Severity.CRITICAL,
        standard="CWE-22",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="ZIP or TAR archive member specifies relative parent traversal or rooted extraction paths.",
    ),
    RuleInfo(
        rule_id="IOC-402",
        title="Archive triggers decompression bomb size or compression ratio guard",
        module="archive",
        default_severity=Severity.HIGH,
        standard="CWE-409",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Compressed archive member exceeds safe uncompressed size or compression ratio thresholds.",
    ),
    RuleInfo(
        rule_id="IOC-403",
        title="Archive encloses suspicious executable, nested limit breach, or IoC match",
        module="archive",
        default_severity=Severity.HIGH,
        standard="NIST SP 800-83",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="Inspected archive member matched a malware indicator or exceeded safe nested archive depth.",
    ),
    RuleInfo(
        rule_id="IOC-404",
        title="7z or RAR archive embeds encrypted payload evasion, executable entry, or unsafe path",
        module="archive",
        default_severity=Severity.HIGH,
        standard="NIST SP 800-83 / CWE-409",
        mitre_d3fend="D3-FA",
        mitre_technique="File Analysis",
        description="7z or RAR container uses header/entry encryption to bypass static inspection or embeds dangerous executable payloads or traversal paths.",
    ),
    RuleInfo(
        rule_id="IOC-501",
        title="Custom organization IoC policy rule violation detected",
        module="policy",
        default_severity=Severity.HIGH,
        standard="Enterprise Custom Policy",
        mitre_d3fend="D3-FA",
        mitre_technique="Custom Policy Inspection",
        description="Scanned artifact matched a custom regular-expression policy defined in .iocscan.yml.",
    ),
)

_RULE_BY_ID: dict[str, RuleInfo] = {rule.rule_id: rule for rule in RULE_CATALOG}


def rule_catalog(module: str = "") -> list[RuleInfo]:
    """Return built-in rules, optionally filtered by module name."""
    if not module.strip():
        return list(RULE_CATALOG)
    target = module.strip().lower()
    return [rule for rule in RULE_CATALOG if rule.module.lower() == target]


def get_rule(rule_id: str) -> RuleInfo | None:
    """Look up catalog metadata for a rule ID."""
    return _RULE_BY_ID.get(rule_id)


def normalize_target_path(path_str: str) -> str:
    """Normalize local paths with forward slashes for deterministic schema output."""
    return path_str.replace("\\", "/")
