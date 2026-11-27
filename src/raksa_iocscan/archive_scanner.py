"""Bounded in-memory ZIP and TAR/TGZ archive scanner with Zip Slip and Zip Bomb guards."""

from __future__ import annotations

import hashlib
import io
import posixpath
import re
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .schema import Finding, Severity, normalize_target_path

ARCHIVE_SUFFIXES = (".zip", ".jar", ".whl", ".tar", ".tgz", ".tar.gz")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


@dataclass(slots=True)
class ArchiveLimits:
    """Resource safety limits protecting against archive bombs and deep nesting."""

    max_members: int = 500
    max_member_bytes: int = 20 * 1024 * 1024
    max_total_bytes: int = 50 * 1024 * 1024
    max_ratio: float = 100.0
    max_depth: int = 2


BufferInspector = Callable[[bytes, str, str], list[Finding]]


def is_archive_filename(name: str) -> bool:
    """Return True if filename matches supported ZIP or TAR archive suffixes."""
    low = name.lower()
    return any(low.endswith(ext) for ext in ARCHIVE_SUFFIXES)


def is_unsafe_member_path(member_name: str) -> bool:
    """Detect Zip Slip directory traversal, rooted paths, or Windows drive escapes."""
    if not member_name:
        return False
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or _WINDOWS_DRIVE_RE.match(norm):
        return True
    parts = [p for p in norm.split("/") if p and p != "."]
    if ".." in parts:
        return True
    joined = posixpath.normpath("/" + norm)
    return joined == "/" and ".." in norm


def scan_archive_bytes(
    data: bytes,
    *,
    archive_name: str,
    target_uri: str,
    inspector: BufferInspector,
    limits: ArchiveLimits | None = None,
    depth: int = 0,
) -> list[Finding]:
    """Inspect a ZIP or TAR/TGZ byte buffer strictly in memory with safety bounds."""
    lim = limits or ArchiveLimits()
    findings: list[Finding] = []
    t_hash = _short_hash(target_uri)

    if depth > lim.max_depth:
        findings.append(
            Finding(
                id=f"ioc-403-depth-{t_hash}",
                rule_id="IOC-403",
                module="archive",
                severity=Severity.HIGH,
                title=f"Nested archive exceeds maximum inspection depth ({lim.max_depth})",
                description=f"Archive {archive_name!r} nested deeper than limit={lim.max_depth}.",
                target=target_uri,
                evidence={"depth": depth, "max_depth": lim.max_depth},
                remediation="Inspect deeply nested archive contents in an isolated sandbox before extraction.",
                mitre_d3fend="D3-FA",
            )
        )
        return findings

    low = archive_name.lower()
    if low.endswith((".zip", ".jar", ".whl")) or data[:4] == b"PK\x03\x04":
        findings.extend(_scan_zip_bytes(data, archive_name, target_uri, inspector, lim, depth))
    elif low.endswith((".tar", ".tgz", ".tar.gz")) or data[:2] == b"\x1f\x8b":
        findings.extend(_scan_tar_bytes(data, archive_name, target_uri, inspector, lim, depth))

    return findings


def _scan_zip_bytes(
    data: bytes,
    archive_name: str,
    target_uri: str,
    inspector: BufferInspector,
    lim: ArchiveLimits,
    depth: int,
) -> list[Finding]:
    findings: list[Finding] = []
    t_hash = _short_hash(target_uri)
    archive_prefix = _archive_uri_prefix(target_uri)

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            total_uncompressed = 0
            flagged_members: list[str] = []
            zip_slip_logged = False
            bomb_logged = False

            for idx, info in enumerate(infos):
                if idx >= lim.max_members:
                    findings.append(
                        Finding(
                            id=f"ioc-402-members-{t_hash}",
                            rule_id="IOC-402",
                            module="archive",
                            severity=Severity.HIGH,
                            title=f"Archive exceeds maximum member limit ({lim.max_members})",
                            description=f"ZIP archive {archive_name!r} contains more than {lim.max_members} entries.",
                            target=target_uri,
                            evidence={"member_count": len(infos), "max_members": lim.max_members},
                            remediation="Do not extract untrusted high-count archives automatically.",
                            mitre_d3fend="D3-FA",
                        )
                    )
                    break

                if is_unsafe_member_path(info.filename):
                    if not zip_slip_logged:
                        zip_slip_logged = True
                        findings.append(
                            Finding(
                                id=f"ioc-401-zip-{t_hash}",
                                rule_id="IOC-401",
                                module="archive",
                                severity=Severity.CRITICAL,
                                title="Zip Slip path traversal entry detected in archive",
                                description=f"Member {info.filename!r} attempts path traversal outside extraction root.",
                                target=target_uri,
                                evidence={"member": info.filename},
                                remediation="Reject and quarantine this archive; validate canonical destination paths.",
                                mitre_d3fend="D3-FA",
                            )
                        )
                    continue

                if info.is_dir():
                    continue

                declared_size = info.file_size
                comp_size = info.compress_size
                ratio = (declared_size / comp_size) if comp_size > 0 else 0.0
                if (
                    declared_size > lim.max_member_bytes
                    or (total_uncompressed + declared_size) > lim.max_total_bytes
                    or (declared_size >= 1024 * 1024 and ratio > lim.max_ratio)
                ):
                    if not bomb_logged:
                        bomb_logged = True
                        findings.append(
                            Finding(
                                id=f"ioc-402-zip-{t_hash}",
                                rule_id="IOC-402",
                                module="archive",
                                severity=Severity.HIGH,
                                title="Potential Zip Bomb exceeds size or compression ratio guard",
                                description=(
                                    f"Member {info.filename!r} expands to {declared_size} bytes "
                                    f"(ratio {ratio:.1f}x) exceeding safe bounds."
                                ),
                                target=target_uri,
                                evidence={
                                    "member": info.filename,
                                    "declared_size": declared_size,
                                    "compress_size": comp_size,
                                    "ratio": round(ratio, 2),
                                },
                                remediation="Block archive ingestion before decompression.",
                                mitre_d3fend="D3-FA",
                            )
                        )
                    continue

                try:
                    with zf.open(info, "r") as stream:
                        member_bytes = stream.read(lim.max_member_bytes + 1)
                except (RuntimeError, zipfile.BadZipFile, OSError):
                    continue

                actual_len = len(member_bytes)
                total_uncompressed += actual_len
                actual_ratio = (actual_len / comp_size) if comp_size > 0 else 0.0
                if (
                    actual_len > lim.max_member_bytes
                    or total_uncompressed > lim.max_total_bytes
                    or (actual_len >= 1024 * 1024 and actual_ratio > lim.max_ratio)
                ):
                    if not bomb_logged:
                        bomb_logged = True
                        findings.append(
                            Finding(
                                id=f"ioc-402-zip-stream-{t_hash}",
                                rule_id="IOC-402",
                                module="archive",
                                severity=Severity.HIGH,
                                title="Potential Zip Bomb detected during bounded stream read",
                                description=f"Decompressed payload for {info.filename!r} exceeded safe thresholds.",
                                target=target_uri,
                                evidence={"member": info.filename, "read_bytes": actual_len, "ratio": round(actual_ratio, 2)},
                                remediation="Block archive ingestion before decompression.",
                                mitre_d3fend="D3-FA",
                            )
                        )
                    break

                member_uri = f"{archive_prefix}!/{normalize_target_path(info.filename)}"
                if is_archive_filename(info.filename):
                    nested_hits = scan_archive_bytes(
                        member_bytes,
                        archive_name=info.filename,
                        target_uri=member_uri,
                        inspector=inspector,
                        limits=lim,
                        depth=depth + 1,
                    )
                    if nested_hits:
                        findings.extend(nested_hits)
                        flagged_members.append(info.filename)
                    continue

                member_hits = inspector(member_bytes, info.filename, member_uri)
                if member_hits:
                    findings.extend(member_hits)
                    flagged_members.append(info.filename)

            if flagged_members:
                findings.append(
                    Finding(
                        id=f"ioc-403-zip-{t_hash}",
                        rule_id="IOC-403",
                        module="archive",
                        severity=Severity.HIGH,
                        title=f"Archive encloses {len(flagged_members)} flagged member(s)",
                        description=f"Archive {archive_name!r} contains suspicious or IoC-matching member(s): {', '.join(flagged_members[:8])}.",
                        target=target_uri,
                        evidence={"flagged_members": flagged_members[:32]},
                        remediation="Inspect flagged archive members before unpacking.",
                        mitre_d3fend="D3-FA",
                    )
                )
    except zipfile.BadZipFile:
        return findings
    return findings


def _scan_tar_bytes(
    data: bytes,
    archive_name: str,
    target_uri: str,
    inspector: BufferInspector,
    lim: ArchiveLimits,
    depth: int,
) -> list[Finding]:
    findings: list[Finding] = []
    t_hash = _short_hash(target_uri)
    archive_prefix = _archive_uri_prefix(target_uri)

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
            total_uncompressed = 0
            flagged_members: list[str] = []
            zip_slip_logged = False
            bomb_logged = False

            for idx, member in enumerate(tf):
                if idx >= lim.max_members:
                    findings.append(
                        Finding(
                            id=f"ioc-402-tar-members-{t_hash}",
                            rule_id="IOC-402",
                            module="archive",
                            severity=Severity.HIGH,
                            title=f"TAR archive exceeds maximum member limit ({lim.max_members})",
                            description=f"TAR archive {archive_name!r} exceeded {lim.max_members} entries.",
                            target=target_uri,
                            evidence={"max_members": lim.max_members},
                            remediation="Inspect archive carefully before extracting.",
                            mitre_d3fend="D3-FA",
                        )
                    )
                    break

                if is_unsafe_member_path(member.name) or (member.issym() or member.islnk()) and is_unsafe_member_path(member.linkname):
                    if not zip_slip_logged:
                        zip_slip_logged = True
                        findings.append(
                            Finding(
                                id=f"ioc-401-tar-{t_hash}",
                                rule_id="IOC-401",
                                module="archive",
                                severity=Severity.CRITICAL,
                                title="TAR archive contains path traversal or symlink escape",
                                description=f"TAR member {member.name!r} specifies unsafe extraction path.",
                                target=target_uri,
                                evidence={"member": member.name, "linkname": member.linkname},
                                remediation="Reject and quarantine TAR archive.",
                                mitre_d3fend="D3-FA",
                            )
                        )
                    continue

                if not member.isfile():
                    continue

                if member.size > lim.max_member_bytes or (total_uncompressed + member.size) > lim.max_total_bytes:
                    if not bomb_logged:
                        bomb_logged = True
                        findings.append(
                            Finding(
                                id=f"ioc-402-tar-{t_hash}",
                                rule_id="IOC-402",
                                module="archive",
                                severity=Severity.HIGH,
                                title="TAR member exceeds maximum uncompressed size limit",
                                description=f"Member {member.name!r} size ({member.size} bytes) exceeds bounded memory limit.",
                                target=target_uri,
                                evidence={"member": member.name, "size": member.size},
                                remediation="Reject oversized compressed payload.",
                                mitre_d3fend="D3-FA",
                            )
                        )
                    continue

                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                member_bytes = extracted.read(lim.max_member_bytes + 1)
                total_uncompressed += len(member_bytes)
                if len(member_bytes) > lim.max_member_bytes or total_uncompressed > lim.max_total_bytes:
                    break

                member_uri = f"{archive_prefix}!/{normalize_target_path(member.name)}"
                if is_archive_filename(member.name):
                    nested_hits = scan_archive_bytes(
                        member_bytes,
                        archive_name=member.name,
                        target_uri=member_uri,
                        inspector=inspector,
                        limits=lim,
                        depth=depth + 1,
                    )
                    if nested_hits:
                        findings.extend(nested_hits)
                        flagged_members.append(member.name)
                    continue

                member_hits = inspector(member_bytes, member.name, member_uri)
                if member_hits:
                    findings.extend(member_hits)
                    flagged_members.append(member.name)

            if flagged_members:
                findings.append(
                    Finding(
                        id=f"ioc-403-tar-{t_hash}",
                        rule_id="IOC-403",
                        module="archive",
                        severity=Severity.HIGH,
                        title=f"TAR archive encloses {len(flagged_members)} flagged member(s)",
                        description=f"TAR {archive_name!r} contains suspicious member(s): {', '.join(flagged_members[:8])}.",
                        target=target_uri,
                        evidence={"flagged_members": flagged_members[:32]},
                        remediation="Inspect flagged TAR archive members before extraction.",
                        mitre_d3fend="D3-FA",
                    )
                )
    except (tarfile.TarError, EOFError, OSError):
        return findings
    return findings


def _archive_uri_prefix(target_uri: str) -> str:
    if target_uri.startswith("archive://"):
        return target_uri
    if target_uri.startswith("file://"):
        return "archive://" + target_uri[len("file://") :]
    return "archive://" + normalize_target_path(target_uri)


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
