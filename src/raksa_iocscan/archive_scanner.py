"""Bounded in-memory ZIP and TAR/TGZ archive scanner with Zip Slip and Zip Bomb guards."""

from __future__ import annotations

import hashlib
import io
import posixpath
import re
import struct
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .schema import Finding, Severity, normalize_target_path

ARCHIVE_SUFFIXES = (".zip", ".jar", ".whl", ".tar", ".tgz", ".tar.gz", ".7z", ".rar")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_DANGEROUS_ARCHIVE_EXEC_EXTS = (
    ".exe",
    ".dll",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".hta",
    ".lnk",
    ".jar",
    ".msi",
    ".pif",
    ".com",
)
_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
_7Z_AES_CODEC = b"\x06\xf1\x07\x01"
_RAR4_MAGIC = b"Rar!\x1a\x07\x00"
_RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"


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
    elif low.endswith(".7z") or data.startswith(_7Z_MAGIC):
        findings.extend(_scan_7z_bytes(data, archive_name, target_uri, lim))
    elif low.endswith(".rar") or data.startswith(b"Rar!\x1a\x07"):
        findings.extend(_scan_rar_bytes(data, archive_name, target_uri, lim))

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


def _scan_7z_bytes(data: bytes, archive_name: str, target_uri: str, lim: ArchiveLimits) -> list[Finding]:
    """Static metadata inspector for 7z headers, AES encryption, Zip Slip paths, and executable payloads."""
    if len(data) < 32 or not data.startswith(_7Z_MAGIC):
        return []
    next_off, next_sz = struct.unpack("<QQ", data[12:28])
    hdr_start = 32 + next_off
    if next_sz > 16 * 1024 * 1024 or hdr_start + next_sz > len(data):
        return []

    hdr = data[hdr_start : hdr_start + next_sz]
    encrypted = _7Z_AES_CODEC in hdr
    names: list[str] = []
    sizes: list[int] = []
    if hdr[:1] == b"\x01":
        parsed_enc, names, sizes = _parse_7z_plain_header(hdr, lim.max_members)
        encrypted = encrypted or parsed_enc

    return _build_7z_rar_findings(
        fmt="7z",
        archive_name=archive_name,
        target_uri=target_uri,
        lim=lim,
        encrypted=encrypted,
        entries=[(n, sizes[idx] if idx < len(sizes) else 0, 0) for idx, n in enumerate(names)],
    )


def _read_7z_vint(buf: bytes, pos: int) -> tuple[int, int] | None:
    if pos >= len(buf):
        return None
    first = buf[pos]
    mask = 0x80
    extra = 0
    while extra < 8 and (first & mask):
        extra += 1
        mask >>= 1
    if pos + 1 + extra > len(buf):
        return None
    val = first & (mask - 1) if extra < 8 else 0
    low_bytes = int.from_bytes(buf[pos + 1 : pos + 1 + extra], "little") if extra > 0 else 0
    if extra < 8:
        val = (val << (8 * extra)) | low_bytes
    else:
        val = low_bytes
    return val, pos + 1 + extra


def _parse_7z_plain_header(hdr: bytes, max_members: int) -> tuple[bool, list[str], list[int]]:
    """Extract member names and unpack sizes from an uncompressed 7z kHeader block."""
    encrypted = _7Z_AES_CODEC in hdr
    names: list[str] = []
    sizes: list[int] = []

    files_pos = hdr.find(b"\x05")
    if files_pos != -1:
        v = _read_7z_vint(hdr, files_pos + 1)
        if v is not None:
            num_files, cur = v
            num_files = min(num_files, max_members)
            steps = 0
            while cur < len(hdr) and steps < 64:
                steps += 1
                prop = hdr[cur]
                cur += 1
                if prop == 0x00:
                    break
                sz_v = _read_7z_vint(hdr, cur)
                if sz_v is None:
                    break
                prop_len, cur = sz_v
                if cur + prop_len > len(hdr):
                    break
                payload = hdr[cur : cur + prop_len]
                cur += prop_len
                if prop == 0x11 and len(payload) > 1:
                    raw_names = payload[1:]  # skip external byte
                    decoded = raw_names.decode("utf-16le", errors="ignore")
                    names = [item for item in decoded.split("\x00") if item][:num_files]

    unpack_pos = hdr.find(b"\x07")
    if unpack_pos != -1 and unpack_pos < (files_pos if files_pos != -1 else len(hdr)):
        cur = unpack_pos + 1
        size_tag_pos = hdr.find(b"\x0c", cur, min(len(hdr), cur + 256))
        if size_tag_pos != -1:
            pos = size_tag_pos + 1
            for _ in range(min(len(names) or 16, max_members)):
                v = _read_7z_vint(hdr, pos)
                if v is None:
                    break
                sz, pos = v
                sizes.append(sz)

    return encrypted, names, sizes


def _scan_rar_bytes(data: bytes, archive_name: str, target_uri: str, lim: ArchiveLimits) -> list[Finding]:
    """Static header inspector for RAR4 and RAR5 archives without external unrar binaries."""
    if data.startswith(_RAR5_MAGIC):
        return _scan_rar5_bytes(data, archive_name, target_uri, lim)
    if data.startswith(_RAR4_MAGIC):
        return _scan_rar4_bytes(data, archive_name, target_uri, lim)
    return []


def _scan_rar4_bytes(data: bytes, archive_name: str, target_uri: str, lim: ArchiveLimits) -> list[Finding]:
    pos = len(_RAR4_MAGIC)
    encrypted = False
    entries: list[tuple[str, int, int]] = []
    blocks = 0

    while pos + 7 <= len(data) and blocks < lim.max_members * 2:
        blocks += 1
        _, head_type, head_flags, head_size = struct.unpack("<HBHH", data[pos : pos + 7])
        if head_size < 7 or pos + head_size > len(data):
            break

        if head_type == 0x73 and (head_flags & 0x0080):
            encrypted = True
            break

        pack_size = 0
        if head_type == 0x74 and pos + 32 <= len(data):
            pack_lo, unp_lo, _, _, _, _, _, name_size, _ = struct.unpack("<IIBIIBBHI", data[pos + 7 : pos + 32])
            extra_off = pos + 32
            pack_hi = 0
            unp_hi = 0
            if head_flags & 0x0100:
                if extra_off + 8 > pos + head_size:
                    break
                pack_hi, unp_hi = struct.unpack("<II", data[extra_off : extra_off + 8])
                extra_off += 8
            pack_size = pack_lo | (pack_hi << 32)
            unp_size = unp_lo | (unp_hi << 32)
            if head_flags & 0x0004:
                encrypted = True
            name_raw = data[extra_off : min(pos + head_size, extra_off + name_size)]
            fname = name_raw.split(b"\x00", 1)[0].decode("utf-8", errors="ignore").strip()
            if fname and not (head_flags & 0x00E0 == 0x00E0):
                entries.append((fname, unp_size, pack_size))
        elif head_flags & 0x8000 and pos + 11 <= len(data):
            pack_size = struct.unpack("<I", data[pos + 7 : pos + 11])[0]

        next_pos = pos + head_size + pack_size
        if next_pos <= pos:
            break
        pos = next_pos
        if head_type == 0x7B:  # ENDARC
            break

    return _build_7z_rar_findings(
        fmt="rar4",
        archive_name=archive_name,
        target_uri=target_uri,
        lim=lim,
        encrypted=encrypted,
        entries=entries,
    )


def _read_rar5_vint(buf: bytes, pos: int) -> tuple[int, int] | None:
    val = 0
    shift = 0
    for idx in range(10):
        if pos + idx >= len(buf):
            return None
        byte = buf[pos + idx]
        val |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return val, pos + idx + 1
        shift += 7
    return None


def _scan_rar5_bytes(data: bytes, archive_name: str, target_uri: str, lim: ArchiveLimits) -> list[Finding]:
    pos = len(_RAR5_MAGIC)
    encrypted = False
    entries: list[tuple[str, int, int]] = []
    blocks = 0

    while pos + 5 <= len(data) and blocks < lim.max_members * 2:
        blocks += 1
        sz_res = _read_rar5_vint(data, pos + 4)
        if sz_res is None:
            break
        header_size, cur = sz_res
        hdr_start = cur
        hdr_end = hdr_start + header_size
        if header_size == 0 or hdr_end > len(data):
            break

        ht_res = _read_rar5_vint(data, cur)
        if ht_res is None:
            break
        head_type, cur = ht_res
        hf_res = _read_rar5_vint(data, cur)
        if hf_res is None:
            break
        head_flags, cur = hf_res

        extra_size = 0
        if head_flags & 0x0001:
            ex_res = _read_rar5_vint(data, cur)
            if ex_res is None:
                break
            extra_size, cur = ex_res

        data_size = 0
        if head_flags & 0x0002:
            ds_res = _read_rar5_vint(data, cur)
            if ds_res is None:
                break
            data_size, cur = ds_res

        if head_type == 4:  # HEAD_CRYPT
            encrypted = True
            break

        if head_type == 2 and cur < hdr_end:  # HEAD_FILE
            ff_res = _read_rar5_vint(data, cur)
            us_res = _read_rar5_vint(data, ff_res[1]) if ff_res else None
            at_res = _read_rar5_vint(data, us_res[1]) if us_res else None
            if ff_res and us_res and at_res:
                file_flags, unp_size, cur = ff_res[0], us_res[0], at_res[1]
                if file_flags & 0x0002:
                    cur += 4
                if file_flags & 0x0004:
                    cur += 4
                comp_res = _read_rar5_vint(data, cur)
                os_res = _read_rar5_vint(data, comp_res[1]) if comp_res else None
                nl_res = _read_rar5_vint(data, os_res[1]) if os_res else None
                if nl_res:
                    name_len, n_pos = nl_res
                    fname = data[n_pos : min(hdr_end, n_pos + name_len)].decode("utf-8", errors="ignore").strip()
                    if extra_size > 0 and hdr_end - extra_size >= n_pos + name_len:
                        ex_cur = hdr_end - extra_size
                        while ex_cur < hdr_end:
                            rs = _read_rar5_vint(data, ex_cur)
                            if rs is None or rs[0] == 0:
                                break
                            rec_sz, r_pos = rs
                            rt = _read_rar5_vint(data, r_pos)
                            if rt and rt[0] == 0x01:  # FHEXTRA_CRYPT
                                encrypted = True
                            ex_cur = r_pos + rec_sz
                    if fname and not (file_flags & 0x0001):
                        entries.append((fname, unp_size, data_size))

        pos = hdr_end + data_size
        if head_type == 5:  # HEAD_ENDARC
            break

    return _build_7z_rar_findings(
        fmt="rar5",
        archive_name=archive_name,
        target_uri=target_uri,
        lim=lim,
        encrypted=encrypted,
        entries=entries,
    )


def _build_7z_rar_findings(
    *,
    fmt: str,
    archive_name: str,
    target_uri: str,
    lim: ArchiveLimits,
    encrypted: bool,
    entries: list[tuple[str, int, int]],
) -> list[Finding]:
    findings: list[Finding] = []
    t_hash = _short_hash(target_uri)
    exec_members: list[str] = []
    total_unp = 0

    for name, unp_size, pack_size in entries[: lim.max_members]:
        total_unp += unp_size
        if is_unsafe_member_path(name):
            findings.append(
                Finding(
                    id=f"ioc-401-{fmt}-{t_hash}",
                    rule_id="IOC-401",
                    module="archive",
                    severity=Severity.CRITICAL,
                    title=f"{fmt.upper()} archive contains path traversal entry",
                    description=f"Member {name!r} inside {archive_name!r} attempts path traversal outside extraction root.",
                    target=target_uri,
                    evidence={"format": fmt, "member": name},
                    remediation="Reject and quarantine this archive immediately.",
                    mitre_d3fend="D3-FA",
                )
            )
        ratio = (unp_size / pack_size) if pack_size > 0 else 0.0
        if unp_size > lim.max_member_bytes or total_unp > lim.max_total_bytes or (unp_size >= 1024 * 1024 and ratio > lim.max_ratio):
            findings.append(
                Finding(
                    id=f"ioc-402-{fmt}-{t_hash}",
                    rule_id="IOC-402",
                    module="archive",
                    severity=Severity.HIGH,
                    title=f"{fmt.upper()} member exceeds size or compression ratio guard",
                    description=f"Member {name!r} declares {unp_size} uncompressed bytes (ratio {ratio:.1f}x).",
                    target=target_uri,
                    evidence={"format": fmt, "member": name, "unpacked_size": unp_size, "ratio": round(ratio, 2)},
                    remediation="Block archive ingestion before unpacking.",
                    mitre_d3fend="D3-FA",
                )
            )
        if name.lower().endswith(_DANGEROUS_ARCHIVE_EXEC_EXTS):
            exec_members.append(name)

    if len(entries) > lim.max_members:
        findings.append(
            Finding(
                id=f"ioc-402-{fmt}-members-{t_hash}",
                rule_id="IOC-402",
                module="archive",
                severity=Severity.HIGH,
                title=f"{fmt.upper()} archive exceeds member limit ({lim.max_members})",
                description=f"Archive {archive_name!r} declares more than {lim.max_members} entries.",
                target=target_uri,
                evidence={"format": fmt, "member_count": len(entries)},
                remediation="Block high-count untrusted archive.",
                mitre_d3fend="D3-FA",
            )
        )

    if encrypted or exec_members:
        reasons: list[str] = []
        if encrypted:
            reasons.append("encrypted_headers_or_entries")
        if exec_members:
            reasons.append(f"executable_entries({', '.join(exec_members[:5])})")
        findings.append(
            Finding(
                id=f"ioc-404-{fmt}-{t_hash}",
                rule_id="IOC-404",
                module="archive",
                severity=Severity.HIGH,
                title=f"{fmt.upper()} archive exhibits encryption evasion or executable payload",
                description=f"Static {fmt.upper()} header scan of {archive_name!r} flagged: {'; '.join(reasons)}.",
                target=target_uri,
                evidence={"format": fmt, "encrypted": encrypted, "executable_members": exec_members[:20]},
                remediation="Quarantine password-protected or executable-bearing 7z/RAR archives until verified cleanly.",
                mitre_d3fend="D3-FA",
            )
        )

    return findings


def _archive_uri_prefix(target_uri: str) -> str:
    if target_uri.startswith("archive://"):
        return target_uri
    if target_uri.startswith("file://"):
        return "archive://" + target_uri[len("file://") :]
    return "archive://" + normalize_target_path(target_uri)


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
