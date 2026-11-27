"""Static triage for Office OOXML, PDF active objects, LNK shortcuts, HTA, and SVG smuggling."""

from __future__ import annotations

import hashlib
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .archive_scanner import ArchiveLimits, is_unsafe_member_path
from .ioc_extractor import extract_strings
from .schema import Finding, Severity

OOXML_EXTENSIONS = frozenset({".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".dotx"})
OLE2_EXTENSIONS = frozenset({".doc", ".xls", ".ppt", ".msi", ".ole"})
LNK_EXTENSIONS = frozenset({".lnk"})
PDF_EXTENSIONS = frozenset({".pdf"})
HTA_EXTENSIONS = frozenset({".hta"})
SVG_EXTENSIONS = frozenset({".svg"})
DOCUMENT_EXTENSIONS = (
    OOXML_EXTENSIONS | OLE2_EXTENSIONS | LNK_EXTENSIONS | PDF_EXTENSIONS | HTA_EXTENSIONS | SVG_EXTENSIONS
)

_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE2_MACRO_STREAM_HINTS = ("vba", "macros", "_vba_project", "thisdocument", "thisworkbook", "__srp_")

_LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00F"

_DDE_RE = re.compile(
    r"(?:DDEAUTO|DDE\b[^<\n]{0,80}(?:cmd|power" + r"shell|mshta)|=(?:cmd|power" + r"shell|mshta)\s*\|)",
    re.IGNORECASE,
)
_VBA_AUTOEXEC_TOKENS = ("AutoOpen", "Document_Open", "Workbook_Open", "Auto_Open", "AutoExec", "WScript.Shell")

_PDF_HEX_ESCAPE_RE = re.compile(rb"#([0-9a-fA-F]{2})")
_PDF_SUSPICIOUS_NAMES_RE = re.compile(rb"/(JavaScript|JS|Launch|RichMedia|XFA)\b")
_PDF_ACTION_TRIGGER_RE = re.compile(rb"/(OpenAction|AA)\b")
_PDF_SECONDARY_ACTION_RE = re.compile(rb"/(JavaScript|JS|Launch|URI|GoToR|SubmitForm|ImportData)\b")
_PDF_EMBED_EXEC_RE = re.compile(
    rb"/EmbeddedFile\b|/F(?:S|\b)\s*\([^)]{1,180}\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|lnk|scr|jar)\)",
    re.IGNORECASE,
)

_LOLBIN_RE = re.compile(
    r"\b(?:power" + r"shell|pw" + r"sh|cmd(?:\.exe)?|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)\b",
    re.IGNORECASE,
)
_LOLBIN_ARG_RE = re.compile(
    r"(?:-e(?:nc(?:odedcommand)?)?\b|https?://|FromBase64" + r"String|IEX\b|/c\s+|javascr" + r"ipt:)",
    re.IGNORECASE,
)
_HTA_DANGEROUS_RE = re.compile(
    r"<\s*script\b[^\n>]*>|WScript\.Shell|ActiveXObject|Shell\.Application",
    re.IGNORECASE,
)
_SVG_SMUGGLE_RE = re.compile(
    r"<\s*script\b|\bon(?:load|error|begin)\s*=|msSaveOrOpenBlob|atob\s*\([^)]{0,160}Blob\s*\(",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DocumentReport:
    """Structured metadata returned from inspecting document or shortcut payloads."""

    doc_type: str
    indicators: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)
    lnk_metadata: dict[str, str] = field(default_factory=dict)
    ole_streams: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_type": self.doc_type,
            "indicators": self.indicators,
            "external_links": self.external_links,
            "lnk_metadata": self.lnk_metadata,
            "ole_streams": self.ole_streams,
        }


def is_document_filename(name: str) -> bool:
    """Return True if filename matches Office OOXML/OLE2, PDF, LNK, HTA, or SVG."""
    return Path(name).suffix.lower() in DOCUMENT_EXTENSIONS


def inspect_document(
    data: bytes,
    *,
    filename: str,
    target_uri: str,
) -> tuple[DocumentReport, list[Finding]]:
    """Run static non-executing triage on OOXML, OLE2, PDF, LNK, HTA, and SVG artifacts."""
    ext = Path(filename).suffix.lower()
    t_hash = _short_hash(target_uri)

    if ext in OOXML_EXTENSIONS:
        return _analyze_ooxml(data, filename, target_uri, t_hash)
    if ext in OLE2_EXTENSIONS or data[:8] == _OLE2_MAGIC:
        return _analyze_ole2(data, filename, target_uri, t_hash)
    if ext in PDF_EXTENSIONS or data.lstrip()[:5] == b"%PDF-":
        return _analyze_pdf(data, target_uri, t_hash)
    if ext in LNK_EXTENSIONS or (len(data) >= 20 and data[:4] == b"L\x00\x00\x00" and data[4:20] == _LNK_CLSID):
        return _analyze_lnk(data, target_uri, t_hash)
    if ext in HTA_EXTENSIONS:
        return _analyze_hta(data, target_uri, t_hash)
    if ext in SVG_EXTENSIONS:
        return _analyze_svg(data, target_uri, t_hash)
    return DocumentReport(doc_type="unknown"), []


def _analyze_ooxml(data: bytes, filename: str, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    rep = DocumentReport(doc_type="ooxml")
    findings: list[Finding] = []
    if data[:4] != b"PK\x03\x04":
        return rep, findings

    lim = ArchiveLimits(max_members=300, max_member_bytes=10 * 1024 * 1024, max_total_bytes=25 * 1024 * 1024)
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            total_read = 0
            for idx, info in enumerate(zf.infolist()):
                if idx >= lim.max_members:
                    findings.append(
                        Finding(
                            id=f"ioc-402-ooxml-{t_hash}",
                            rule_id="IOC-402",
                            module="archive",
                            severity=Severity.HIGH,
                            title=f"OOXML archive exceeds member limit ({lim.max_members})",
                            description=f"Document {filename!r} exceeds safe ZIP entry limit.",
                            target=target_uri,
                            evidence={"member_count": len(zf.infolist())},
                            remediation="Quarantine malformed or archive-bomb document.",
                            mitre_d3fend="D3-FA",
                        )
                    )
                    break
                if is_unsafe_member_path(info.filename):
                    findings.append(
                        Finding(
                            id=f"ioc-401-ooxml-{t_hash}",
                            rule_id="IOC-401",
                            module="archive",
                            severity=Severity.CRITICAL,
                            title="OOXML package contains Zip Slip traversal path",
                            description=f"OOXML entry {info.filename!r} attempts parent path traversal.",
                            target=target_uri,
                            evidence={"member": info.filename},
                            remediation="Reject tampered Office package immediately.",
                            mitre_d3fend="D3-FA",
                        )
                    )
                    continue
                if info.is_dir() or info.file_size > lim.max_member_bytes:
                    continue
                if (total_read + info.file_size) > lim.max_total_bytes:
                    break

                with zf.open(info, "r") as stream:
                    raw = stream.read(lim.max_member_bytes + 1)
                total_read += len(raw)
                low_name = info.filename.lower()

                if low_name.endswith(("vbaproject.bin", "vbadata.xml")) or "/activex/" in f"/{low_name}":
                    rep.indicators.append(f"macro_stream:{info.filename}")
                    vba_strings = "\n".join(extract_strings(raw, min_len=5, max_strings=1500))
                    auto_hits = [tok for tok in _VBA_AUTOEXEC_TOKENS if tok.lower() in vba_strings.lower()]
                    for hit in auto_hits:
                        rep.indicators.append(f"vba_trigger:{hit}")

                elif low_name.endswith(".rels"):
                    _inspect_ooxml_rels(raw, rep)

                elif low_name.endswith(".xml"):
                    text = raw.decode("utf-8", errors="ignore")
                    if _DDE_RE.search(text):
                        rep.indicators.append(f"dde_formula:{info.filename}")
    except zipfile.BadZipFile:
        return rep, findings

    if rep.indicators or rep.external_links:
        findings.append(
            Finding(
                id=f"ioc-207-{t_hash}",
                rule_id="IOC-207",
                module="static",
                severity=Severity.HIGH,
                title="Office document contains macros, external template link, or DDE trigger",
                description=(
                    f"OOXML analysis of {filename!r} flagged: "
                    f"{', '.join((rep.indicators + rep.external_links)[:6])}."
                ),
                target=target_uri,
                evidence={"indicators": rep.indicators, "external_links": rep.external_links},
                remediation="Strip VBA macros/external template references or open strictly inside an isolated viewer.",
                mitre_d3fend="D3-FA",
            )
        )
    return rep, findings


def _inspect_ooxml_rels(raw_xml: bytes, rep: DocumentReport) -> None:
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return
    for elem in root.iter():
        if not elem.tag.endswith("Relationship"):
            continue
        mode = (elem.attrib.get("TargetMode") or "").strip().lower()
        target = (elem.attrib.get("Target") or "").strip()
        rel_type = (elem.attrib.get("Type") or "").strip().lower()
        if mode != "external" or not target:
            continue
        low_target = target.lower()
        is_risky_type = any(k in rel_type for k in ("attachedtemplate", "externallink", "oleobject", "subdocument", "frame"))
        is_unc_or_file = low_target.startswith(("\\\\", "file://"))
        if is_risky_type or is_unc_or_file:
            rep.indicators.append(f"external_rel:{rel_type.rsplit('/', 1)[-1]}")
            rep.external_links.append(target)


def _analyze_ole2(data: bytes, filename: str, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    """Bounded pure-Python CFBF header/FAT/directory parser for legacy Office OLE2 files."""
    rep = DocumentReport(doc_type="ole2")
    if len(data) < 512 or data[:8] != _OLE2_MAGIC:
        return rep, []

    sector_shift = struct.unpack("<H", data[30:32])[0]
    if sector_shift < 9 or sector_shift > 12:
        return rep, []
    sector_size = 1 << sector_shift
    first_dir_sect = struct.unpack("<I", data[48:52])[0]

    fat_table = _read_ole2_fat(data, sector_size)
    dir_bytes = _read_ole2_chain(data, first_dir_sect, sector_size, fat_table, max_sectors=256)
    if not dir_bytes:
        start_off = (first_dir_sect + 1) * sector_size
        if start_off + sector_size <= len(data):
            dir_bytes = data[start_off : start_off + sector_size]

    has_macro_storage = False
    for off in range(0, len(dir_bytes) - 127, 128):
        entry = dir_bytes[off : off + 128]
        obj_type = entry[66]
        name_len = struct.unpack("<H", entry[64:66])[0]
        if obj_type not in (1, 2, 5) or name_len < 2 or name_len > 64 or name_len % 2 != 0:
            continue
        raw_name = entry[: name_len - 2].decode("utf-16le", errors="ignore").strip("\x00 ")
        clean_name = "".join(ch for ch in raw_name if ch.isprintable()).strip()
        if not clean_name:
            continue
        if len(rep.ole_streams) < 128:
            rep.ole_streams.append(clean_name)
        low = clean_name.lower()
        if low in _OLE2_MACRO_STREAM_HINTS or any(h in low for h in ("_vba_project", "__srp_", "autoopen")):
            has_macro_storage = True
            marker = f"ole2_macro_stream:{clean_name}"
            if marker not in rep.indicators:
                rep.indicators.append(marker)

    bounded_strings = "\n".join(extract_strings(data[: min(len(data), 1024 * 1024)], min_len=4, max_strings=2000))
    if _DDE_RE.search(bounded_strings):
        rep.indicators.append("ole2_dde_formula")
    if has_macro_storage:
        low_strings = bounded_strings.lower()
        for tok in _VBA_AUTOEXEC_TOKENS:
            if tok.lower() in low_strings:
                marker = f"vba_trigger:{tok}"
                if marker not in rep.indicators:
                    rep.indicators.append(marker)

    if not rep.indicators:
        return rep, []

    finding = Finding(
        id=f"ioc-207-ole2-{t_hash}",
        rule_id="IOC-207",
        module="static",
        severity=Severity.HIGH,
        title="Legacy OLE2 Office document embeds VBA macro storage or DDE trigger",
        description=f"CFBF inspection of {filename!r} flagged: {', '.join(rep.indicators[:6])}.",
        target=target_uri,
        evidence={"indicators": rep.indicators, "ole_streams": rep.ole_streams[:32]},
        remediation="Strip VBA macros or DDE links from legacy Office documents and open in an isolated viewer.",
        mitre_d3fend="D3-FA",
    )
    return rep, [finding]


def _read_ole2_fat(data: bytes, sector_size: int) -> list[int]:
    fat_sids = [sid for sid in struct.unpack("<109I", data[76:512]) if sid < 0xFFFFFFFA]
    table: list[int] = []
    for sid in fat_sids[:64]:
        off = (sid + 1) * sector_size
        if off + sector_size > len(data):
            break
        cnt = sector_size // 4
        table.extend(struct.unpack(f"<{cnt}I", data[off : off + sector_size]))
    return table


def _read_ole2_chain(
    data: bytes,
    start_sid: int,
    sector_size: int,
    fat_table: list[int],
    *,
    max_sectors: int = 256,
) -> bytes:
    out = bytearray()
    visited: set[int] = set()
    cur = start_sid
    steps = 0
    while cur < 0xFFFFFFFA and cur not in visited and steps < max_sectors:
        visited.add(cur)
        off = (cur + 1) * sector_size
        if off + sector_size > len(data):
            break
        out.extend(data[off : off + sector_size])
        steps += 1
        if cur >= len(fat_table):
            break
        cur = fat_table[cur]
    return bytes(out)


def _decode_pdf_hex_names(data: bytes) -> bytes:
    return _PDF_HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), data)


def _analyze_pdf(data: bytes, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    rep = DocumentReport(doc_type="pdf")
    if data.lstrip()[:5] != b"%PDF-":
        return rep, []

    normalized = _decode_pdf_hex_names(data)
    for m in _PDF_SUSPICIOUS_NAMES_RE.finditer(normalized):
        tag = m.group(1).decode("ascii", errors="ignore")
        marker = f"pdf_name:/{tag}"
        if marker not in rep.indicators:
            rep.indicators.append(marker)

    if _PDF_ACTION_TRIGGER_RE.search(normalized) and _PDF_SECONDARY_ACTION_RE.search(normalized):
        rep.indicators.append("pdf_auto_action_chain")

    if _PDF_EMBED_EXEC_RE.search(normalized):
        rep.indicators.append("pdf_embedded_file_exec")

    if not rep.indicators:
        return rep, []

    finding = Finding(
        id=f"ioc-208-{t_hash}",
        rule_id="IOC-208",
        module="static",
        severity=Severity.HIGH,
        title="PDF embeds active JavaScript, Launch, OpenAction, or suspicious attachment",
        description=f"Normalized PDF structure flagged dangerous tags: {', '.join(rep.indicators)}.",
        target=target_uri,
        evidence={"indicators": rep.indicators},
        remediation="Disarm PDF active scripts and launch actions or inspect in an isolated PDF viewer.",
        mitre_d3fend="D3-FA",
    )
    return rep, [finding]


def _analyze_lnk(data: bytes, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    rep = DocumentReport(doc_type="lnk")
    meta = _parse_lnk_string_data(data)
    rep.lnk_metadata = meta

    combined_fields = " ".join(meta.values()).strip()
    if not combined_fields:
        combined_fields = "\n".join(extract_strings(data, min_len=4, max_strings=400))

    has_lolbin = _LOLBIN_RE.search(combined_fields)
    has_risk_arg = _LOLBIN_ARG_RE.search(combined_fields)
    if has_lolbin and has_risk_arg:
        rep.indicators.append(f"lnk_lolbin:{has_lolbin.group(0).lower()}")

    if not rep.indicators:
        return rep, []

    finding = Finding(
        id=f"ioc-209-lnk-{t_hash}",
        rule_id="IOC-209",
        module="static",
        severity=Severity.HIGH,
        title="Windows LNK shortcut invokes LOLBin with suspicious execution flags",
        description=f"Shell Link metadata references command interpreter execution: {combined_fields[:160]}.",
        target=target_uri,
        evidence={"indicators": rep.indicators, "lnk_metadata": meta},
        remediation="Quarantine shortcut file and inspect full command-line arguments safely.",
        mitre_d3fend="D3-FA",
    )
    return rep, [finding]


def _parse_lnk_string_data(data: bytes) -> dict[str, str]:
    """Minimal MS-SHLLINK binary header/StringData extractor."""
    if len(data) < 76 or data[:4] != b"L\x00\x00\x00" or data[4:20] != _LNK_CLSID:
        return {}
    flags = struct.unpack("<I", data[20:24])[0]
    is_unicode = bool(flags & 0x80)
    off = 76

    if flags & 0x01:  # HasLinkTargetIDList
        if off + 2 > len(data):
            return {}
        id_list_size = struct.unpack("<H", data[off : off + 2])[0]
        off += 2 + id_list_size

    if flags & 0x02:  # HasLinkInfo
        if off + 4 > len(data):
            return {}
        link_info_size = struct.unpack("<I", data[off : off + 4])[0]
        off += link_info_size

    parsed: dict[str, str] = {}
    for flag_bit, field_name in (
        (0x04, "description"),
        (0x08, "relative_path"),
        (0x10, "working_dir"),
        (0x20, "arguments"),
        (0x40, "icon_location"),
    ):
        if not (flags & flag_bit):
            continue
        if off + 2 > len(data):
            break
        char_cnt = struct.unpack("<H", data[off : off + 2])[0]
        off += 2
        byte_len = char_cnt * (2 if is_unicode else 1)
        if off + byte_len > len(data):
            break
        raw_str = data[off : off + byte_len]
        off += byte_len
        decoded = raw_str.decode("utf-16le" if is_unicode else "latin-1", errors="ignore").strip("\x00 ")
        if decoded:
            parsed[field_name] = decoded
    return parsed


def _analyze_hta(data: bytes, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    rep = DocumentReport(doc_type="hta")
    text = data.decode("utf-8", errors="ignore")
    if _HTA_DANGEROUS_RE.search(text) and (_LOLBIN_RE.search(text) or "WScript.Shell" in text or "ActiveXObject" in text):
        rep.indicators.append("hta_active_script")
        return rep, [
            Finding(
                id=f"ioc-209-hta-{t_hash}",
                rule_id="IOC-209",
                module="static",
                severity=Severity.HIGH,
                title="HTA payload embeds Windows Script Host or LOLBin execution",
                description="HTML Application triggers scripting host objects or command execution.",
                target=target_uri,
                evidence={"indicators": rep.indicators},
                remediation="Block untrusted .hta execution via policy and inspect contained script blocks.",
                mitre_d3fend="D3-FA",
            )
        ]
    return rep, []


def _analyze_svg(data: bytes, target_uri: str, t_hash: str) -> tuple[DocumentReport, list[Finding]]:
    rep = DocumentReport(doc_type="svg")
    text = data.decode("utf-8", errors="ignore")
    match = _SVG_SMUGGLE_RE.search(text)
    if match is None:
        return rep, []
    rep.indicators.append("svg_active_script_or_smuggling")
    return rep, [
        Finding(
            id=f"ioc-209-svg-{t_hash}",
            rule_id="IOC-209",
            module="static",
            severity=Severity.HIGH,
            title="SVG document embeds active script handler or HTML smuggling logic",
            description=f"SVG markup triggered dangerous active tag/smuggling pattern ({match.group(0)[:60]!r}).",
            target=target_uri,
            evidence={"indicators": rep.indicators, "sample": match.group(0)[:100]},
            remediation="Sanitize SVG uploads with strict XML allowlists and disallow embedded scripts.",
            mitre_d3fend="D3-FA",
        )
    ]


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
