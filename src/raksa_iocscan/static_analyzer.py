"""Pure-Python static analyzers for PE/ELF/Mach-O headers, entropy, masquerading, and scripts."""

from __future__ import annotations

import hashlib
import math
import re
import struct
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .ioc_extractor import extract_strings
from .schema import Finding, Severity

DEFAULT_ENTROPY_THRESHOLD = 7.3
SECTION_ENTROPY_THRESHOLD = 7.2

_COMPRESSED_EXTENSIONS = frozenset({
    ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".apk",
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf", ".woff", ".woff2", ".pyc",
    ".mp3", ".mp4", ".webm", ".ogg",
})

_NON_EXEC_EXTENSIONS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".png", ".jpg",
    ".jpeg", ".gif", ".bmp", ".svg", ".txt", ".csv", ".json", ".xml", ".md",
    ".yml", ".yaml", ".toml", ".ini", ".cfg",
})

_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|txt|csv)\.(?:exe|scr|bat|cmd|ps1|vbs|com|pif|hta)$",
    re.IGNORECASE,
)

_SCRIPT_EXTENSIONS = frozenset({".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".bash", ".py", ".php", ".rb"})
_PACKER_SECTION_HINTS = ("upx", "aspack", "mpress", "themida", "vmp", "nsp", "enigma", "petite")

_PE_INJECTION_APIS = frozenset({
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "CreateRemoteThreadEx",
    "NtUnmapViewOfSection",
    "ZwUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
    "OpenProcess",
    "VirtualProtectEx",
})

_ELF_SUSPICIOUS_APIS = frozenset({
    "memfd_create",
    "fexecve",
    "execveat",
    "ptrace",
    "process_vm_writev",
})

# Script heuristics assembled from split literals so source self-scans remain clean.
_SCRIPT_CHAINS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "powershell-encoded-cradle",
        re.compile(
            r"power" + r"shell[^\n]{0,180}(?:-e\b|-enc\b|-encodedcommand\b|IEX\b|Invoke-Ex" + r"pression)[^\n]{0,200}(?:Download" + r"String|FromBase64" + r"String|http://|https://)",
            re.IGNORECASE,
        ),
    ),
    (
        "remote-pipe-to-shell",
        re.compile(
            r"\b(?:cur" + r"l|wg" + r"et)\b[^\n]{0,200}\|\s*(?:/usr/bin/|/bin/)?(?:ba|z|da)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "base64-decode-pipe-shell",
        re.compile(
            r"\bbase" + r"64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:/bin/)?(?:ba)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "python-obfuscated-exec",
        re.compile(
            r"\bex" + r"ec\s*\([^\n]{0,80}(?:b64" + r"decode|decompress\s*\(|codecs\.decode)",
            re.IGNORECASE,
        ),
    ),
    (
        "php-obfuscated-eval",
        re.compile(
            r"\bev" + r"al\s*\(\s*(?:base64_" + r"decode|gzinflate|str_rot13)\s*\(",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(slots=True)
class BinarySectionInfo:
    """Section or segment summary for PE, ELF, and Mach-O executables."""

    name: str
    virtual_size: int
    raw_size: int
    entropy: float
    readable: bool
    writable: bool
    executable: bool

    @property
    def is_rwx(self) -> bool:
        return self.readable and self.writable and self.executable

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "virtual_size": self.virtual_size,
            "raw_size": self.raw_size,
            "entropy": round(self.entropy, 3),
            "rwx": self.is_rwx,
        }


@dataclass(slots=True)
class BinaryReport:
    """Structured static triage metadata for inspected files or binaries."""

    file_type: str
    size: int
    entropy: float
    sections: list[BinarySectionInfo] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    imphash: str = ""
    hardening: dict[str, Any] = field(default_factory=dict)
    overlay_size: int = 0
    compile_timestamp: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_type": self.file_type,
            "size": self.size,
            "entropy": round(self.entropy, 4),
            "sections": [s.to_dict() for s in self.sections],
            "imports": self.imports[:64],
            "imphash": self.imphash,
            "hardening": self.hardening,
            "overlay_size": self.overlay_size,
            "compile_timestamp": self.compile_timestamp,
        }


def compute_pe_imphash(imports: list[str]) -> str:
    """Compute canonical PE import hash (lowercase dll.func list MD5)."""
    if not imports:
        return ""
    normalized: list[str] = []
    for entry in imports:
        if "!" not in entry:
            continue
        dll_raw, fn_raw = entry.split("!", 1)
        dll_low = dll_raw.strip().lower()
        for ext in (".dll", ".ocx", ".sys"):
            if dll_low.endswith(ext):
                dll_low = dll_low[: -len(ext)]
                break
        fn_low = fn_raw.strip().lower()
        if dll_low and fn_low:
            normalized.append(f"{dll_low}.{fn_low}")
    if not normalized:
        return ""
    return hashlib.md5(",".join(normalized).encode("ascii", errors="ignore")).hexdigest()


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits per byte (0.0 to 8.0)."""
    total = len(data)
    if total == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def detect_magic(data: bytes) -> str:
    """Identify binary or container file format strictly via magic bytes."""
    if len(data) >= 4:
        if data[:4] == b"\x7fELF":
            return "elf"
        if data[:4] in (
            b"\xfe\xed\xfa\xce",
            b"\xce\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xcf\xfa\xed\xfe",
        ):
            return "macho"
        if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
            # Distinguish Fat Mach-O from Java .class bytecode by reasonable nfat_arch count.
            nfat = struct.unpack(">I", data[4:8])[0]
            if 1 <= nfat <= 16:
                return "macho"
        if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
            return "zip"
        if data[:2] == b"\x1f\x8b":
            return "gzip"
        if data[:5] == b"%PDF-":
            return "pdf"
    if len(data) >= 2 and data[:2] == b"MZ":
        if len(data) >= 64:
            e_lfanew = struct.unpack("<I", data[60:64])[0]
            if e_lfanew + 4 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
                return "pe"
        return "pe"
    if data.lstrip().startswith(b"#!"):
        return "script"
    return "unknown"


def inspect_binary_and_heuristics(
    data: bytes,
    *,
    filename: str,
    target_uri: str,
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
) -> tuple[BinaryReport, list[Finding]]:
    """Run static PE/ELF/Mach-O parsing, entropy, masquerading, and script checks."""
    magic = detect_magic(data)
    overall_entropy = shannon_entropy(data)
    findings: list[Finding] = []
    t_hash = _short_hash(target_uri)
    ext = Path(filename).suffix.lower()

    report = BinaryReport(file_type=magic, size=len(data), entropy=overall_entropy)

    # IOC-202: Executable disguised with non-executable or double extension
    if magic in ("pe", "elf", "macho") and (ext in _NON_EXEC_EXTENSIONS or _DOUBLE_EXT_RE.search(filename)):
        findings.append(
            Finding(
                id=f"ioc-202-{t_hash}",
                rule_id="IOC-202",
                module="static",
                severity=Severity.HIGH,
                title=f"Executable ({magic.upper()}) masquerading as {ext or 'document'}",
                description=(
                    f"File {filename!r} contains a {magic.upper()} executable header while carrying extension {ext!r}."
                ),
                target=target_uri,
                evidence={"detected_magic": magic, "filename": filename, "extension": ext},
                remediation="Do not open or distribute this file as a document; quarantine and inspect origin.",
                mitre_d3fend="D3-FA",
            )
        )

    if magic == "pe":
        findings.extend(_analyze_pe(data, report, target_uri, t_hash))
    elif magic == "elf":
        findings.extend(_analyze_elf(data, report, target_uri, t_hash))
    elif magic == "macho":
        findings.extend(_analyze_macho(data, report, target_uri, t_hash))

    # IOC-201: Whole-file high entropy (skip naturally compressed extensions)
    already_entropy_hit = any(f.rule_id == "IOC-201" for f in findings)
    if (
        not already_entropy_hit
        and ext not in _COMPRESSED_EXTENSIONS
        and len(data) >= 4096
        and overall_entropy >= entropy_threshold
    ):
        findings.append(
            Finding(
                id=f"ioc-201-file-{t_hash}",
                rule_id="IOC-201",
                module="static",
                severity=Severity.HIGH,
                title=f"High file Shannon entropy ({overall_entropy:.2f} bits/byte)",
                description=(
                    f"Artifact exhibits high Shannon entropy ({overall_entropy:.3f} >= {entropy_threshold:.2f}), "
                    "typical of packed, encrypted, or obfuscated payloads."
                ),
                target=target_uri,
                evidence={"entropy": round(overall_entropy, 4), "threshold": entropy_threshold, "size": len(data)},
                remediation="Inspect artifact with YARA or sandbox triage to verify whether packing/encryption is legitimate.",
                mitre_d3fend="D3-FE",
            )
        )

    # IOC-206: Script obfuscation / remote dropper chains
    is_script = ext in _SCRIPT_EXTENSIONS or magic == "script"
    if is_script and len(data) <= 2 * 1024 * 1024:
        text = data.decode("utf-8", errors="ignore")
        for kind, pat in _SCRIPT_CHAINS:
            match = pat.search(text)
            if match is not None:
                lineno = text[: match.start()].count("\n") + 1
                findings.append(
                    Finding(
                        id=f"ioc-206-{kind}-{t_hash}",
                        rule_id="IOC-206",
                        module="static",
                        severity=Severity.HIGH,
                        title=f"Obfuscated script or dropper chain ({kind})",
                        description=f"Script contains suspicious execution/obfuscation pattern ({kind}) at line {lineno}.",
                        target=target_uri,
                        evidence={"pattern_kind": kind, "line": lineno, "sample": match.group(0)[:120]},
                        remediation="Inspect script logic manually and reject encoded/remote-piped execution in CI or hosts.",
                        mitre_d3fend="D3-PSA",
                    )
                )
                break

    return report, findings


def _analyze_pe(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(data) < 64:
        return findings
    e_lfanew = struct.unpack("<I", data[60:64])[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return findings

    coff_off = e_lfanew + 4
    machine, num_sections, timestamp, _, _, opt_size, _ = struct.unpack(
        "<HHIIIHH", data[coff_off : coff_off + 20]
    )
    report.compile_timestamp = timestamp
    opt_off = coff_off + 20
    if opt_off + 2 > len(data):
        return findings

    opt_magic = struct.unpack("<H", data[opt_off : opt_off + 2])[0]
    is_pe32_plus = opt_magic == 0x20B
    is_pe32 = opt_magic == 0x10B
    dll_chars = 0
    import_rva = 0
    security_size = 0

    if is_pe32 and opt_off + 96 <= len(data):
        dll_chars = struct.unpack("<H", data[opt_off + 70 : opt_off + 72])[0]
        num_dd = min(struct.unpack("<I", data[opt_off + 92 : opt_off + 96])[0], 16)
        dd_off = opt_off + 96
        if num_dd >= 2 and dd_off + 16 <= len(data):
            import_rva, _ = struct.unpack("<II", data[dd_off + 8 : dd_off + 16])
        if num_dd >= 5 and dd_off + 40 <= len(data):
            _, security_size = struct.unpack("<II", data[dd_off + 32 : dd_off + 40])
    elif is_pe32_plus and opt_off + 112 <= len(data):
        dll_chars = struct.unpack("<H", data[opt_off + 70 : opt_off + 72])[0]
        num_dd = min(struct.unpack("<I", data[opt_off + 108 : opt_off + 112])[0], 16)
        dd_off = opt_off + 112
        if num_dd >= 2 and dd_off + 16 <= len(data):
            import_rva, _ = struct.unpack("<II", data[dd_off + 8 : dd_off + 16])
        if num_dd >= 5 and dd_off + 40 <= len(data):
            _, security_size = struct.unpack("<II", data[dd_off + 32 : dd_off + 40])

    has_aslr = bool(dll_chars & 0x0040)
    has_nx = bool(dll_chars & 0x0100)
    report.hardening = {
        "machine": hex(machine),
        "pe_format": "PE32+" if is_pe32_plus else ("PE32" if is_pe32 else "unknown"),
        "aslr": has_aslr,
        "dep_nx": has_nx,
        "signed_security_dir": security_size > 0,
    }

    sec_table_off = opt_off + opt_size
    sec_tuples: list[tuple[int, int, int, int]] = []  # (vaddr, vsize, raw_ptr, raw_size)
    max_raw_end = sec_table_off + min(num_sections, 96) * 40
    rwx_names: list[str] = []
    packer_names: list[str] = []
    high_entropy_secs: list[str] = []

    for idx in range(min(num_sections, 96)):
        soff = sec_table_off + idx * 40
        if soff + 40 > len(data):
            break
        raw_name = data[soff : soff + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace").strip()
        vsize, vaddr, raw_size, raw_ptr, _, _, _, _, chars = struct.unpack("<IIIIIIHHI", data[soff + 8 : soff + 40])
        sec_tuples.append((vaddr, vsize, raw_ptr, raw_size))
        sec_end = min(len(data), raw_ptr + raw_size)
        if sec_end > max_raw_end:
            max_raw_end = sec_end

        sec_bytes = data[raw_ptr:sec_end] if raw_ptr < len(data) and raw_size > 0 else b""
        sec_ent = shannon_entropy(sec_bytes) if sec_bytes else 0.0
        readable = bool(chars & 0x40000000)
        writable = bool(chars & 0x80000000)
        executable = bool(chars & 0x20000000)
        sec_info = BinarySectionInfo(
            name=raw_name or f"sec_{idx}",
            virtual_size=vsize,
            raw_size=raw_size,
            entropy=sec_ent,
            readable=readable,
            writable=writable,
            executable=executable,
        )
        report.sections.append(sec_info)

        if sec_info.is_rwx:
            rwx_names.append(sec_info.name)
        if any(hint in sec_info.name.lower() for hint in _PACKER_SECTION_HINTS):
            packer_names.append(sec_info.name)
        if len(sec_bytes) >= 512 and sec_ent >= SECTION_ENTROPY_THRESHOLD:
            high_entropy_secs.append(f"{sec_info.name} ({sec_ent:.2f})")

    if high_entropy_secs:
        findings.append(
            Finding(
                id=f"ioc-201-pe-{t_hash}",
                rule_id="IOC-201",
                module="static",
                severity=Severity.HIGH,
                title="High-entropy PE section indicates packing or encryption",
                description=f"PE sections exceed {SECTION_ENTROPY_THRESHOLD:.1f} entropy: {', '.join(high_entropy_secs)}.",
                target=target_uri,
                evidence={"sections": high_entropy_secs},
                remediation="Inspect packed sections and validate binary provenance before allowing execution.",
                mitre_d3fend="D3-FE",
            )
        )

    if rwx_names or packer_names:
        findings.append(
            Finding(
                id=f"ioc-203-pe-{t_hash}",
                rule_id="IOC-203",
                module="static",
                severity=Severity.HIGH,
                title="PE exposes RWX section or known packer marker",
                description=(
                    f"PE defines RWX sections ({rwx_names or 'none'}) or packer markers ({packer_names or 'none'})."
                ),
                target=target_uri,
                evidence={"rwx_sections": rwx_names, "packer_sections": packer_names},
                remediation="Reject unsigned binaries with RWX memory sections or unpacker stubs.",
                mitre_d3fend="D3-BA",
            )
        )

    # Parse PE Import Directory (DLLs + imported functions)
    imports = _parse_pe_imports(data, import_rva, sec_tuples, is_pe32_plus)
    report.imports = imports
    report.imphash = compute_pe_imphash(imports)
    risky_hits = sorted({api for sym in imports for api in _PE_INJECTION_APIS if sym.endswith(f"!{api}") or sym == api})
    if len(risky_hits) >= 2:
        findings.append(
            Finding(
                id=f"ioc-204-pe-{t_hash}",
                rule_id="IOC-204",
                module="static",
                severity=Severity.MEDIUM,
                title="PE imports process-injection API cluster",
                description=f"PE import table references multiple sensitive memory/process APIs: {', '.join(risky_hits)}.",
                target=target_uri,
                evidence={"suspicious_apis": risky_hits},
                remediation="Review binary purpose and verify Authenticode signature before trusting execution.",
                mitre_d3fend="D3-BA",
            )
        )

    # Check timestamp anomaly, missing DEP+ASLR, and large overlay
    overlay_size = max(0, len(data) - max_raw_end)
    report.overlay_size = overlay_size
    now_ts = int(time.time())
    anomalies: list[str] = []
    if is_pe32 or is_pe32_plus:
        if not has_aslr and not has_nx:
            anomalies.append("missing_aslr_and_dep")
        if timestamp == 0 or timestamp < 788918400 or timestamp > now_ts + 5 * 365 * 86400:
            anomalies.append(f"anomalous_timestamp({timestamp})")
        if overlay_size > 256 * 1024 and overlay_size > len(data) * 0.35 and security_size == 0:
            anomalies.append(f"unsigned_overlay({overlay_size}_bytes)")

    if anomalies:
        findings.append(
            Finding(
                id=f"ioc-205-pe-{t_hash}",
                rule_id="IOC-205",
                module="static",
                severity=Severity.LOW,
                title="PE build anomalies or missing exploit mitigations",
                description=f"Binary triggered static hygiene indicators: {', '.join(anomalies)}.",
                target=target_uri,
                evidence={"anomalies": anomalies, "hardening": report.hardening, "overlay_size": overlay_size},
                remediation="Verify compiler ASLR/NX hardening flags, reproducible build metadata, and overlay payload.",
                mitre_d3fend="D3-BA",
            )
        )

    return findings


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int, int]]) -> int | None:
    if rva == 0:
        return None
    for vaddr, vsize, raw_ptr, raw_size in sections:
        span = max(vsize, raw_size)
        if vaddr <= rva < vaddr + span:
            return raw_ptr + (rva - vaddr)
    return None


def _read_cstr(data: bytes, off: int, max_len: int = 128) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + max_len))
    if end == -1:
        end = min(len(data), off + max_len)
    return data[off:end].decode("ascii", errors="replace")


def _parse_pe_imports(
    data: bytes,
    import_rva: int,
    sections: list[tuple[int, int, int, int]],
    is_pe32_plus: bool,
) -> list[str]:
    if not import_rva:
        return []
    imp_off = _rva_to_offset(import_rva, sections)
    if imp_off is None:
        return []

    out: list[str] = []
    for dll_idx in range(64):
        desc_off = imp_off + dll_idx * 20
        if desc_off + 20 > len(data):
            break
        orig_first_thunk, _, _, name_rva, first_thunk = struct.unpack("<IIIII", data[desc_off : desc_off + 20])
        if orig_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break
        name_off = _rva_to_offset(name_rva, sections)
        dll_name = _read_cstr(data, name_off) if name_off is not None else "unknown.dll"
        thunk_rva = orig_first_thunk or first_thunk
        thunk_off = _rva_to_offset(thunk_rva, sections)
        if thunk_off is None:
            continue

        step = 8 if is_pe32_plus else 4
        ordinal_flag = 1 << 63 if is_pe32_plus else 1 << 31
        for fn_idx in range(128):
            entry_off = thunk_off + fn_idx * step
            if entry_off + step > len(data):
                break
            val = struct.unpack("<Q" if is_pe32_plus else "<I", data[entry_off : entry_off + step])[0]
            if val == 0:
                break
            if val & ordinal_flag:
                out.append(f"{dll_name}!Ordinal_{val & 0xFFFF}")
            else:
                hint_name_off = _rva_to_offset(val & 0x7FFFFFFF, sections)
                if hint_name_off is not None and hint_name_off + 2 < len(data):
                    fn_name = _read_cstr(data, hint_name_off + 2)
                    if fn_name:
                        out.append(f"{dll_name}!{fn_name}")
            if len(out) >= 512:
                return out
    return out


def _analyze_elf(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(data) < 52:
        return findings

    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else (">" if ei_data == 2 else None)
    if endian is None or ei_class not in (1, 2):
        return findings

    is_64 = ei_class == 2
    if is_64 and len(data) < 64:
        return findings

    if is_64:
        _, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
            f"{endian}HHIQQQIHHHHHH", data[16:64]
        )
    else:
        _, _, _, _, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
            f"{endian}HHIIIIIHHHHHH", data[16:52]
        )

    rwx_segments: list[str] = []
    exec_stack = False
    if e_phoff > 0 and e_phentsize > 0:
        for idx in range(min(e_phnum, 64)):
            poff = e_phoff + idx * e_phentsize
            if is_64 and poff + 56 <= len(data):
                p_type, p_flags, p_offset, _, _, p_filesz, p_memsz, _ = struct.unpack(
                    f"{endian}IIQQQQQQ", data[poff : poff + 56]
                )
            elif not is_64 and poff + 32 <= len(data):
                p_type, p_offset, _, _, p_filesz, p_memsz, p_flags, _ = struct.unpack(
                    f"{endian}IIIIIIII", data[poff : poff + 32]
                )
            else:
                break

            if p_type == 1 and (p_flags & 7) == 7:
                rwx_segments.append(f"PT_LOAD[{idx}]")
            if p_type == 0x6474E551 and (p_flags & 1):
                exec_stack = True

    shstr_bytes = b""
    if e_shoff > 0 and e_shentsize > 0 and e_shstrndx < min(e_shnum, 128):
        str_hdr_off = e_shoff + e_shstrndx * e_shentsize
        if is_64 and str_hdr_off + 64 <= len(data):
            _, _, _, _, str_off, str_sz = struct.unpack(f"{endian}IIQQQQ", data[str_hdr_off : str_hdr_off + 40])
            shstr_bytes = data[str_off : min(len(data), str_off + str_sz)]
        elif not is_64 and str_hdr_off + 40 <= len(data):
            _, _, _, _, str_off, str_sz = struct.unpack(f"{endian}IIIIII", data[str_hdr_off : str_hdr_off + 24])
            shstr_bytes = data[str_off : min(len(data), str_off + str_sz)]

    high_ent_secs: list[str] = []
    packer_secs: list[str] = []
    if e_shoff > 0 and e_shentsize > 0:
        for idx in range(min(e_shnum, 128)):
            soff = e_shoff + idx * e_shentsize
            if is_64 and soff + 64 <= len(data):
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size = struct.unpack(
                    f"{endian}IIQQQQ", data[soff : soff + 40]
                )
            elif not is_64 and soff + 40 <= len(data):
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size = struct.unpack(
                    f"{endian}IIIIII", data[soff : soff + 24]
                )
            else:
                break
            name = _read_cstr(shstr_bytes, sh_name) if shstr_bytes else f"sec_{idx}"
            sec_bytes = (
                data[sh_offset : min(len(data), sh_offset + sh_size)]
                if sh_type != 8 and sh_offset < len(data) and sh_size > 0
                else b""
            )
            ent = shannon_entropy(sec_bytes) if sec_bytes else 0.0
            writable = bool(sh_flags & 0x1)
            executable = bool(sh_flags & 0x4)
            sec_info = BinarySectionInfo(
                name=name or f"sec_{idx}",
                virtual_size=sh_size,
                raw_size=len(sec_bytes),
                entropy=ent,
                readable=bool(sh_flags & 0x2),
                writable=writable,
                executable=executable,
            )
            report.sections.append(sec_info)
            if writable and executable:
                rwx_segments.append(sec_info.name)
            if any(h in sec_info.name.lower() for h in _PACKER_SECTION_HINTS):
                packer_secs.append(sec_info.name)
            if len(sec_bytes) >= 512 and ent >= SECTION_ENTROPY_THRESHOLD:
                high_ent_secs.append(f"{sec_info.name} ({ent:.2f})")

    report.hardening = {
        "elf_class": "ELF64" if is_64 else "ELF32",
        "executable_stack": exec_stack,
        "rwx_count": len(rwx_segments),
    }

    if high_ent_secs:
        findings.append(
            Finding(
                id=f"ioc-201-elf-{t_hash}",
                rule_id="IOC-201",
                module="static",
                severity=Severity.HIGH,
                title="High-entropy ELF section indicates packing or encryption",
                description=f"ELF sections exceed {SECTION_ENTROPY_THRESHOLD:.1f} entropy: {', '.join(high_ent_secs)}.",
                target=target_uri,
                evidence={"sections": high_ent_secs},
                remediation="Inspect packed ELF sections before deployment.",
                mitre_d3fend="D3-FE",
            )
        )

    if rwx_segments or exec_stack or packer_secs:
        findings.append(
            Finding(
                id=f"ioc-203-elf-{t_hash}",
                rule_id="IOC-203",
                module="static",
                severity=Severity.HIGH,
                title="ELF exposes RWX segment, executable stack, or packer marker",
                description=(
                    f"ELF hardening check flagged RWX ({rwx_segments}), exec_stack={exec_stack}, packers={packer_secs}."
                ),
                target=target_uri,
                evidence={"rwx": rwx_segments, "exec_stack": exec_stack, "packers": packer_secs},
                remediation="Rebuild ELF with non-executable stack (-z noexecstack) and eliminate RWX memory mappings.",
                mitre_d3fend="D3-BA",
            )
        )

    # Scan ELF symbol strings for suspicious in-memory execution APIs
    elf_strings = set(extract_strings(data, min_len=5, max_strings=2000))
    elf_api_hits = sorted(api for api in _ELF_SUSPICIOUS_APIS if api in elf_strings)
    if elf_api_hits:
        report.imports = elf_api_hits
    if len(elf_api_hits) >= 2:
        findings.append(
            Finding(
                id=f"ioc-204-elf-{t_hash}",
                rule_id="IOC-204",
                module="static",
                severity=Severity.MEDIUM,
                title="ELF references in-memory execution/injection API cluster",
                description=f"ELF binary references sensitive symbols: {', '.join(elf_api_hits)}.",
                target=target_uri,
                evidence={"suspicious_apis": elf_api_hits},
                remediation="Audit ELF binary origin and verify memfd/ptrace usage is legitimate.",
                mitre_d3fend="D3-BA",
            )
        )

    return findings


def _analyze_macho(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(data) < 28:
        return findings

    magic = data[:4]
    endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    is_64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    hdr_size = 32 if is_64 else 28
    if len(data) < hdr_size:
        return findings

    if is_64:
        _, _, _, _, ncmds, _, _, _ = struct.unpack(f"{endian}IIIIIIII", data[:32])
    else:
        _, _, _, _, ncmds, _, _ = struct.unpack(f"{endian}IIIIIII", data[:28])

    off = hdr_size
    rwx_segs: list[str] = []
    high_ent_segs: list[str] = []
    for _ in range(min(ncmds, 128)):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack(f"{endian}II", data[off : off + 8])
        if cmdsize < 8 or off + cmdsize > len(data):
            break
        if cmd == 0x19 and cmdsize >= 64:  # LC_SEGMENT_64
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            _, vmsize, fileoff, filesize, maxprot, initprot = struct.unpack(
                f"{endian}QQQQII", data[off + 24 : off + 64]
            )
            _record_macho_segment(data, report, segname, vmsize, fileoff, filesize, initprot, maxprot, rwx_segs, high_ent_segs)
        elif cmd == 0x01 and cmdsize >= 48:  # LC_SEGMENT
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            _, vmsize, fileoff, filesize, maxprot, initprot = struct.unpack(
                f"{endian}IIIIII", data[off + 24 : off + 48]
            )
            _record_macho_segment(data, report, segname, vmsize, fileoff, filesize, initprot, maxprot, rwx_segs, high_ent_segs)
        off += cmdsize

    report.hardening = {"macho_format": "Mach-O64" if is_64 else "Mach-O32", "rwx_count": len(rwx_segs)}
    if high_ent_segs:
        findings.append(
            Finding(
                id=f"ioc-201-macho-{t_hash}",
                rule_id="IOC-201",
                module="static",
                severity=Severity.HIGH,
                title="High-entropy Mach-O segment detected",
                description=f"Mach-O segments exceed {SECTION_ENTROPY_THRESHOLD:.1f} entropy: {', '.join(high_ent_segs)}.",
                target=target_uri,
                evidence={"segments": high_ent_segs},
                remediation="Inspect packed Mach-O binary before trusting code signature or execution.",
                mitre_d3fend="D3-FE",
            )
        )
    if rwx_segs:
        findings.append(
            Finding(
                id=f"ioc-203-macho-{t_hash}",
                rule_id="IOC-203",
                module="static",
                severity=Severity.HIGH,
                title="Mach-O defines RWX memory segment",
                description=f"Mach-O segment permissions permit read+write+execute: {', '.join(rwx_segs)}.",
                target=target_uri,
                evidence={"rwx_segments": rwx_segs},
                remediation="Eliminate writable+executable Mach-O segments.",
                mitre_d3fend="D3-BA",
            )
        )
    return findings


def _record_macho_segment(
    data: bytes,
    report: BinaryReport,
    segname: str,
    vmsize: int,
    fileoff: int,
    filesize: int,
    initprot: int,
    maxprot: int,
    rwx_segs: list[str],
    high_ent_segs: list[str],
) -> None:
    seg_bytes = data[fileoff : min(len(data), fileoff + filesize)] if filesize > 0 and fileoff < len(data) else b""
    ent = shannon_entropy(seg_bytes) if seg_bytes else 0.0
    is_rwx = (initprot & 7) == 7 or (maxprot & 7) == 7
    sec_info = BinarySectionInfo(
        name=segname or "__SEG",
        virtual_size=vmsize,
        raw_size=len(seg_bytes),
        entropy=ent,
        readable=bool(initprot & 1),
        writable=bool(initprot & 2),
        executable=bool(initprot & 4),
    )
    report.sections.append(sec_info)
    if is_rwx:
        rwx_segs.append(sec_info.name)
    if len(seg_bytes) >= 512 and ent >= SECTION_ENTROPY_THRESHOLD:
        high_ent_segs.append(f"{sec_info.name} ({ent:.2f})")


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
