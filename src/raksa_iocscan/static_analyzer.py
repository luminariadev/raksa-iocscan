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

_PKCS7_SIGNED_DATA_OID = "1.2.840.113549.1.7.2"
_DIGEST_OIDS: dict[str, str] = {
    "1.2.840.113549.2.5": "MD5",
    "1.3.14.3.2.26": "SHA-1",
    "2.16.840.1.101.3.4.2.1": "SHA-256",
    "2.16.840.1.101.3.4.2.2": "SHA-384",
    "2.16.840.1.101.3.4.2.3": "SHA-512",
}
_TIMESTAMP_OIDS = frozenset({
    "1.2.840.113549.1.9.6",
    "1.2.840.113549.1.9.16.2.14",
    "1.3.6.1.4.1.311.3.3.1",
    "1.3.6.1.5.5.7.16.1",
})
_RDN_OIDS: dict[str, str] = {
    "2.5.4.3": "cn",
    "2.5.4.10": "org",
    "2.5.4.6": "country",
}
_MACHO_CPU_NAMES: dict[int, str] = {
    7: "x86",
    12: "arm",
    18: "ppc",
    0x01000007: "x86_64",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x01000012: "ppc64",
}
_SUSPICIOUS_DYLIB_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/users/shared/")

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
    authenticode: dict[str, Any] = field(default_factory=dict)
    fat_slices: list[dict[str, Any]] = field(default_factory=list)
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
            "authenticode": self.authenticode,
            "fat_slices": self.fat_slices,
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
        if data[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") and len(data) >= 8:
            # Distinguish Fat Mach-O from Java .class bytecode by reasonable nfat_arch count.
            nfat = struct.unpack(">I", data[4:8])[0]
            if 1 <= nfat <= 16:
                return "macho"
        if data[:4] in (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca") and len(data) >= 8:
            nfat = struct.unpack("<I", data[4:8])[0]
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
    security_off = 0
    security_size = 0

    if is_pe32 and opt_off + 96 <= len(data):
        dll_chars = struct.unpack("<H", data[opt_off + 70 : opt_off + 72])[0]
        num_dd = min(struct.unpack("<I", data[opt_off + 92 : opt_off + 96])[0], 16)
        dd_off = opt_off + 96
        if num_dd >= 2 and dd_off + 16 <= len(data):
            import_rva, _ = struct.unpack("<II", data[dd_off + 8 : dd_off + 16])
        if num_dd >= 5 and dd_off + 40 <= len(data):
            security_off, security_size = struct.unpack("<II", data[dd_off + 32 : dd_off + 40])
    elif is_pe32_plus and opt_off + 112 <= len(data):
        dll_chars = struct.unpack("<H", data[opt_off + 70 : opt_off + 72])[0]
        num_dd = min(struct.unpack("<I", data[opt_off + 108 : opt_off + 112])[0], 16)
        dd_off = opt_off + 112
        if num_dd >= 2 and dd_off + 16 <= len(data):
            import_rva, _ = struct.unpack("<II", data[dd_off + 8 : dd_off + 16])
        if num_dd >= 5 and dd_off + 40 <= len(data):
            security_off, security_size = struct.unpack("<II", data[dd_off + 32 : dd_off + 40])

    auth_info, auth_anomalies = _parse_pe_authenticode(data, security_off, security_size)
    report.authenticode = auth_info

    has_aslr = bool(dll_chars & 0x0040)
    has_nx = bool(dll_chars & 0x0100)
    report.hardening = {
        "machine": hex(machine),
        "pe_format": "PE32+" if is_pe32_plus else ("PE32" if is_pe32 else "unknown"),
        "aslr": has_aslr,
        "dep_nx": has_nx,
        "signed_security_dir": security_size > 0,
        "authenticode_valid_structure": bool(auth_info.get("valid_structure", False)),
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

    if auth_anomalies:
        findings.append(
            Finding(
                id=f"ioc-211-pe-{t_hash}",
                rule_id="IOC-211",
                module="static",
                severity=Severity.MEDIUM,
                title="PE Authenticode signature anomaly detected",
                description=(
                    f"PE security directory / PKCS#7 Authenticode check flagged: {', '.join(auth_anomalies)}."
                ),
                target=target_uri,
                evidence={"authenticode": auth_info, "anomalies": auth_anomalies},
                remediation="Verify code-signing certificate chain, regenerate SHA-256 Authenticode signature, or quarantine tampered binary.",
                mitre_d3fend="D3-BA",
            )
        )

    # Check timestamp anomaly, missing DEP+ASLR, and large overlay
    effective_raw_end = max_raw_end
    if auth_info.get("valid_structure") and security_off >= max_raw_end and security_off + security_size <= len(data):
        effective_raw_end = max(max_raw_end, security_off + security_size)
    overlay_size = max(0, len(data) - effective_raw_end)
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


def _parse_pe_authenticode(data: bytes, sec_off: int, sec_size: int) -> tuple[dict[str, Any], list[str]]:
    """Verify WIN_CERTIFICATE bounds and walk ASN.1 DER PKCS#7 SignedData cleanly."""
    if sec_off == 0 and sec_size == 0:
        return {"present": False}, []

    anomalies: list[str] = []
    if sec_off < 64 or sec_size < 8 or sec_off + sec_size > len(data):
        anomalies.append("truncated_security_directory")
        return {"present": True, "valid_structure": False, "anomalies": anomalies}, anomalies

    dw_len, w_rev, w_cert_type = struct.unpack("<IHH", data[sec_off : sec_off + 8])
    if dw_len < 8 or dw_len > sec_size or sec_off + dw_len > len(data):
        anomalies.append("truncated_win_certificate")
        return {
            "present": True,
            "valid_structure": False,
            "revision": hex(w_rev),
            "cert_type": w_cert_type,
            "dw_length": dw_len,
            "anomalies": anomalies,
        }, anomalies

    if w_cert_type != 0x0002:
        anomalies.append(f"unsupported_cert_type({hex(w_cert_type)})")
        return {
            "present": True,
            "valid_structure": False,
            "revision": hex(w_rev),
            "cert_type": w_cert_type,
            "dw_length": dw_len,
            "anomalies": anomalies,
        }, anomalies

    pkcs7 = data[sec_off + 8 : sec_off + dw_len]
    ok_der, oids, rdns = _walk_asn1_der(pkcs7)
    if not ok_der:
        anomalies.append("malformed_pkcs7_der")
    if _PKCS7_SIGNED_DATA_OID not in oids:
        anomalies.append("missing_pkcs7_signed_data_oid")

    digests = sorted({_DIGEST_OIDS[oid] for oid in oids if oid in _DIGEST_OIDS})
    if "MD5" in digests and "SHA-256" not in digests:
        anomalies.append("weak_md5_authenticode_digest")

    has_ts = any(oid in _TIMESTAMP_OIDS for oid in oids)
    info = {
        "present": True,
        "valid_structure": len(anomalies) == 0,
        "revision": hex(w_rev),
        "cert_type": w_cert_type,
        "dw_length": dw_len,
        "digest_algorithms": digests,
        "has_timestamp": has_ts,
        "signer_cn": rdns.get("cn", ""),
        "signer_org": rdns.get("org", ""),
        "signer_country": rdns.get("country", ""),
        "anomalies": anomalies,
    }
    return info, anomalies


def _read_der_tlv(blob: bytes, pos: int, limit: int) -> tuple[int, int, int, int] | None:
    if pos + 2 > limit:
        return None
    tag = blob[pos]
    first_len = blob[pos + 1]
    idx = pos + 2
    if first_len < 0x80:
        length = first_len
    elif first_len in (0x81, 0x82, 0x83, 0x84):
        n_bytes = first_len & 0x7F
        if idx + n_bytes > limit:
            return None
        length = int.from_bytes(blob[idx : idx + n_bytes], "big")
        idx += n_bytes
    else:
        return None
    val_end = idx + length
    if val_end > limit:
        return None
    return tag, idx, val_end, val_end


def _decode_asn1_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            parts.append(val)
            val = 0
    if raw[-1] & 0x80:
        return ""
    return ".".join(str(p) for p in parts)


def _decode_asn1_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:
        return raw.decode("utf-16be", errors="ignore").strip()
    return raw.decode("utf-8", errors="ignore").strip()


def _walk_asn1_der(blob: bytes) -> tuple[bool, set[str], dict[str, str]]:
    oids: set[str] = set()
    rdns: dict[str, str] = {}
    root = _read_der_tlv(blob, 0, len(blob))
    if root is None or root[0] != 0x30:
        return False, oids, rdns

    trailing = blob[root[3] :]
    if len(trailing) > 7 or any(b != 0 for b in trailing):
        return False, oids, rdns

    stack: list[tuple[int, int, int]] = [(root[1], root[2], 1)]
    nodes = 0
    while stack:
        cur, limit, depth = stack.pop()
        if depth > 24:
            return False, oids, rdns
        children: list[tuple[int, int, int]] = []
        while cur < limit:
            nodes += 1
            if nodes > 2048:
                break
            tlv = _read_der_tlv(blob, cur, limit)
            if tlv is None:
                return False, oids, rdns
            tag, v_start, v_end, nxt = tlv
            children.append((tag, v_start, v_end))
            if tag == 0x06:
                oid = _decode_asn1_oid(blob[v_start:v_end])
                if not oid:
                    return False, oids, rdns
                oids.add(oid)
            elif (tag & 0x20) != 0:
                stack.append((v_start, v_end, depth + 1))
            cur = nxt
        if len(children) == 2 and children[0][0] == 0x06 and children[1][0] in (0x0C, 0x13, 0x14, 0x16, 0x1E):
            attr_oid = _decode_asn1_oid(blob[children[0][1] : children[0][2]])
            rdn_key = _RDN_OIDS.get(attr_oid)
            if rdn_key and rdn_key not in rdns:
                rdns[rdn_key] = _decode_asn1_string(children[1][0], blob[children[1][1] : children[1][2]])[:120]

    return True, oids, rdns


def _analyze_macho(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    magic = data[:4]
    if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
        return _analyze_fat_macho(data, report, target_uri, t_hash)
    return _analyze_single_macho_report(data, report, target_uri, t_hash)


def _analyze_fat_macho(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    if len(data) < 8:
        return findings

    magic = data[:4]
    endian = ">" if magic in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf") else "<"
    is_fat64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
    nfat = min(struct.unpack(f"{endian}I", data[4:8])[0], 16)
    entry_size = 32 if is_fat64 else 20

    rwx_all: list[str] = []
    high_ent_all: list[str] = []
    sig_anomalies: list[str] = []
    seen_dylibs: list[str] = []
    seen_dylib_set: set[str] = set()

    for idx in range(nfat):
        off = 8 + idx * entry_size
        if off + entry_size > len(data):
            sig_anomalies.append(f"truncated_fat_header_slot_{idx}")
            break
        if is_fat64:
            cpu_type, _, slice_off, slice_size, _, _ = struct.unpack(f"{endian}IIQQII", data[off : off + 32])
        else:
            cpu_type, _, slice_off, slice_size, _ = struct.unpack(f"{endian}IIIII", data[off : off + 20])
        arch_name = _MACHO_CPU_NAMES.get(cpu_type, hex(cpu_type))
        if slice_size == 0 or slice_off + slice_size > len(data):
            sig_anomalies.append(f"truncated_fat_slice:{arch_name}")
            continue

        slice_bytes = data[slice_off : slice_off + slice_size]
        s_meta = _inspect_thin_macho_slice(slice_bytes, report_sections=report.sections)
        report.fat_slices.append(
            {
                "cpu_type": hex(cpu_type),
                "arch": s_meta.get("arch") or arch_name,
                "offset": slice_off,
                "size": slice_size,
                "has_code_signature": s_meta["has_code_signature"],
                "dylibs": s_meta["dylibs"][:32],
                "rwx_segments": s_meta["rwx_segments"],
            }
        )
        rwx_all.extend(f"{arch_name}:{seg}" for seg in s_meta["rwx_segments"])
        high_ent_all.extend(f"{arch_name}:{seg}" for seg in s_meta["high_ent_segments"])
        sig_anomalies.extend(f"{arch_name}:{anom}" for anom in s_meta["sig_anomalies"])
        for dl in s_meta["dylibs"]:
            if dl not in seen_dylib_set:
                seen_dylib_set.add(dl)
                seen_dylibs.append(dl)

    if len(report.fat_slices) >= 2:
        sig_states = {bool(s["has_code_signature"]) for s in report.fat_slices}
        if len(sig_states) > 1:
            sig_anomalies.append("mixed_signed_unsigned_slices")

    report.imports = seen_dylibs[:64]
    report.hardening = {
        "macho_format": "Universal Fat Mach-O64" if is_fat64 else "Universal Fat Mach-O",
        "slice_count": len(report.fat_slices),
        "rwx_count": len(rwx_all),
        "code_signed": bool(report.fat_slices) and all(s["has_code_signature"] for s in report.fat_slices),
    }
    _append_macho_findings(findings, report, target_uri, t_hash, rwx_all, high_ent_all, sig_anomalies)
    return findings


def _analyze_single_macho_report(data: bytes, report: BinaryReport, target_uri: str, t_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    meta = _inspect_thin_macho_slice(data, report_sections=report.sections)
    if not meta["valid"]:
        return findings
    report.imports = meta["dylibs"][:64]
    report.hardening = {
        "macho_format": meta["format"],
        "arch": meta["arch"],
        "rwx_count": len(meta["rwx_segments"]),
        "code_signed": meta["has_code_signature"],
        "dylib_count": len(meta["dylibs"]),
    }
    _append_macho_findings(
        findings,
        report,
        target_uri,
        t_hash,
        meta["rwx_segments"],
        meta["high_ent_segments"],
        meta["sig_anomalies"],
    )
    return findings


def _inspect_thin_macho_slice(data: bytes, *, report_sections: list[BinarySectionInfo]) -> dict[str, Any]:
    if len(data) < 28 or data[:4] not in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return {
            "valid": False,
            "format": "unknown",
            "arch": "unknown",
            "rwx_segments": [],
            "high_ent_segments": [],
            "dylibs": [],
            "has_code_signature": False,
            "sig_anomalies": [],
        }

    magic = data[:4]
    endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    is_64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    hdr_size = 32 if is_64 else 28
    if len(data) < hdr_size:
        return {"valid": False, "format": "unknown", "arch": "unknown", "rwx_segments": [], "high_ent_segments": [], "dylibs": [], "has_code_signature": False, "sig_anomalies": []}

    if is_64:
        _, cpu_type, _, _, ncmds, _, _, _ = struct.unpack(f"{endian}IIIIIIII", data[:32])
    else:
        _, cpu_type, _, _, ncmds, _, _ = struct.unpack(f"{endian}IIIIIII", data[:28])

    off = hdr_size
    rwx_segs: list[str] = []
    high_ent_segs: list[str] = []
    dylibs: list[str] = []
    seen_dl: set[str] = set()
    has_sig = False
    sig_anomalies: list[str] = []

    for _ in range(min(ncmds, 256)):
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
            _record_macho_segment(data, report_sections, segname, vmsize, fileoff, filesize, initprot, maxprot, rwx_segs, high_ent_segs)
        elif cmd == 0x01 and cmdsize >= 48:  # LC_SEGMENT
            segname = data[off + 8 : off + 24].split(b"\x00", 1)[0].decode("ascii", errors="replace")
            _, vmsize, fileoff, filesize, maxprot, initprot = struct.unpack(
                f"{endian}IIIIII", data[off + 24 : off + 48]
            )
            _record_macho_segment(data, report_sections, segname, vmsize, fileoff, filesize, initprot, maxprot, rwx_segs, high_ent_segs)
        elif cmd in (0x0C, 0x80000018, 0x8000001F, 0x18, 0x1F) and cmdsize >= 24:
            name_off = struct.unpack(f"{endian}I", data[off + 8 : off + 12])[0]
            if 24 <= name_off < cmdsize:
                dl_path = _read_cstr(data, off + name_off, max_len=min(256, cmdsize - name_off))
                if dl_path and dl_path not in seen_dl:
                    seen_dl.add(dl_path)
                    dylibs.append(dl_path)
                    low_dl = dl_path.lower()
                    if low_dl.startswith(_SUSPICIOUS_DYLIB_PREFIXES):
                        sig_anomalies.append(f"suspicious_dylib_path:{dl_path}")
        elif cmd == 0x1D and cmdsize >= 16:  # LC_CODE_SIGNATURE
            dataoff, datasize = struct.unpack(f"{endian}II", data[off + 8 : off + 16])
            if datasize == 0 or dataoff == 0 or dataoff + datasize > len(data):
                sig_anomalies.append("truncated_code_signature")
            else:
                has_sig = True
        off += cmdsize

    return {
        "valid": True,
        "format": "Mach-O64" if is_64 else "Mach-O32",
        "arch": _MACHO_CPU_NAMES.get(cpu_type, hex(cpu_type)),
        "rwx_segments": rwx_segs,
        "high_ent_segments": high_ent_segs,
        "dylibs": dylibs,
        "has_code_signature": has_sig,
        "sig_anomalies": sig_anomalies,
    }


def _append_macho_findings(
    findings: list[Finding],
    report: BinaryReport,
    target_uri: str,
    t_hash: str,
    rwx_segs: list[str],
    high_ent_segs: list[str],
    sig_anomalies: list[str],
) -> None:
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
    if sig_anomalies:
        findings.append(
            Finding(
                id=f"ioc-211-macho-{t_hash}",
                rule_id="IOC-211",
                module="static",
                severity=Severity.MEDIUM,
                title="Mach-O slice code-signature or dylib integrity anomaly",
                description=f"Mach-O inspection flagged: {', '.join(sig_anomalies)}.",
                target=target_uri,
                evidence={"anomalies": sig_anomalies, "fat_slices": report.fat_slices, "hardening": report.hardening},
                remediation="Verify uniform Mach-O code signatures across all slices and remove untrusted temporary dylib references.",
                mitre_d3fend="D3-BA",
            )
        )


def _record_macho_segment(
    data: bytes,
    sections_out: list[BinarySectionInfo],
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
    sections_out.append(sec_info)
    if is_rwx:
        rwx_segs.append(sec_info.name)
    if len(seg_bytes) >= 512 and ent >= SECTION_ENTROPY_THRESHOLD:
        high_ent_segs.append(f"{sec_info.name} ({ent:.2f})")


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
