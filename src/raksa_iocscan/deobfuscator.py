"""Bounded static multi-stage decoder for Base64, UTF-16LE, zlib/gzip, and hex payloads."""

from __future__ import annotations

import base64
import hashlib
import re
import zlib
from dataclasses import dataclass
from typing import Any

from .builtin_rules import get_builtin_ruleset
from .ioc_extractor import IoCFeed, evaluate_observables
from .schema import Finding, Severity
from .static_analyzer import inspect_binary_and_heuristics
from .yara_engine import CompiledRuleset, evaluate_yara

MAX_DEOBF_DEPTH = 3
MAX_DECODED_BYTES = 256 * 1024
MAX_DECODED_STAGES = 12

_PS_ENC_RE = re.compile(
    r"(?:^|[\s;|&])(?:power" + r"shell(?:\.exe)?|pw" + r"sh(?:\.exe)?)\b[^\n]{0,160}?(?:-e(?:nc(?:odedcommand)?)?)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?",
    re.IGNORECASE,
)
_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/=_-]{28,})(?![A-Za-z0-9+/=_-])")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){16,}")
_FROMHEX_RE = re.compile(r"fromhex\(\s*['\"]([0-9a-fA-F\s]{32,})['\"]\s*\)", re.IGNORECASE)


@dataclass(slots=True)
class DecodedStage:
    """Single decoded payload layer discovered statically without execution."""

    depth: int
    technique: str
    decoded_bytes: bytes
    text_preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "depth": self.depth,
            "technique": self.technique,
            "size": len(self.decoded_bytes),
            "preview": self.text_preview,
        }


def decode_payload_stages(
    data: bytes | str,
    *,
    max_depth: int = MAX_DEOBF_DEPTH,
    max_bytes: int = MAX_DECODED_BYTES,
    max_stages: int = MAX_DECODED_STAGES,
) -> list[DecodedStage]:
    """Recursively decode bounded Base64/UTF-16LE/zlib/gzip/hex blobs strictly in memory."""
    text = data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else data
    if len(text) > 2 * 1024 * 1024:
        text = text[: 2 * 1024 * 1024]

    stages: list[DecodedStage] = []
    seen_hashes: set[str] = set()
    _decode_recursive(text, 1, max_depth, max_bytes, max_stages, stages, seen_hashes)
    return stages


def _decode_recursive(
    text: str,
    depth: int,
    max_depth: int,
    max_bytes: int,
    max_stages: int,
    stages: list[DecodedStage],
    seen_hashes: set[str],
) -> None:
    if depth > max_depth or len(stages) >= max_stages:
        return

    candidates: list[tuple[str, bytes]] = []

    # 1. Explicit encoded PowerShell CLI blobs (often UTF-16LE Base64)
    for m in _PS_ENC_RE.finditer(text):
        raw_tok = m.group(1)
        decoded = _safe_b64_decode(raw_tok, max_bytes)
        if decoded:
            candidates.append(("ps-b64-utf16le", _maybe_utf16le_to_utf8(decoded)))

    # 2. General Base64 payloads (skip plain hex digests or PEM noise unless printable payload results)
    for m in _B64_BLOB_RE.finditer(text):
        tok = m.group(1)
        if len(tok) > 512 * 1024 or tok.isdigit() or _looks_like_hex_only(tok):
            continue
        # Ignore base64 unless mixed case or padding exists to skip plain identifiers
        if "=" not in tok and (tok.islower() or tok.isupper()):
            continue
        decoded = _safe_b64_decode(tok, max_bytes)
        if decoded:
            unpacked, tech = _maybe_decompress_or_utf16(decoded, "base64", max_bytes)
            candidates.append((tech, unpacked))

    # 3. Hex escape chains (\xNN...) and bytes.fromhex("...")
    for m in _HEX_ESC_RE.finditer(text):
        raw_hex = m.group(0).replace("\\x", "")
        decoded = _safe_hex_decode(raw_hex, max_bytes)
        if decoded:
            unpacked, tech = _maybe_decompress_or_utf16(decoded, "hex-escape", max_bytes)
            candidates.append((tech, unpacked))

    for m in _FROMHEX_RE.finditer(text):
        cleaned = re.sub(r"\s+", "", m.group(1))
        decoded = _safe_hex_decode(cleaned, max_bytes)
        if decoded:
            unpacked, tech = _maybe_decompress_or_utf16(decoded, "fromhex", max_bytes)
            candidates.append((tech, unpacked))

    for technique, payload_bytes in candidates:
        if len(stages) >= max_stages or not _is_meaningful_text(payload_bytes):
            continue
        digest = hashlib.sha256(payload_bytes).hexdigest()
        if digest in seen_hashes:
            continue
        seen_hashes.add(digest)
        decoded_str = payload_bytes.decode("utf-8", errors="replace")
        preview = " ".join(decoded_str.strip().split())[:160]
        stages.append(
            DecodedStage(
                depth=depth,
                technique=technique,
                decoded_bytes=payload_bytes,
                text_preview=preview,
            )
        )
        _decode_recursive(decoded_str, depth + 1, max_depth, max_bytes, max_stages, stages, seen_hashes)


def _safe_b64_decode(token: str, max_bytes: int) -> bytes | None:
    padded = token + ("=" * ((4 - len(token) % 4) % 4))
    for alt in (False, True):
        try:
            raw = base64.urlsafe_b64decode(padded) if ("-" in token or "_" in token or alt) else base64.b64decode(padded, validate=True)
            if raw:
                return raw[:max_bytes]
        except Exception:
            continue
    return None


def _safe_hex_decode(hex_text: str, max_bytes: int) -> bytes | None:
    if len(hex_text) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(hex_text)
        return raw[:max_bytes] if raw else None
    except ValueError:
        return None


def _maybe_decompress_or_utf16(raw: bytes, base_tech: str, max_bytes: int) -> tuple[bytes, str]:
    if len(raw) >= 4 and raw[0] == 0x78 and raw[1] in (0x01, 0x5E, 0x9C, 0xDA):
        unpacked = _bounded_decompress(raw, zlib.MAX_WBITS, max_bytes)
        if unpacked:
            return _maybe_utf16le_to_utf8(unpacked), f"{base_tech}+zlib"
    if len(raw) >= 4 and raw[:2] == b"\x1f\x8b":
        unpacked = _bounded_decompress(raw, 16 + zlib.MAX_WBITS, max_bytes)
        if unpacked:
            return _maybe_utf16le_to_utf8(unpacked), f"{base_tech}+gzip"
    converted = _maybe_utf16le_to_utf8(raw)
    if converted is not raw:
        return converted, f"{base_tech}+utf16le"
    return raw, base_tech


def _bounded_decompress(raw: bytes, wbits: int, max_bytes: int) -> bytes | None:
    try:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(raw, max_bytes)
        return out if out else None
    except zlib.error:
        return None


def _maybe_utf16le_to_utf8(raw: bytes) -> bytes:
    if len(raw) >= 6 and len(raw) % 2 == 0 and raw[1::2].count(0) >= max(3, len(raw) // 4):
        try:
            text = raw.decode("utf-16le", errors="strict")
            if _is_meaningful_text(text.encode("utf-8")):
                return text.encode("utf-8")
        except UnicodeDecodeError:
            pass
    return raw


def _looks_like_hex_only(token: str) -> bool:
    return len(token) in (32, 40, 64) and all(ch in "0123456789abcdefABCDEF" for ch in token)


def _is_meaningful_text(raw: bytes) -> bool:
    if len(raw) < 12:
        return False
    printable = sum(1 for b in raw if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(raw)) >= 0.85


def evaluate_deobfuscated_stages(
    data: bytes | str,
    *,
    target_uri: str,
    ruleset: CompiledRuleset | None = None,
    ioc_feed: IoCFeed | None = None,
    yara_engine: str = "builtin",
    max_depth: int = MAX_DEOBF_DEPTH,
) -> tuple[list[DecodedStage], list[Finding]]:
    """Decode obfuscated layers and scan decoded stages with YARA, IoC, and script analyzers."""
    stages = decode_payload_stages(data, max_depth=max_depth)
    if not stages:
        return [], []

    active_rules = ruleset if ruleset is not None else get_builtin_ruleset()
    inner_findings: list[Finding] = []
    seen_ids: set[str] = set()

    for stage in stages:
        stage_uri = f"{target_uri}#stage-{stage.depth}-{stage.technique}"
        candidates: list[Finding] = []
        candidates.extend(
            evaluate_yara(active_rules, stage.decoded_bytes, target_uri=stage_uri, engine=yara_engine)
        )
        candidates.extend(
            evaluate_observables(stage.decoded_bytes, target_uri=stage_uri, is_binary=False, feed=ioc_feed)
        )
        _, static_hits = inspect_binary_and_heuristics(
            stage.decoded_bytes,
            filename="decoded_stage.sh",
            target_uri=stage_uri,
        )
        candidates.extend(static_hits)
        for item in candidates:
            if item.id not in seen_ids:
                seen_ids.add(item.id)
                inner_findings.append(item)

    if not inner_findings:
        return stages, []

    t_hash = hashlib.sha256(target_uri.encode("utf-8")).hexdigest()[:8]
    summary_finding = Finding(
        id=f"ioc-210-{t_hash}",
        rule_id="IOC-210",
        module="static",
        severity=Severity.HIGH,
        title=f"Multi-stage obfuscation concealed {len(inner_findings)} indicator(s)",
        description=(
            f"Static Base64/UTF-16LE/zlib/hex decoding uncovered suspicious payload(s) "
            f"across {len(stages)} decoded stage(s)."
        ),
        target=target_uri,
        evidence={
            "stages": [s.to_dict() for s in stages[:6]],
            "inner_rules": sorted({f.rule_id for f in inner_findings}),
        },
        remediation="Inspect the decoded inner payload layers and quarantine obfuscated droppers.",
        mitre_d3fend="D3-PSA",
    )
    return stages, [summary_finding, *inner_findings]
