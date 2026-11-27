"""Zero-dependency pure-Python YARA compiler/evaluator with optional yara-x backend."""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schema import Finding, Severity, parse_severity


class YaraSyntaxError(ValueError):
    """Raised when a YARA ruleset contains invalid syntax or unsupported expressions."""


class YaraEngineError(ValueError):
    """Raised when YARA scanning cannot execute with the requested engine."""


@dataclass(slots=True)
class StringPattern:
    """Compiled string matcher inside a YARA rule."""

    identifier: str  # includes leading '$'
    regex: re.Pattern[bytes]
    kind: str  # "text", "hex", "regex"
    literal_anchor: bytes | None = None


@dataclass(slots=True)
class YaraRule:
    """Compiled YARA rule ready for byte-stream evaluation."""

    name: str
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    strings: dict[str, StringPattern] = field(default_factory=dict)
    condition_ast: Any = None
    is_private: bool = False
    origin: str = "<memory>"
    anchor_clauses: tuple[tuple[bytes, ...], ...] = ()


@dataclass(slots=True)
class CompiledRuleset:
    """Collection of compiled YARA rules plus raw combined text for optional yara-x."""

    rules: list[YaraRule] = field(default_factory=list)
    raw_sources: list[str] = field(default_factory=list)
    _yarax_compiled: Any = field(default=None, repr=False, compare=False)

    @property
    def total_rules(self) -> int:
        return len(self.rules)


@dataclass(slots=True)
class YaraMatch:
    """Matched YARA rule metadata and string offsets."""

    rule: str
    tags: list[str]
    meta: dict[str, Any]
    matched_strings: dict[str, list[int]]
    origin: str = "<memory>"


def strip_yara_comments(source: str) -> str:
    """Remove // line comments and /* ... */ block comments outside literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_dq = False
    in_rx = False
    in_hex = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_dq:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue

        if in_rx:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == "/":
                in_rx = False
            i += 1
            continue

        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                raise YaraSyntaxError("unterminated block comment in YARA source")
            out.extend("\n" * source[i : end + 2].count("\n"))
            i = end + 2
            continue

        if ch == '"':
            in_dq = True
        elif ch == "{":
            # Heuristic: distinguish hex string blocks `{ ... }` inside strings: or rule body by context at parse time.
            in_hex = True
        elif ch == "}":
            in_hex = False
        elif ch == "/" and not in_hex:
            # Regex literal if preceded by `=` or whitespace after `=`.
            j = len(out) - 1
            while j >= 0 and out[j] in (" ", "\t"):
                j -= 1
            if j >= 0 and out[j] == "=":
                in_rx = True

        out.append(ch)
        i += 1
    return "".join(out)


def compile_rules_text(source: str, origin: str = "<memory>") -> CompiledRuleset:
    """Parse and compile YARA rule definitions into executable AST objects."""
    cleaned = strip_yara_comments(source)
    rules: list[YaraRule] = []
    pos = 0
    n = len(cleaned)

    while pos < n:
        pos = _skip_ws(cleaned, pos)
        if pos >= n:
            break

        # Skip optional import "..." or include "..." directives cleanly.
        if cleaned.startswith("import", pos) and _word_boundary(cleaned, pos + 6):
            pos = _consume_directive(cleaned, pos + 6, origin)
            continue

        is_private = False
        if cleaned.startswith("private", pos) and _word_boundary(cleaned, pos + 7):
            is_private = True
            pos = _skip_ws(cleaned, pos + 7)
        if cleaned.startswith("global", pos) and _word_boundary(cleaned, pos + 6):
            pos = _skip_ws(cleaned, pos + 6)

        if not (cleaned.startswith("rule", pos) and _word_boundary(cleaned, pos + 4)):
            snippet = cleaned[pos : pos + 32].splitlines()[0]
            raise YaraSyntaxError(f"{origin}: expected 'rule' declaration near {snippet!r}")
        pos = _skip_ws(cleaned, pos + 4)

        name, pos = _read_ident(cleaned, pos, origin)
        pos = _skip_ws(cleaned, pos)

        tags: list[str] = []
        if pos < n and cleaned[pos] == ":":
            pos += 1
            while pos < n:
                pos = _skip_ws(cleaned, pos)
                if pos < n and cleaned[pos] == "{":
                    break
                tag, pos = _read_ident(cleaned, pos, origin)
                tags.append(tag)

        pos = _skip_ws(cleaned, pos)
        if pos >= n or cleaned[pos] != "{":
            raise YaraSyntaxError(f"{origin}: rule {name}: expected '{{'")
        body_start = pos + 1
        body_end = _find_matching_rule_brace(cleaned, pos, origin, name)
        body = cleaned[body_start:body_end]
        pos = body_end + 1

        rule = _parse_rule_body(name, tags, is_private, body, origin)
        rules.append(rule)

    if not rules:
        raise YaraSyntaxError(f"{origin}: no valid YARA rules found")
    return CompiledRuleset(rules=rules, raw_sources=[source])


_YARA_CACHE_SCHEMA = "raksa-yara-cache-v1"


def _collect_rule_files(path: Path | str) -> list[Path]:
    target = Path(path)
    if not target.exists():
        raise YaraSyntaxError(f"YARA path not found: {target}")
    if target.is_file():
        return [target]
    files = sorted(
        p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".yar", ".yara")
    )
    if not files:
        raise YaraSyntaxError(f"no .yar or .yara files found under {target}")
    return files


def compute_rules_fingerprint(path: Path | str) -> str:
    """Compute a deterministic SHA-256 fingerprint across one .yar/.yara file or directory."""
    target = Path(path)
    files = _collect_rule_files(target)
    h = hashlib.sha256()
    base = target if target.is_dir() else target.parent
    for rf in files:
        rel = rf.relative_to(base).as_posix()
        raw = rf.read_bytes()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(hashlib.sha256(raw).digest())
    return h.hexdigest()


def save_rules_cache(
    ruleset: CompiledRuleset,
    cache_path: Path | str,
    *,
    source_fingerprint: str,
) -> None:
    """Persist a compiled YARA ruleset cleanly to a JSON cache file (atomic rename)."""
    target = Path(cache_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": _YARA_CACHE_SCHEMA,
        "source_fingerprint": source_fingerprint,
        "raw_sources": list(ruleset.raw_sources),
        "rules": [
            {
                "name": r.name,
                "tags": list(r.tags),
                "meta": dict(r.meta),
                "is_private": r.is_private,
                "origin": r.origin,
                "anchor_clauses": [[b.hex() for b in clause] for clause in r.anchor_clauses],
                "condition_ast": r.condition_ast,
                "strings": {
                    sid: {
                        "kind": pat.kind,
                        "regex_hex": pat.regex.pattern.hex(),
                        "flags": int(pat.regex.flags),
                        "anchor_hex": pat.literal_anchor.hex() if pat.literal_anchor is not None else None,
                    }
                    for sid, pat in r.strings.items()
                },
            }
            for r in ruleset.rules
        ],
    }
    tmp_path = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    tmp_path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
    tmp_path.replace(target)


def load_rules_cache(
    cache_path: Path | str,
    *,
    expected_fingerprint: str | None = None,
) -> CompiledRuleset | None:
    """Load pre-compiled YARA rules from JSON cache when fingerprint matches cleanly."""
    cp = Path(cache_path)
    if not cp.is_file():
        return None
    try:
        payload = json.loads(cp.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("schema_version") != _YARA_CACHE_SCHEMA:
        return None
    if expected_fingerprint is not None and payload.get("source_fingerprint") != expected_fingerprint:
        return None

    raw_sources = payload.get("raw_sources")
    raw_rules = payload.get("rules")
    if not isinstance(raw_sources, list) or not isinstance(raw_rules, list):
        return None

    rules: list[YaraRule] = []
    try:
        for item in raw_rules:
            strings: dict[str, StringPattern] = {}
            for sid, sp in item["strings"].items():
                pat_bytes = bytes.fromhex(sp["regex_hex"])
                compiled_re = re.compile(pat_bytes, int(sp["flags"]))
                anc_hex = sp.get("anchor_hex")
                strings[sid] = StringPattern(
                    identifier=sid,
                    regex=compiled_re,
                    kind=str(sp["kind"]),
                    literal_anchor=bytes.fromhex(anc_hex) if anc_hex else None,
                )
            clauses = tuple(tuple(bytes.fromhex(h) for h in cl) for cl in item.get("anchor_clauses", []))
            rules.append(
                YaraRule(
                    name=str(item["name"]),
                    tags=[str(t) for t in item.get("tags", [])],
                    meta=dict(item.get("meta", {})),
                    strings=strings,
                    condition_ast=_ast_lists_to_tuples(item["condition_ast"]),
                    is_private=bool(item.get("is_private", False)),
                    origin=str(item.get("origin", "<cache>")),
                    anchor_clauses=clauses,
                )
            )
    except (KeyError, TypeError, ValueError, re.error):
        return None

    return CompiledRuleset(rules=rules, raw_sources=[str(s) for s in raw_sources])


def _ast_lists_to_tuples(node: Any) -> Any:
    if isinstance(node, list):
        return tuple(_ast_lists_to_tuples(item) for item in node)
    return node


def load_rules_path(path: Path | str, *, cache_path: Path | str | None = None) -> CompiledRuleset:
    """Load and compile one YARA file or directory, optionally reusing a verified JSON cache."""
    files = _collect_rule_files(path)
    fingerprint = ""
    if cache_path is not None:
        fingerprint = compute_rules_fingerprint(path)
        cached = load_rules_cache(cache_path, expected_fingerprint=fingerprint)
        if cached is not None:
            return cached

    all_rules: list[YaraRule] = []
    sources: list[str] = []
    for rf in files:
        text = rf.read_text(encoding="utf-8")
        compiled = compile_rules_text(text, origin=str(rf))
        all_rules.extend(compiled.rules)
        sources.append(text)
    ruleset = CompiledRuleset(rules=all_rules, raw_sources=sources)
    if cache_path is not None:
        save_rules_cache(ruleset, cache_path, source_fingerprint=fingerprint)
    return ruleset


def verify_rules_path(path: Path | str, *, cache_path: Path | str | None = None) -> dict[str, Any]:
    """Validate YARA rules at path (optionally populating JSON cache) and return metadata summary."""
    compiled = load_rules_path(path, cache_path=cache_path)
    return {
        "valid": True,
        "total_rules": compiled.total_rules,
        "rules": [
            {
                "name": r.name,
                "tags": r.tags,
                "strings": len(r.strings),
                "severity": str(r.meta.get("severity", "medium")),
            }
            for r in compiled.rules
        ],
    }


def scan_bytes(
    ruleset: CompiledRuleset,
    data: bytes,
    *,
    engine: str = "builtin",
) -> list[YaraMatch]:
    """Evaluate compiled YARA rules against raw bytes using builtin or optional yara-x."""
    eng = engine.strip().lower()
    if eng == "yara-x":
        return _scan_with_yara_x(ruleset, data)
    if eng != "builtin":
        raise YaraEngineError(f"unsupported YARA engine {engine!r}: expected builtin or yara-x")

    matches: list[YaraMatch] = []
    lazy_ctx: dict[str, Any] = {}
    for rule in ruleset.rules:
        if rule.is_private:
            continue
        if rule.anchor_clauses and not all(any(tok in data for tok in clause) for clause in rule.anchor_clauses):
            continue
        matched_map: dict[str, list[int]] = {}
        for sid, pat in rule.strings.items():
            if pat.literal_anchor is not None and pat.literal_anchor not in data:
                matched_map[sid] = []
                continue
            offsets: list[int] = []
            for m in pat.regex.finditer(data):
                offsets.append(m.start())
                if len(offsets) >= 256:
                    break
            matched_map[sid] = offsets

        if _eval_condition(rule.condition_ast, data, matched_map, rule.strings, lazy_ctx):
            hit_only = {sid: offs for sid, offs in matched_map.items() if offs}
            matches.append(
                YaraMatch(
                    rule=rule.name,
                    tags=list(rule.tags),
                    meta=dict(rule.meta),
                    matched_strings=hit_only,
                    origin=rule.origin,
                )
            )
    return matches


def _scan_with_yara_x(ruleset: CompiledRuleset, data: bytes) -> list[YaraMatch]:
    try:
        import yara_x  # type: ignore[import-not-found]
    except ImportError as exc:
        raise YaraEngineError(
            "yara-x engine requested, but 'yara-x' package is not installed; install extra '[yara]' or use builtin"
        ) from exc

    compiled = ruleset._yarax_compiled
    if compiled is None:
        combined = "\n".join(ruleset.raw_sources)
        compiled = yara_x.compile(combined)
        ruleset._yarax_compiled = compiled
    res = compiled.scan(data)
    meta_by_name = {r.name: r for r in ruleset.rules}
    out: list[YaraMatch] = []
    for mr in res.matching_rules:
        rule_obj = meta_by_name.get(mr.identifier)
        matched_strs: dict[str, list[int]] = {}
        for pat in getattr(mr, "patterns", []):
            offs = [m.offset for m in getattr(pat, "matches", [])][:256]
            if offs:
                matched_strs[pat.identifier] = offs
        out.append(
            YaraMatch(
                rule=mr.identifier,
                tags=list(rule_obj.tags) if rule_obj else [],
                meta=dict(rule_obj.meta) if rule_obj else {},
                matched_strings=matched_strs,
                origin=rule_obj.origin if rule_obj else "<yara-x>",
            )
        )
    return out


def evaluate_yara(
    ruleset: CompiledRuleset,
    data: bytes,
    *,
    target_uri: str,
    engine: str = "builtin",
) -> list[Finding]:
    """Run YARA rules against bytes and map matches into IOC-101..IOC-103 Findings."""
    matches = scan_bytes(ruleset, data, engine=engine)
    findings: list[Finding] = []
    t_hash = hashlib.sha256(target_uri.encode("utf-8")).hexdigest()[:8]

    for m in matches:
        raw_sev = str(m.meta.get("severity") or "").strip().lower()
        if not raw_sev:
            for tag in m.tags:
                if tag.lower() in ("critical", "high", "medium", "low"):
                    raw_sev = tag.lower()
                    break
        try:
            sev = parse_severity(raw_sev or "medium")
        except ValueError:
            sev = Severity.MEDIUM

        if sev is Severity.CRITICAL:
            rule_id = "IOC-101"
        elif sev is Severity.HIGH:
            rule_id = "IOC-102"
        else:
            rule_id = "IOC-103"

        desc = str(m.meta.get("description") or f"Matched YARA rule {m.rule}.")
        mitre = str(m.meta.get("mitre_d3fend") or "D3-FA")
        findings.append(
            Finding(
                id=f"{rule_id.lower()}-{_slug(m.rule)}-{t_hash}",
                rule_id=rule_id,
                module="yara",
                severity=sev,
                title=f"YARA match: {m.rule}",
                description=desc,
                target=target_uri,
                evidence={
                    "yara_rule": m.rule,
                    "tags": m.tags,
                    "matched_strings": {k: v[:10] for k, v in m.matched_strings.items()},
                    "meta": m.meta,
                    "engine": engine,
                },
                remediation="Quarantine or inspect the matched artifact against approved threat signatures.",
                mitre_d3fend=mitre,
            )
        )
    return findings


def _skip_ws(text: str, pos: int) -> int:
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    return pos


def _word_boundary(text: str, pos: int) -> bool:
    return pos >= len(text) or not (text[pos].isalnum() or text[pos] == "_")


def _read_ident(text: str, pos: int, origin: str) -> tuple[str, int]:
    n = len(text)
    if pos >= n or not (text[pos].isalpha() or text[pos] == "_"):
        raise YaraSyntaxError(f"{origin}: expected identifier near {text[pos : pos + 20]!r}")
    end = pos + 1
    while end < n and (text[end].isalnum() or text[end] == "_"):
        end += 1
    return text[pos:end], end


def _consume_directive(text: str, pos: int, origin: str) -> int:
    pos = _skip_ws(text, pos)
    if pos < len(text) and text[pos] == '"':
        pos += 1
        while pos < len(text) and text[pos] != '"':
            if text[pos] == "\\" and pos + 1 < len(text):
                pos += 2
            else:
                pos += 1
        if pos >= len(text):
            raise YaraSyntaxError(f"{origin}: unterminated import string")
        return pos + 1
    raise YaraSyntaxError(f"{origin}: invalid import directive")


def _find_matching_rule_brace(text: str, open_pos: int, origin: str, rule_name: str) -> int:
    depth = 0
    i = open_pos
    n = len(text)
    in_dq = False
    in_rx = False
    while i < n:
        ch = text[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_rx:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "/":
                in_rx = False
            i += 1
            continue

        if ch == '"':
            in_dq = True
        elif ch == "/":
            j = i - 1
            while j >= 0 and text[j] in (" ", "\t"):
                j -= 1
            if j >= 0 and text[j] == "=":
                in_rx = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise YaraSyntaxError(f"{origin}: rule {rule_name}: missing closing '}}'")


def _parse_rule_body(name: str, tags: list[str], is_private: bool, body: str, origin: str) -> YaraRule:
    sections = _split_rule_sections(body, origin, name)
    meta = _parse_meta_section(sections.get("meta", ""), origin, name)
    strings = _parse_strings_section(sections.get("strings", ""), origin, name)
    cond_raw = sections.get("condition", "").strip()
    if not cond_raw:
        raise YaraSyntaxError(f"{origin}: rule {name}: missing required 'condition:' section")
    cond_tokens = _tokenize_condition(cond_raw, origin, name)
    cond_ast = _ConditionParser(cond_tokens, origin, name, strings).parse()
    anchor_clauses = _extract_anchor_clauses(cond_ast, strings)
    return YaraRule(
        name=name,
        tags=tags,
        meta=meta,
        strings=strings,
        condition_ast=cond_ast,
        is_private=is_private,
        origin=origin,
        anchor_clauses=anchor_clauses,
    )


def _split_rule_sections(body: str, origin: str, rule_name: str) -> dict[str, str]:
    headers: list[tuple[str, int, int]] = []
    i = 0
    n = len(body)
    in_dq = False
    in_rx = False
    brace_depth = 0
    while i < n:
        ch = body[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_rx:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "/":
                in_rx = False
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            i += 1
            continue
        if ch == "}":
            brace_depth = max(0, brace_depth - 1)
            i += 1
            continue
        if ch == "/":
            j = i - 1
            while j >= 0 and body[j] in (" ", "\t"):
                j -= 1
            if j >= 0 and body[j] == "=":
                in_rx = True
                i += 1
                continue

        if brace_depth == 0:
            for sec in ("meta", "strings", "condition"):
                if body.startswith(sec, i) and (i == 0 or not body[i - 1].isalnum()):
                    after = _skip_ws(body, i + len(sec))
                    if after < n and body[after] == ":":
                        headers.append((sec, i, after + 1))
                        i = after + 1
                        break
            else:
                i += 1
        else:
            i += 1

    if not headers:
        raise YaraSyntaxError(f"{origin}: rule {rule_name}: no condition section found")

    out: dict[str, str] = {}
    for idx, (sec, _, content_start) in enumerate(headers):
        content_end = headers[idx + 1][1] if idx + 1 < len(headers) else len(body)
        out[sec] = body[content_start:content_end]
    return out


def _parse_meta_section(section: str, origin: str, rule_name: str) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    for raw_line in section.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if "=" not in line:
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: invalid meta line {line!r}")
        key, val = line.split("=", 1)
        k = key.strip()
        v = val.strip()
        if v.startswith('"') and v.endswith('"') and len(v) >= 2:
            meta[k] = bytes(v[1:-1], "utf-8").decode("unicode_escape")
        elif v == "true":
            meta[k] = True
        elif v == "false":
            meta[k] = False
        else:
            try:
                meta[k] = int(v, 0)
            except ValueError:
                meta[k] = v
    return meta


def _parse_strings_section(section: str, origin: str, rule_name: str) -> dict[str, StringPattern]:
    patterns: dict[str, StringPattern] = {}
    i = 0
    n = len(section)
    anon_count = 0
    while i < n:
        i = _skip_ws(section, i)
        if i >= n:
            break
        if section[i] != "$":
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: expected '$' in strings section near {section[i:i+20]!r}")
        end = i + 1
        while end < n and (section[end].isalnum() or section[end] == "_"):
            end += 1
        ident = section[i:end]
        if ident == "$":
            anon_count += 1
            ident = f"$__anon_{anon_count}"
        i = _skip_ws(section, end)
        if i >= n or section[i] != "=":
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: expected '=' after {ident}")
        i = _skip_ws(section, i + 1)
        if i >= n:
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: missing value for {ident}")

        ch = section[i]
        if ch == '"':
            lit, i = _read_quoted_string(section, i, origin, rule_name)
            mods, i = _read_modifiers(section, i)
            patterns[ident] = _compile_text_pattern(ident, lit, mods)
        elif ch == "{":
            hex_body, i = _read_braced_hex(section, i, origin, rule_name)
            patterns[ident] = _compile_hex_pattern(ident, hex_body, origin, rule_name)
        elif ch == "/":
            rx_body, rx_flags, i = _read_regex_literal(section, i, origin, rule_name)
            patterns[ident] = _compile_regex_pattern(ident, rx_body, rx_flags, origin, rule_name)
        else:
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: unsupported string literal for {ident}")
    return patterns


def _read_quoted_string(text: str, pos: int, origin: str, rule_name: str) -> tuple[str, int]:
    i = pos + 1
    out: list[str] = []
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "x" and i + 3 < n:
                hex_pair = text[i + 2 : i + 4]
                out.append(chr(int(hex_pair, 16)))
                i += 4
                continue
            esc_map = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}
            out.append(esc_map.get(nxt, nxt))
            i += 2
            continue
        if ch == '"':
            return "".join(out), i + 1
        out.append(ch)
        i += 1
    raise YaraSyntaxError(f"{origin}: rule {rule_name}: unterminated quoted string")


def _read_modifiers(text: str, pos: int) -> tuple[set[str], int]:
    mods: set[str] = set()
    known = {"nocase", "ascii", "wide", "fullword"}
    while True:
        # Stop at newline if next line starts with '$'
        save = pos
        pos = _skip_ws(text, pos)
        if pos >= len(text) or text[pos] == "$":
            return mods, save
        j = pos
        while j < len(text) and (text[j].isalpha() or text[j] == "_"):
            j += 1
        word = text[pos:j]
        if word in known:
            mods.add(word)
            pos = j
        else:
            return mods, save


def _read_braced_hex(text: str, pos: int, origin: str, rule_name: str) -> tuple[str, int]:
    end = text.find("}", pos + 1)
    if end == -1:
        raise YaraSyntaxError(f"{origin}: rule {rule_name}: unterminated hex pattern '{{'")
    return text[pos + 1 : end], end + 1


def _read_regex_literal(text: str, pos: int, origin: str, rule_name: str) -> tuple[str, str, int]:
    i = pos + 1
    n = len(text)
    buf: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                buf.append("/")
            else:
                buf.append(ch)
                buf.append(nxt)
            i += 2
            continue
        if ch == "/":
            i += 1
            flags_start = i
            while i < n and text[i].isalpha():
                i += 1
            return "".join(buf), text[flags_start:i], i
        buf.append(ch)
        i += 1
    raise YaraSyntaxError(f"{origin}: rule {rule_name}: unterminated regex literal")


def _compile_text_pattern(ident: str, literal: str, mods: set[str]) -> StringPattern:
    flags = re.IGNORECASE if "nocase" in mods else 0
    raw_bytes = literal.encode("latin-1", errors="ignore")
    parts: list[bytes] = []

    use_ascii = ("ascii" in mods) or ("wide" not in mods)
    use_wide = "wide" in mods

    if use_ascii:
        parts.append(re.escape(raw_bytes))
    if use_wide:
        wide_bytes = literal.encode("utf-16le", errors="ignore")
        parts.append(re.escape(wide_bytes))

    body = parts[0] if len(parts) == 1 else b"(?:" + b"|".join(parts) + b")"
    if "fullword" in mods:
        body = rb"(?<![A-Za-z0-9_])" + body + rb"(?![A-Za-z0-9_])"

    anchor: bytes | None = None
    if "nocase" not in mods and "wide" not in mods and len(raw_bytes) >= 3:
        anchor = raw_bytes
    return StringPattern(identifier=ident, regex=re.compile(body, flags), kind="text", literal_anchor=anchor)


def _extract_hex_anchor(hex_body: str) -> bytes | None:
    cleaned = re.sub(r"\s+", "", hex_body)
    best = b""
    cur = bytearray()
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch in ("(", ")", "[", "]", "|", "?"):
            if len(cur) > len(best):
                best = bytes(cur)
            cur.clear()
            if ch == "(":
                depth = 1
                i += 1
                while i < n and depth > 0:
                    if cleaned[i] == "(":
                        depth += 1
                    elif cleaned[i] == ")":
                        depth -= 1
                    i += 1
                continue
            if ch == "[":
                end = cleaned.find("]", i + 1)
                i = (end + 1) if end != -1 else n
                continue
            i += 1
            continue
        if i + 1 < n and "?" not in cleaned[i : i + 2]:
            try:
                cur.append(int(cleaned[i : i + 2], 16))
                i += 2
                continue
            except ValueError:
                pass
        if len(cur) > len(best):
            best = bytes(cur)
        cur.clear()
        i += 2 if i + 1 < n else 1
    if len(cur) > len(best):
        best = bytes(cur)
    return best if len(best) >= 3 else None


def _compile_hex_pattern(ident: str, hex_body: str, origin: str, rule_name: str) -> StringPattern:
    regex_bytes = _hex_tokens_to_regex(hex_body, origin, rule_name)
    anchor = _extract_hex_anchor(hex_body)
    return StringPattern(identifier=ident, regex=re.compile(regex_bytes, re.DOTALL), kind="hex", literal_anchor=anchor)


def _hex_tokens_to_regex(hex_body: str, origin: str, rule_name: str) -> bytes:
    cleaned = re.sub(r"\s+", "", hex_body)
    out: list[bytes] = []
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if ch == "(":
            depth = 1
            j = i + 1
            while j < n and depth > 0:
                if cleaned[j] == "(":
                    depth += 1
                elif cleaned[j] == ")":
                    depth -= 1
                j += 1
            if depth != 0:
                raise YaraSyntaxError(f"{origin}: rule {rule_name}: unbalanced '(' in hex string")
            inner = cleaned[i + 1 : j - 1]
            alts = _split_top_level_pipe(inner)
            compiled_alts = [_hex_tokens_to_regex(a, origin, rule_name) for a in alts]
            out.append(b"(?:" + b"|".join(compiled_alts) + b")")
            i = j
            continue
        if ch == "[":
            end = cleaned.find("]", i + 1)
            if end == -1:
                raise YaraSyntaxError(f"{origin}: rule {rule_name}: unbalanced '[' in hex string")
            spec = cleaned[i + 1 : end]
            if "-" in spec:
                lo_s, hi_s = spec.split("-", 1)
                lo = int(lo_s) if lo_s else 0
                hi = int(hi_s) if hi_s else 64
                out.append(f".{{{lo},{hi}}}".encode("ascii"))
            else:
                cnt = int(spec)
                out.append(f".{{{cnt}}}".encode("ascii"))
            i = end + 1
            continue
        if i + 1 >= n:
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: odd-length hex nibble in {ident if False else hex_body!r}")
        pair = cleaned[i : i + 2]
        if pair == "??":
            out.append(b".")
        elif "?" in pair:
            hi_nib, lo_nib = pair[0], pair[1]
            opts: list[bytes] = []
            for bval in range(256):
                hx = f"{bval:02X}"
                if (hi_nib == "?" or hx[0] == hi_nib.upper()) and (lo_nib == "?" or hx[1] == lo_nib.upper()):
                    opts.append(re.escape(bytes([bval])))
            out.append(b"(?:" + b"|".join(opts) + b")")
        else:
            try:
                bval = int(pair, 16)
            except ValueError as exc:
                raise YaraSyntaxError(f"{origin}: rule {rule_name}: invalid hex byte {pair!r}") from exc
            out.append(re.escape(bytes([bval])))
        i += 2
    return b"".join(out)


def _split_top_level_pipe(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "|" and depth == 0:
            parts.append("".join(buf))
            buf.clear()
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _compile_regex_pattern(ident: str, body: str, flags_str: str, origin: str, rule_name: str) -> StringPattern:
    flags = 0
    if "i" in flags_str:
        flags |= re.IGNORECASE
    if "s" in flags_str:
        flags |= re.DOTALL
    if "m" in flags_str:
        flags |= re.MULTILINE
    try:
        compiled = re.compile(body.encode("latin-1", errors="ignore"), flags)
    except re.error as exc:
        raise YaraSyntaxError(f"{origin}: rule {rule_name}: invalid regex {ident}: {exc}") from exc
    return StringPattern(identifier=ident, regex=compiled, kind="regex")


_COND_TOKEN_SPEC = (
    ("OP", r"==|!=|<=|>=|<|>"),
    ("LPAREN", r"\("),
    ("RPAREN", r"\)"),
    ("LBRACK", r"\["),
    ("RBRACK", r"\]"),
    ("RANGE", r"\.\."),
    ("DOT", r"\."),
    ("COMMA", r","),
    ("STRING", r'"[^"\n]*"'),
    ("HEX", r"0x[0-9a-fA-F]+"),
    ("SIZE", r"\d+(?:KB|MB)\b"),
    ("FLOAT", r"\d+\.\d+"),
    ("INT", r"\d+"),
    ("STRREF", r"[$#@][A-Za-z0-9_]*\*?"),
    ("IDENT", r"[A-Za-z_][A-Za-z0-9_]*"),
    ("WS", r"\s+"),
)
_COND_MASTER_RE = re.compile("|".join(f"(?P<{name}>{pat})" for name, pat in _COND_TOKEN_SPEC))


@dataclass(slots=True)
class _Tok:
    kind: str
    value: str


def _tokenize_condition(cond: str, origin: str, rule_name: str) -> list[_Tok]:
    tokens: list[_Tok] = []
    pos = 0
    n = len(cond)
    while pos < n:
        m = _COND_MASTER_RE.match(cond, pos)
        if m is None:
            raise YaraSyntaxError(f"{origin}: rule {rule_name}: unexpected token in condition near {cond[pos:pos+20]!r}")
        kind = m.lastgroup or ""
        val = m.group(0)
        pos = m.end()
        if kind == "WS":
            continue
        if kind == "SIZE":
            num = int(val[:-2]) * (1024 if val.endswith("KB") else 1024 * 1024)
            tokens.append(_Tok("INT", str(num)))
        else:
            tokens.append(_Tok(kind, val))
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[_Tok], origin: str, rule_name: str, strings: dict[str, StringPattern]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.origin = origin
        self.rule_name = rule_name
        self.strings = strings

    def peek(self, offset: int = 0) -> _Tok | None:
        idx = self.pos + offset
        return self.tokens[idx] if 0 <= idx < len(self.tokens) else None

    def consume(self) -> _Tok:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse(self) -> Any:
        node = self._parse_or()
        if self.pos != len(self.tokens):
            raise YaraSyntaxError(
                f"{self.origin}: rule {self.rule_name}: trailing condition token {self.tokens[self.pos].value!r}"
            )
        return node

    def _parse_or(self) -> Any:
        left = self._parse_and()
        while (tok := self.peek()) and tok.kind == "IDENT" and tok.value == "or":
            self.consume()
            right = self._parse_and()
            left = ("or", left, right)
        return left

    def _parse_and(self) -> Any:
        left = self._parse_not()
        while (tok := self.peek()) and tok.kind == "IDENT" and tok.value == "and":
            self.consume()
            right = self._parse_not()
            left = ("and", left, right)
        return left

    def _parse_not(self) -> Any:
        tok = self.peek()
        if tok and tok.kind == "IDENT" and tok.value == "not":
            self.consume()
            return ("not", self._parse_not())
        return self._parse_cmp()

    def _parse_cmp(self) -> Any:
        left = self._parse_primary()
        tok = self.peek()
        if tok and tok.kind == "OP":
            op = self.consume().value
            right = self._parse_primary()
            return ("cmp", op, left, right)
        return left

    def _parse_primary(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: unexpected end of condition")

        if tok.kind == "LPAREN":
            self.consume()
            inner = self._parse_or()
            close = self.peek()
            if not close or close.kind != "RPAREN":
                raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: missing ')' in condition")
            self.consume()
            return inner

        if tok.kind == "IDENT" and tok.value in ("true", "false"):
            self.consume()
            return ("bool", tok.value == "true")

        if tok.kind == "IDENT" and tok.value == "filesize":
            self.consume()
            return ("filesize",)

        if tok.kind == "IDENT" and tok.value == "pe":
            dot_t = self.peek(1)
            fn_t = self.peek(2)
            lp_t = self.peek(3)
            rp_t = self.peek(4)
            if dot_t and dot_t.kind == "DOT" and fn_t and fn_t.kind == "IDENT":
                if (
                    fn_t.value in ("imphash", "is_dll")
                    and lp_t
                    and lp_t.kind == "LPAREN"
                    and rp_t
                    and rp_t.kind == "RPAREN"
                ):
                    for _ in range(5):
                        self.consume()
                    return ("pe_imphash",) if fn_t.value == "imphash" else ("pe_attr", "is_dll")
                if fn_t.value in ("is_pe", "machine", "number_of_sections", "is_signed"):
                    for _ in range(3):
                        self.consume()
                    return ("pe_attr", fn_t.value)

        if tok.kind == "IDENT" and tok.value == "elf":
            dot_t = self.peek(1)
            fn_t = self.peek(2)
            if (
                dot_t
                and dot_t.kind == "DOT"
                and fn_t
                and fn_t.kind == "IDENT"
                and fn_t.value in ("type", "machine", "number_of_sections")
            ):
                for _ in range(3):
                    self.consume()
                return ("elf_attr", fn_t.value)

        if tok.kind == "IDENT" and tok.value == "math":
            dot_t = self.peek(1)
            fn_t = self.peek(2)
            lp_t = self.peek(3)
            if dot_t and dot_t.kind == "DOT" and fn_t and fn_t.kind == "IDENT" and fn_t.value == "entropy" and lp_t and lp_t.kind == "LPAREN":
                for _ in range(4):
                    self.consume()
                off_n = self._parse_primary()
                cm = self.peek()
                if not cm or cm.kind != "COMMA":
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected ',' inside math.entropy(offset, length)")
                self.consume()
                len_n = self._parse_primary()
                rp = self.peek()
                if not rp or rp.kind != "RPAREN":
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected ')' after math.entropy")
                self.consume()
                return ("math_entropy", off_n, len_n)

        if tok.kind == "IDENT" and tok.value in ("any", "all", "none"):
            nxt = self.peek(1)
            if nxt and nxt.kind == "IDENT" and nxt.value == "of":
                quant = self.consume().value
                self.consume()  # "of"
                return self._parse_of_target(quant)

        if tok.kind == "INT":
            nxt = self.peek(1)
            if nxt and nxt.kind == "IDENT" and nxt.value == "of":
                quant = int(self.consume().value)
                self.consume()  # "of"
                return self._parse_of_target(quant)
            self.consume()
            return ("int", int(tok.value))

        if tok.kind == "FLOAT":
            self.consume()
            return ("float", float(tok.value))

        if tok.kind == "STRING":
            self.consume()
            return ("str_lit", tok.value[1:-1])

        if tok.kind == "HEX":
            self.consume()
            return ("int", int(tok.value, 16))

        if tok.kind == "IDENT" and tok.value in (
            "uint8",
            "uint16",
            "uint16be",
            "uint32",
            "uint32be",
            "int8",
            "int16",
            "int32",
        ):
            fn = self.consume().value
            lp = self.peek()
            if not lp or lp.kind != "LPAREN":
                raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected '(' after {fn}")
            self.consume()
            arg = self._parse_primary()
            rp = self.peek()
            if not rp or rp.kind != "RPAREN":
                raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected ')' after {fn} arg")
            self.consume()
            return ("read_int", fn, arg)

        if tok.kind == "STRREF":
            ref = self.consume().value
            if ref.startswith("$"):
                if ref not in self.strings:
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: undefined string {ref}")
                nxt = self.peek()
                if nxt and nxt.kind == "IDENT" and nxt.value == "at":
                    self.consume()
                    off_node = self._parse_primary()
                    return ("str_at", ref, off_node)
                if nxt and nxt.kind == "IDENT" and nxt.value == "in":
                    self.consume()
                    lp = self.peek()
                    if not lp or lp.kind != "LPAREN":
                        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected '(' after 'in'")
                    self.consume()
                    lo_node = self._parse_primary()
                    rng = self.peek()
                    if not rng or rng.kind != "RANGE":
                        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected '..' in range")
                    self.consume()
                    hi_node = self._parse_primary()
                    rp = self.peek()
                    if not rp or rp.kind != "RPAREN":
                        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected ')' after range")
                    self.consume()
                    return ("str_in", ref, lo_node, hi_node)
                return ("str_bool", ref)
            if ref.startswith("#"):
                sid = "$" + ref[1:]
                if sid not in self.strings:
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: undefined string {sid}")
                return ("str_count", sid)
            if ref.startswith("@"):
                sid = "$" + ref[1:]
                if sid not in self.strings:
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: undefined string {sid}")
                idx_node: Any = ("int", 1)
                if self.peek() and self.peek().kind == "LBRACK":
                    self.consume()
                    idx_node = self._parse_primary()
                    rb = self.peek()
                    if not rb or rb.kind != "RBRACK":
                        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: missing ']' after @")
                    self.consume()
                return ("str_offset", sid, idx_node)

        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: unexpected condition token {tok.value!r}")

    def _parse_of_target(self, quant: str | int) -> Any:
        tok = self.peek()
        if tok is None:
            raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: expected 'them' or set after 'of'")
        if tok.kind == "IDENT" and tok.value == "them":
            self.consume()
            return ("of_set", quant, list(self.strings.keys()))
        if tok.kind == "LPAREN":
            self.consume()
            selected: list[str] = []
            while True:
                item = self.peek()
                if item is None:
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: unterminated 'of (...)'")
                if item.kind == "STRREF" and item.value.startswith("$"):
                    pat = self.consume().value
                    if pat.endswith("*"):
                        prefix = pat[:-1]
                        matched = [s for s in self.strings if s.startswith(prefix)]
                        if not matched:
                            raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: no strings match {pat}")
                        selected.extend(matched)
                    else:
                        if pat not in self.strings:
                            raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: undefined string {pat}")
                        selected.append(pat)
                elif item.kind == "COMMA":
                    self.consume()
                elif item.kind == "RPAREN":
                    self.consume()
                    break
                else:
                    raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: invalid item {item.value!r} in 'of (...)'")
            return ("of_set", quant, list(dict.fromkeys(selected)))
        raise YaraSyntaxError(f"{self.origin}: rule {self.rule_name}: invalid 'of' target {tok.value!r}")


def _extract_anchor_clauses(node: Any, strings: dict[str, StringPattern]) -> tuple[tuple[bytes, ...], ...]:
    """Derive fast C-level bytes-contains gate clauses from AST conjunctions/disjunctions."""
    op = node[0]
    if op == "and":
        combined = _extract_anchor_clauses(node[1], strings) + _extract_anchor_clauses(node[2], strings)
        return tuple(dict.fromkeys(combined))
    if op == "or":
        c1 = _extract_anchor_clauses(node[1], strings)
        c2 = _extract_anchor_clauses(node[2], strings)
        if len(c1) == 1 and len(c2) == 1:
            combined = tuple(dict.fromkeys((*c1[0], *c2[0])))
            if len(combined) <= 8:
                return (combined,)
        return ()
    if op in ("str_bool", "str_at", "str_in"):
        pat = strings.get(node[1])
        if pat and pat.literal_anchor is not None:
            return ((pat.literal_anchor,),)
        return ()
    if op == "of_set":
        quant, targets = node[1], node[2]
        anchors = [strings[t].literal_anchor for t in targets if t in strings and strings[t].literal_anchor]
        if len(anchors) != len(targets) or not anchors:
            return ()
        if quant == "all":
            return tuple((a,) for a in anchors)
        if quant == "any" or (isinstance(quant, int) and quant >= 1):
            return (tuple(dict.fromkeys(anchors)),)
        return ()
    if op in ("pe_imphash", "pe_attr"):
        return ((b"MZ",),)
    if op == "elf_attr":
        return ((b"\x7fELF",),)
    if op == "cmp":
        if node[1] == "==" and node[2][0] == "read_int" and node[3][0] == "int":
            fn, off_n = node[2][1], node[2][2]
            val = node[3][1]
            if off_n == ("int", 0):
                if fn == "uint16" and val == 0x5A4D:
                    return ((b"MZ",),)
                if fn == "uint32" and val == 0x464C457F:
                    return ((b"\x7fELF",),)
        if node[2][0] in ("pe_attr", "pe_imphash", "elf_attr"):
            return _extract_anchor_clauses(node[2], strings)
    return ()


def _eval_condition(
    node: Any,
    data: bytes,
    matched_map: dict[str, list[int]],
    strings: dict[str, StringPattern],
    lazy_ctx: dict[str, Any] | None = None,
) -> bool:
    ctx = lazy_ctx if lazy_ctx is not None else {}
    val = _eval_expr(node, data, matched_map, strings, ctx)
    return bool(val) if val is not None else False


def _eval_expr(
    node: Any,
    data: bytes,
    matched_map: dict[str, list[int]],
    strings: dict[str, StringPattern],
    ctx: dict[str, Any],
) -> Any:
    op = node[0]
    if op == "bool":
        return node[1]
    if op in ("int", "float", "str_lit"):
        return node[1]
    if op == "filesize":
        return len(data)
    if op == "pe_imphash":
        if "pe_imphash" not in ctx:
            from .static_analyzer import inspect_binary_and_heuristics

            if data[:2] == b"MZ":
                rep, _ = inspect_binary_and_heuristics(data, filename="sample.exe", target_uri="yara://mem")
                ctx["pe_imphash"] = rep.imphash.lower()
            else:
                ctx["pe_imphash"] = ""
        return ctx["pe_imphash"]
    if op == "pe_attr":
        info = _lazy_pe_info(data, ctx)
        attr = node[1]
        if attr == "is_pe":
            return bool(info["is_pe"])
        return info.get(attr)
    if op == "elf_attr":
        info = _lazy_elf_info(data, ctx)
        return info.get(node[1])
    if op == "math_entropy":
        from .static_analyzer import shannon_entropy

        off_v = _eval_expr(node[1], data, matched_map, strings, ctx)
        len_v = _eval_expr(node[2], data, matched_map, strings, ctx)
        if not isinstance(off_v, int) or not isinstance(len_v, int) or off_v < 0 or len_v <= 0 or off_v >= len(data):
            return None
        return shannon_entropy(data[off_v : min(len(data), off_v + len_v)])
    if op == "not":
        v = _eval_expr(node[1], data, matched_map, strings, ctx)
        return not bool(v)
    if op == "and":
        return bool(_eval_expr(node[1], data, matched_map, strings, ctx)) and bool(
            _eval_expr(node[2], data, matched_map, strings, ctx)
        )
    if op == "or":
        return bool(_eval_expr(node[1], data, matched_map, strings, ctx)) or bool(
            _eval_expr(node[2], data, matched_map, strings, ctx)
        )
    if op == "str_bool":
        return len(matched_map.get(node[1], [])) > 0
    if op == "str_at":
        offs = matched_map.get(node[1], [])
        target_off = _eval_expr(node[2], data, matched_map, strings, ctx)
        if not isinstance(target_off, int):
            return False
        return target_off in offs
    if op == "str_in":
        offs = matched_map.get(node[1], [])
        lo_v = _eval_expr(node[2], data, matched_map, strings, ctx)
        hi_v = _eval_expr(node[3], data, matched_map, strings, ctx)
        if not isinstance(lo_v, int) or not isinstance(hi_v, int):
            return False
        return any(lo_v <= pos <= hi_v for pos in offs)
    if op == "str_count":
        return len(matched_map.get(node[1], []))
    if op == "str_offset":
        offs = matched_map.get(node[1], [])
        idx_val = _eval_expr(node[2], data, matched_map, strings, ctx)
        if not isinstance(idx_val, int) or idx_val < 1 or idx_val > len(offs):
            return None
        return offs[idx_val - 1]
    if op == "of_set":
        quant, targets = node[1], node[2]
        hits = sum(1 for sid in targets if matched_map.get(sid))
        if quant == "any":
            return hits >= 1
        if quant == "all":
            return hits == len(targets) and len(targets) > 0
        if quant == "none":
            return hits == 0
        return hits >= int(quant)
    if op == "read_int":
        fn, offset_node = node[1], node[2]
        off = _eval_expr(offset_node, data, matched_map, strings, ctx)
        if not isinstance(off, int) or off < 0:
            return None
        fmt_map = {
            "uint8": ("<B", 1),
            "int8": ("<b", 1),
            "uint16": ("<H", 2),
            "int16": ("<h", 2),
            "uint16be": (">H", 2),
            "uint32": ("<I", 4),
            "int32": ("<i", 4),
            "uint32be": (">I", 4),
        }
        fmt, size = fmt_map[fn]
        if off + size > len(data):
            return None
        return struct.unpack(fmt, data[off : off + size])[0]
    if op == "cmp":
        _, cmp_op, left_n, right_n = node
        lv = _eval_expr(left_n, data, matched_map, strings, ctx)
        rv = _eval_expr(right_n, data, matched_map, strings, ctx)
        if lv is None or rv is None:
            return False
        if cmp_op == "==":
            return lv == rv
        if cmp_op == "!=":
            return lv != rv
        if cmp_op == "<":
            return lv < rv
        if cmp_op == "<=":
            return lv <= rv
        if cmp_op == ">":
            return lv > rv
        if cmp_op == ">=":
            return lv >= rv
    return False


def _lazy_pe_info(data: bytes, ctx: dict[str, Any]) -> dict[str, Any]:
    if "pe_info" in ctx:
        return ctx["pe_info"]
    res: dict[str, Any] = {
        "is_pe": False,
        "is_dll": False,
        "machine": None,
        "number_of_sections": None,
        "is_signed": False,
    }
    if len(data) >= 64 and data[:2] == b"MZ":
        e_lfanew = struct.unpack("<I", data[60:64])[0]
        if e_lfanew + 24 <= len(data) and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            coff_off = e_lfanew + 4
            machine, num_sections, _, _, _, _, chars = struct.unpack("<HHIIIHH", data[coff_off : coff_off + 20])
            opt_off = coff_off + 20
            sec_off = 0
            sec_size = 0
            if opt_off + 2 <= len(data):
                opt_magic = struct.unpack("<H", data[opt_off : opt_off + 2])[0]
                if opt_magic == 0x10B and opt_off + 96 <= len(data):
                    num_dd = min(struct.unpack("<I", data[opt_off + 92 : opt_off + 96])[0], 16)
                    if num_dd >= 5 and opt_off + 136 <= len(data):
                        sec_off, sec_size = struct.unpack("<II", data[opt_off + 128 : opt_off + 136])
                elif opt_magic == 0x20B and opt_off + 112 <= len(data):
                    num_dd = min(struct.unpack("<I", data[opt_off + 108 : opt_off + 112])[0], 16)
                    if num_dd >= 5 and opt_off + 152 <= len(data):
                        sec_off, sec_size = struct.unpack("<II", data[opt_off + 144 : opt_off + 152])
            is_signed = False
            if sec_size > 0:
                from .static_analyzer import _parse_pe_authenticode

                auth_info, _ = _parse_pe_authenticode(data, sec_off, sec_size)
                is_signed = bool(auth_info.get("valid_structure", False))
            res = {
                "is_pe": True,
                "is_dll": bool(chars & 0x2000),
                "machine": machine,
                "number_of_sections": num_sections,
                "is_signed": is_signed,
            }
    ctx["pe_info"] = res
    return res


def _lazy_elf_info(data: bytes, ctx: dict[str, Any]) -> dict[str, Any]:
    if "elf_info" in ctx:
        return ctx["elf_info"]
    res: dict[str, Any] = {"type": None, "machine": None, "number_of_sections": None}
    if len(data) >= 52 and data[:4] == b"\x7fELF":
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else (">" if ei_data == 2 else "")
        if endian and ei_class in (1, 2):
            is_64 = ei_class == 2
            if is_64 and len(data) >= 64:
                e_type, e_machine, _, _, _, _, _, _, _, _, _, e_shnum, _ = struct.unpack(
                    f"{endian}HHIQQQIHHHHHH", data[16:64]
                )
                res = {"type": e_type, "machine": e_machine, "number_of_sections": e_shnum}
            elif not is_64:
                e_type, e_machine, _, _, _, _, _, _, _, _, _, e_shnum, _ = struct.unpack(
                    f"{endian}HHIIIIIHHHHHH", data[16:52]
                )
                res = {"type": e_type, "machine": e_machine, "number_of_sections": e_shnum}
    ctx["elf_info"] = res
    return res


def _slug(raw: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-") or "rule"
