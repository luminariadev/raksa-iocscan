"""Structured YAML/JSON parser with optional PyYAML and zero-dep pure-Python fallback."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class StructuredParseError(ValueError):
    """Raised when JSON or YAML configuration input cannot be parsed cleanly."""


def load_structured_file(path: Path | str) -> Any:
    """Load JSON or YAML text from disk using UTF-8."""
    raw = Path(path).read_text(encoding="utf-8")
    return parse_yaml_or_json(raw, origin=str(path))


def parse_yaml_or_json(text: str, origin: str = "<input>") -> Any:
    """Parse JSON first, then PyYAML if installed, else pure-Python YAML subset."""
    stripped = text.lstrip()
    if not stripped:
        return {}
    if stripped[0] in ("{", "["):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise StructuredParseError(f"{origin}: invalid JSON: {exc}") from exc

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _parse_yaml_subset(text, origin=origin)

    try:
        parsed = yaml.safe_load(text)
    except Exception as exc:  # pragma: no cover - PyYAML error path
        raise StructuredParseError(f"{origin}: invalid YAML: {exc}") from exc
    return {} if parsed is None else parsed


def _strip_yaml_comment(line: str) -> str:
    """Remove trailing # comments outside single/double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx]
    return line


def _unescape_double_quoted(raw: str) -> str:
    out: list[str] = []
    idx = 0
    while idx < len(raw):
        ch = raw[idx]
        if ch == "\\" and idx + 1 < len(raw):
            nxt = raw[idx + 1]
            mapping = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}
            out.append(mapping.get(nxt, "\\" + nxt))
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _split_inline_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == '"':
                in_double = True
                buf.append(ch)
            elif ch == ",":
                items.append("".join(buf).strip())
                buf.clear()
            else:
                buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text or text in ("null", "~", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return _unescape_double_quoted(text[1:-1])
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_inline_items(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        result: dict[str, Any] = {}
        for part in _split_inline_items(inner):
            k, sep, v = _split_key_value(part)
            if not sep:
                raise StructuredParseError(f"invalid inline mapping entry: {part!r}")
            result[k] = _parse_scalar(v)
        return result
    try:
        return int(text, 10)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _split_key_value(text: str) -> tuple[str, bool, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == ":" and (idx + 1 == len(text) or text[idx + 1].isspace()):
                key = str(_parse_scalar(text[:idx].strip()))
                val = text[idx + 1 :].strip()
                return key, True, val
    return text.strip(), False, ""


def _parse_yaml_subset(text: str, origin: str = "<input>") -> Any:
    lines: list[tuple[int, str, int]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        stripped = cleaned.lstrip(" ")
        if stripped in ("---", "..."):
            continue
        if "\t" in cleaned[: len(cleaned) - len(stripped)]:
            raise StructuredParseError(f"{origin}:{lineno}: tabs are not allowed in YAML indentation")
        indent = len(cleaned) - len(stripped)
        lines.append((indent, stripped, lineno))

    if not lines:
        return {}

    val, next_idx = _parse_node(lines, 0, lines[0][0], origin)
    if next_idx != len(lines):
        _, text_left, lineno = lines[next_idx]
        raise StructuredParseError(f"{origin}:{lineno}: unexpected YAML content: {text_left!r}")
    return val


def _parse_node(lines: list[tuple[int, str, int]], idx: int, base_indent: int, origin: str) -> tuple[Any, int]:
    indent, content, _ = lines[idx]
    if indent < base_indent:
        return {}, idx
    if content.startswith("- ") or content == "-":
        return _parse_list(lines, idx, indent, origin)
    return _parse_mapping(lines, idx, indent, origin)


def _parse_list(lines: list[tuple[int, str, int]], idx: int, list_indent: int, origin: str) -> tuple[list[Any], int]:
    items: list[Any] = []
    while idx < len(lines):
        indent, content, lineno = lines[idx]
        if indent < list_indent or (indent == list_indent and not (content.startswith("- ") or content == "-")):
            break
        if indent > list_indent:
            raise StructuredParseError(f"{origin}:{lineno}: unexpected indentation inside list")
        rest = content[2:].strip() if content.startswith("- ") else ""
        idx += 1
        if not rest:
            if idx < len(lines) and lines[idx][0] > list_indent:
                child, idx = _parse_node(lines, idx, lines[idx][0], origin)
                items.append(child)
            else:
                items.append(None)
            continue

        key, has_colon, val = _split_key_value(rest)
        if has_colon:
            entry: dict[str, Any] = {}
            if val:
                entry[key] = _parse_scalar(val)
            elif idx < len(lines) and lines[idx][0] > list_indent + 1:
                child, idx = _parse_node(lines, idx, lines[idx][0], origin)
                entry[key] = child
            else:
                entry[key] = None
            if idx < len(lines) and lines[idx][0] > list_indent:
                sibling_indent = lines[idx][0]
                if lines[idx][1].startswith("- "):
                    raise StructuredParseError(f"{origin}:{lines[idx][2]}: invalid list nesting after mapping item")
                extra, idx = _parse_mapping(lines, idx, sibling_indent, origin)
                entry.update(extra)
            items.append(entry)
        else:
            items.append(_parse_scalar(rest))
    return items, idx


def _parse_mapping(lines: list[tuple[int, str, int]], idx: int, map_indent: int, origin: str) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while idx < len(lines):
        indent, content, lineno = lines[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            raise StructuredParseError(f"{origin}:{lineno}: unexpected indentation in mapping")
        if content.startswith("- ") or content == "-":
            break
        key, has_colon, val = _split_key_value(content)
        if not has_colon:
            raise StructuredParseError(f"{origin}:{lineno}: expected 'key: value', got {content!r}")
        idx += 1
        if val:
            mapping[key] = _parse_scalar(val)
        elif idx < len(lines) and lines[idx][0] > map_indent:
            child, idx = _parse_node(lines, idx, lines[idx][0], origin)
            mapping[key] = child
        elif idx < len(lines) and lines[idx][0] == map_indent and (
            lines[idx][1].startswith("- ") or lines[idx][1] == "-"
        ):
            child, idx = _parse_list(lines, idx, map_indent, origin)
            mapping[key] = child
        else:
            mapping[key] = None
    return mapping, idx
