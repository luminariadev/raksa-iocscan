"""Line-bounded stdio JSON-RPC 2.0 MCP server exposing 10 defensive tools."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from .builtin_rules import get_builtin_ruleset
from .deobfuscator import evaluate_deobfuscated_stages
from .document_analyzer import inspect_document
from .hash_engine import (
    SUPPORTED_INTEL_PROVIDERS,
    FileHashes,
    HashEngineError,
    OnlineIntelConfig,
    compute_fuzzy_hash,
    detect_hash_algo,
    diff_allowlist,
    evaluate_file_hashes,
    load_allowlist,
    load_hash_database,
)
from .ioc_extractor import (
    IoCFeedError,
    evaluate_observables,
    extract_observables,
    load_ioc_feed,
)
from .policy import PolicyError
from .report import format_report
from .scanner import ScanConfig, ScanError, scan_path
from .schema import SCHEMA_VERSION, TOOL_NAME, VERSION, Report, normalize_target_path, rule_catalog
from .static_analyzer import DEFAULT_ENTROPY_THRESHOLD, inspect_binary_and_heuristics
from .yara_engine import (
    CompiledRuleset,
    YaraEngineError,
    YaraSyntaxError,
    compile_rules_text,
    evaluate_yara,
    load_rules_path,
    verify_rules_path,
)

PROTOCOL_VERSION = "2024-11-05"
MAX_LINE_BYTES = 2 * 1024 * 1024


def tool_definitions() -> list[dict[str, Any]]:
    """Return all 10 MCP tool definitions registered by raksa-iocscan."""
    return [
        {
            "name": "iocscan_list_rules",
            "description": "List all 27 raksa-iocscan IOC-* defensive rules with severities and MITRE D3FEND IDs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "module": {
                        "type": "string",
                        "description": "Optional module filter: hash, yara, static, ioc, archive, or policy.",
                    }
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_scan_path",
            "description": "Run unified parallel IoC, YARA, hash/Imphash/fuzzy reputation, static PE/ELF/Mach-O/Authenticode, document (OOXML/OLE2/PDF/LNK/HTA/SVG), deobfuscator, archive (ZIP/TAR/7z/RAR), and policy scan on a file or directory.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "File or directory to scan."},
                    "workers": {"type": "integer", "description": "Parallel worker threads (default 4)."},
                    "rules_path": {"type": "string", "description": "Optional custom .yar/.yara file or directory."},
                    "rules_cache_path": {"type": "string", "description": "Optional JSON rules cache file for custom YARA rules."},
                    "hash_db_path": {"type": "string", "description": "Optional offline hash/imphash/fuzzy DB path."},
                    "allowlist_path": {"type": "string", "description": "Optional SHA-256 allowlist JSON path."},
                    "ioc_feed_path": {"type": "string", "description": "Optional STIX/JSON/CSV IoC feed path."},
                    "online": {"type": "boolean", "description": "Enable optional online hash feed lookups."},
                    "intel_url": {"type": "string", "description": "HTTPS endpoint for optional online hash lookups."},
                    "online_provider": {"type": "string", "description": "Optional provider preset: custom, malwarebazaar, threatfox, circl-nsrl, or virustotal."},
                    "policy_path": {"type": "string", "description": "Optional .iocscan.yml policy path."},
                    "baseline_path": {"type": "string", "description": "Optional baseline fingerprint JSON path."},
                    "format": {"type": "string", "description": "Output format: json (default), sarif, table, markdown, or ndjson."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        },
        {
            "name": "iocscan_scan_yara",
            "description": "Scan a path or inline text content using built-in rules and/or custom YARA rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Path to file or directory to scan."},
                    "content": {"type": "string", "description": "Inline UTF-8 content to scan instead of reading a path."},
                    "target": {"type": "string", "description": "Logical target name for inline content."},
                    "rules_path": {"type": "string", "description": "Optional custom YARA file or directory."},
                    "rules_cache_path": {"type": "string", "description": "Optional JSON rules cache file for custom YARA rules."},
                    "rules_text": {"type": "string", "description": "Optional inline YARA rules text."},
                    "yara_engine": {"type": "string", "description": "Engine: builtin (default) or yara-x."},
                    "format": {"type": "string", "description": "Output format: json (default), sarif, table, markdown, or ndjson."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_check_hash",
            "description": "Check a file, directory, or direct SHA-256 hex digest against local blocklist/watchlist, allowlist, or cached online feed.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File or directory to hash and evaluate."},
                    "sha256": {"type": "string", "description": "Direct SHA-256 digest to look up."},
                    "hash_db_path": {"type": "string", "description": "Local blocklist/watchlist hash DB file."},
                    "allowlist_path": {"type": "string", "description": "Allowlist manifest JSON path."},
                    "online": {"type": "boolean", "description": "Enable optional online hash lookup."},
                    "intel_url": {"type": "string", "description": "HTTPS endpoint for optional online lookup."},
                    "online_provider": {"type": "string", "description": "Optional provider preset: custom, malwarebazaar, threatfox, circl-nsrl, or virustotal."},
                    "format": {"type": "string", "description": "Output format: json (default), sarif, table, markdown, or ndjson."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": True,
            },
        },
        {
            "name": "iocscan_inspect_binary",
            "description": "Inspect a file statically for PE/ELF/Mach-O headers, Imphash, FastCDC fuzzy hash, sections, RWX permissions, imports, Shannon entropy, masquerading, and script chains.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Binary or script file to inspect."},
                    "entropy_threshold": {"type": "number", "description": "Shannon entropy threshold (default 7.3)."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_decode_payload",
            "description": "Statically decode multi-stage Base64, UTF-16LE, zlib/gzip, and hex payloads and inspect decoded stages for malicious IoCs, scripts, or YARA rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path to decode."},
                    "content": {"type": "string", "description": "Inline payload string to decode."},
                    "target": {"type": "string", "description": "Logical target name for inline content."},
                    "rules_path": {"type": "string", "description": "Optional custom .yar/.yara file or directory."},
                    "ioc_feed_path": {"type": "string", "description": "Optional STIX/JSON/CSV IoC feed path."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_inspect_document",
            "description": "Statically inspect Office OOXML (.docx/.docm/.xlsx/.pptx), legacy OLE2 (.doc/.xls/.ppt), PDF active objects, Windows .lnk shortcuts, HTA, and SVG smuggling payloads.",
            "inputSchema": {
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": {"type": "string", "description": "Document, OLE2, PDF, LNK, HTA, or SVG file path to inspect."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_diff_allowlist",
            "description": "Compare a live directory, file, or newer manifest against a SHA-256 allowlist baseline and report added, modified, and removed drift (IOC-003).",
            "inputSchema": {
                "type": "object",
                "required": ["path", "allowlist_path"],
                "properties": {
                    "path": {"type": "string", "description": "Target directory, file, or newer allowlist JSON."},
                    "allowlist_path": {"type": "string", "description": "Baseline allowlist manifest JSON path."},
                    "target_is_manifest": {"type": "boolean", "description": "Treat path explicitly as an allowlist manifest JSON."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_extract_iocs",
            "description": "Extract IPs, domains, URLs, and SHA-256 hashes from a file or inline text and match optional threat feeds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path to inspect."},
                    "content": {"type": "string", "description": "Inline text content to inspect."},
                    "target": {"type": "string", "description": "Logical target name for inline content."},
                    "ioc_feed_path": {"type": "string", "description": "Optional STIX/JSON/CSV IoC feed path."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
        {
            "name": "iocscan_verify_yara",
            "description": "Validate .yar/.yara syntax cleanly without scanning files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rules_path": {"type": "string", "description": "Path to .yar/.yara file or directory."},
                    "rules_text": {"type": "string", "description": "Inline YARA rule source text."},
                },
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            },
        },
    ]


def serve_stdio(stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
    """Run line-delimited JSON-RPC 2.0 MCP loop until EOF."""
    inp = stdin if stdin is not None else sys.stdin
    out = stdout if stdout is not None else sys.stdout

    while True:
        raw_line = inp.readline(MAX_LINE_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line.encode("utf-8", errors="replace")) > MAX_LINE_BYTES:
            resp = _error_response(None, -32600, "request line exceeds 2 MiB MCP limit")
            out.write(json.dumps(resp, separators=(",", ":")) + "\n")
            out.flush()
            continue

        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            req = json.loads(stripped)
        except json.JSONDecodeError as exc:
            resp = _error_response(None, -32700, f"parse error: {exc}")
            out.write(json.dumps(resp, separators=(",", ":")) + "\n")
            out.flush()
            continue

        if not isinstance(req, dict):
            resp = _error_response(None, -32600, "request must be a JSON object")
            out.write(json.dumps(resp, separators=(",", ":")) + "\n")
            out.flush()
            continue

        resp = _handle_request(req)
        if resp is not None:
            out.write(json.dumps(resp, separators=(",", ":")) + "\n")
            out.flush()


def _handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = str(req.get("method") or "")
    params = req.get("params") or {}

    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": TOOL_NAME, "version": VERSION},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tool_definitions()}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return _error_response(req_id, -32602, "params must be an object")
        name = str(params.get("name") or "")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _error_response(req_id, -32602, "arguments must be an object")
        return {"jsonrpc": "2.0", "id": req_id, "result": _execute_tool(name, arguments)}
    return _error_response(req_id, -32601, f"method not found: {method}")


def _execute_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    try:
        if name == "iocscan_list_rules":
            mod = str(args.get("module") or "")
            rules = rule_catalog(mod)
            return _ok_text(
                json.dumps(
                    {
                        "schema_version": SCHEMA_VERSION,
                        "tool": TOOL_NAME,
                        "total": len(rules),
                        "rules": [r.to_dict() for r in rules],
                    },
                    indent=2,
                )
            )

        if name == "iocscan_scan_path":
            target = str(args.get("path") or "").strip()
            if not target:
                return _err_text("missing required argument: path")
            fmt = str(args.get("format") or "json")
            provider = _validate_mcp_provider(args.get("online_provider"))
            cfg = ScanConfig(
                path=Path(target),
                workers=int(args.get("workers") or 4),
                rules_path=Path(str(args["rules_path"])) if args.get("rules_path") else None,
                rules_cache_path=Path(str(args["rules_cache_path"])) if args.get("rules_cache_path") else None,
                hash_db_path=Path(str(args["hash_db_path"])) if args.get("hash_db_path") else None,
                allowlist_path=Path(str(args["allowlist_path"])) if args.get("allowlist_path") else None,
                ioc_feed_path=Path(str(args["ioc_feed_path"])) if args.get("ioc_feed_path") else None,
                online=bool(args.get("online", False)),
                intel_url=str(args["intel_url"]) if args.get("intel_url") else None,
                online_provider=provider,
                policy_path=Path(str(args["policy_path"])) if args.get("policy_path") else None,
                baseline_path=Path(str(args["baseline_path"])) if args.get("baseline_path") else None,
            )
            report, _ = scan_path(cfg)
            return _ok_text(format_report(report, fmt))

        if name == "iocscan_scan_yara":
            fmt = str(args.get("format") or "json")
            eng = str(args.get("yara_engine") or "builtin")
            rcache = str(args.get("rules_cache_path") or "")
            if args.get("content") is not None:
                combined = _compile_mcp_ruleset(
                    rules_path=str(args.get("rules_path") or ""),
                    rules_text=str(args.get("rules_text") or ""),
                    rules_cache_path=rcache,
                )
                tgt = str(args.get("target") or "inline.txt")
                hits = evaluate_yara(
                    combined,
                    str(args["content"]).encode("utf-8"),
                    target_uri=f"inline://{normalize_target_path(tgt)}",
                    engine=eng,
                )
                return _ok_text(format_report(Report(findings=hits), fmt))

            target = str(args.get("path") or "").strip()
            if not target:
                return _err_text("iocscan_scan_yara requires path or content")
            cfg = ScanConfig(
                path=Path(target),
                rules_path=Path(str(args["rules_path"])) if args.get("rules_path") else None,
                rules_cache_path=Path(rcache) if rcache else None,
                yara_engine=eng,
                modules=frozenset({"yara"}),
            )
            report, _ = scan_path(cfg)
            return _ok_text(format_report(report, fmt))

        if name == "iocscan_check_hash":
            fmt = str(args.get("format") or "json")
            provider = _validate_mcp_provider(args.get("online_provider"))
            db = load_hash_database(str(args["hash_db_path"])) if args.get("hash_db_path") else None
            allow = load_allowlist(str(args["allowlist_path"])) if args.get("allowlist_path") else None
            online_cfg = (
                OnlineIntelConfig(
                    intel_url=str(args.get("intel_url") or ""),
                    provider=provider,
                )
                if args.get("online")
                else None
            )
            if args.get("sha256"):
                digest = str(args["sha256"]).strip().lower()
                if detect_hash_algo(digest) != "sha256":
                    return _err_text(f"invalid sha256 digest: {digest!r}")
                hits = evaluate_file_hashes(
                    FileHashes(sha256=digest, sha1="", md5="", size=0),
                    target_uri=f"hash://sha256/{digest}",
                    hash_db=db,
                    allowlist=allow,
                    online_intel=online_cfg,
                )
                return _ok_text(format_report(Report(findings=hits), fmt))

            target = str(args.get("path") or "").strip()
            if not target:
                return _err_text("iocscan_check_hash requires path or sha256")
            cfg = ScanConfig(
                path=Path(target),
                hash_db_path=Path(str(args["hash_db_path"])) if args.get("hash_db_path") else None,
                allowlist_path=Path(str(args["allowlist_path"])) if args.get("allowlist_path") else None,
                online=bool(args.get("online", False)),
                intel_url=str(args["intel_url"]) if args.get("intel_url") else None,
                online_provider=provider,
                modules=frozenset({"hash"}),
            )
            report, _ = scan_path(cfg)
            return _ok_text(format_report(report, fmt))

        if name == "iocscan_inspect_binary":
            target = Path(str(args.get("path") or "").strip())
            if not target.is_file():
                return _err_text(f"file not found: {target}")
            thr = float(args.get("entropy_threshold") or DEFAULT_ENTROPY_THRESHOLD)
            raw = target.read_bytes()
            norm_uri = f"file://{normalize_target_path(str(target))}"
            bin_rep, hits = inspect_binary_and_heuristics(
                raw,
                filename=target.name,
                target_uri=norm_uri,
                entropy_threshold=thr,
            )
            rep = Report(findings=hits).to_dict()
            bin_meta = bin_rep.to_dict()
            bin_meta["fuzzy_hash"] = compute_fuzzy_hash(raw)
            rep["binary_metadata"] = bin_meta
            return _ok_text(json.dumps(rep, indent=2))

        if name == "iocscan_decode_payload":
            feed = load_ioc_feed(str(args["ioc_feed_path"])) if args.get("ioc_feed_path") else None
            ruleset = _compile_mcp_ruleset(rules_path=str(args.get("rules_path") or "")) if args.get("rules_path") else None
            if args.get("content") is not None:
                raw_payload: bytes | str = str(args["content"])
                tgt = f"inline://{normalize_target_path(str(args.get('target') or 'inline.txt'))}"
            else:
                target = Path(str(args.get("path") or "").strip())
                if not target.is_file():
                    return _err_text(f"file not found: {target}")
                raw_payload = target.read_bytes()
                tgt = f"file://{normalize_target_path(str(target))}"
            stages, hits = evaluate_deobfuscated_stages(
                raw_payload,
                target_uri=tgt,
                ruleset=ruleset,
                ioc_feed=feed,
            )
            hits.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
            rep = Report(findings=hits).to_dict()
            rep["decoded_stages"] = [s.to_dict() for s in stages]
            return _ok_text(json.dumps(rep, indent=2))

        if name == "iocscan_inspect_document":
            target = Path(str(args.get("path") or "").strip())
            if not target.is_file():
                return _err_text(f"file not found: {target}")
            raw = target.read_bytes()
            norm_uri = f"file://{normalize_target_path(str(target))}"
            doc_rep, hits = inspect_document(raw, filename=target.name, target_uri=norm_uri)
            hits.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
            rep = Report(findings=hits).to_dict()
            rep["document_metadata"] = doc_rep.to_dict()
            return _ok_text(json.dumps(rep, indent=2))

        if name == "iocscan_diff_allowlist":
            target_s = str(args.get("path") or "").strip()
            allow_s = str(args.get("allowlist_path") or "").strip()
            if not target_s or not allow_s:
                return _err_text("iocscan_diff_allowlist requires path and allowlist_path")
            diff_rep, hits = diff_allowlist(
                target_s,
                allow_s,
                target_is_manifest=bool(args.get("target_is_manifest", False)),
            )
            hits.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
            rep = Report(findings=hits).to_dict()
            rep["allowlist_diff"] = diff_rep.to_dict()
            return _ok_text(json.dumps(rep, indent=2))

        if name == "iocscan_extract_iocs":
            feed = load_ioc_feed(str(args["ioc_feed_path"])) if args.get("ioc_feed_path") else None
            if args.get("content") is not None:
                raw_text = str(args["content"])
                tgt = f"inline://{normalize_target_path(str(args.get('target') or 'inline.txt'))}"
                obs = extract_observables(raw_text, is_binary=False)
                hits = evaluate_observables(raw_text, target_uri=tgt, is_binary=False, feed=feed)
            else:
                target = Path(str(args.get("path") or "").strip())
                if not target.is_file():
                    return _err_text(f"file not found: {target}")
                raw_bytes = target.read_bytes()
                is_bin = b"\x00" in raw_bytes[:512]
                tgt = f"file://{normalize_target_path(str(target))}"
                obs = extract_observables(raw_bytes, is_binary=is_bin)
                hits = evaluate_observables(raw_bytes, target_uri=tgt, is_binary=is_bin, feed=feed)
            rep = Report(findings=hits).to_dict()
            rep["observables"] = obs.to_dict()
            return _ok_text(json.dumps(rep, indent=2))

        if name == "iocscan_verify_yara":
            if args.get("rules_text") is not None:
                compiled = compile_rules_text(str(args["rules_text"]), origin="<inline>")
                return _ok_text(
                    json.dumps(
                        {
                            "valid": True,
                            "total_rules": compiled.total_rules,
                            "rules": [{"name": r.name, "tags": r.tags} for r in compiled.rules],
                        },
                        indent=2,
                    )
                )
            rules_path = str(args.get("rules_path") or "").strip()
            if not rules_path:
                return _err_text("iocscan_verify_yara requires rules_path or rules_text")
            return _ok_text(json.dumps(verify_rules_path(rules_path), indent=2))

        return _err_text(f"unknown tool: {name}")
    except (
        PolicyError,
        HashEngineError,
        IoCFeedError,
        YaraSyntaxError,
        YaraEngineError,
        ScanError,
        ValueError,
        OSError,
    ) as exc:
        return _err_text(str(exc))


def _compile_mcp_ruleset(rules_path: str = "", rules_text: str = "", rules_cache_path: str = "") -> CompiledRuleset:
    bi = get_builtin_ruleset()
    rules = list(bi.rules)
    srcs = list(bi.raw_sources)
    if rules_path:
        ext_rs = load_rules_path(rules_path, cache_path=Path(rules_cache_path) if rules_cache_path else None)
        rules.extend(ext_rs.rules)
        srcs.extend(ext_rs.raw_sources)
    if rules_text:
        inl_rs = compile_rules_text(rules_text, origin="<inline-rules>")
        rules.extend(inl_rs.rules)
        srcs.extend(inl_rs.raw_sources)
    return CompiledRuleset(rules=rules, raw_sources=srcs)


def _validate_mcp_provider(raw: Any) -> str:
    norm = str(raw or "custom").strip().lower() or "custom"
    if norm not in SUPPORTED_INTEL_PROVIDERS:
        raise ValueError(f"unsupported online_provider: {raw!r}")
    return norm


def _ok_text(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _err_text(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
