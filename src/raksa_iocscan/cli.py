"""Command-line interface for raksa-iocscan (14 subcommands, Raksa Schema v1 exit codes)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence, TextIO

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
    generate_hash_manifest,
    load_allowlist,
    load_hash_database,
)
from .ioc_extractor import (
    IoCFeedError,
    evaluate_observables,
    extract_observables,
    load_ioc_feed,
)
from .mcp_server import serve_stdio
from .policy import PolicyError, write_baseline
from .report import format_report
from .scanner import ScanConfig, ScanError, scan_path
from .schema import (
    LAYER_NAME,
    SCHEMA_VERSION,
    TOOL_NAME,
    VERSION,
    Finding,
    Report,
    Severity,
    normalize_target_path,
    parse_severity,
    rule_catalog,
)
from .static_analyzer import DEFAULT_ENTROPY_THRESHOLD, inspect_binary_and_heuristics
from .watcher import WatchConfig, run_watch
from .yara_engine import (
    CompiledRuleset,
    YaraEngineError,
    YaraSyntaxError,
    load_rules_path,
    verify_rules_path,
)

EXIT_OK = 0
EXIT_ERR = 1
EXIT_BREACH = 2

_COMMON_FLAGS_WITH_VALUES = frozenset({
    "--path",
    "--text",
    "--sha256",
    "--workers",
    "--rules",
    "--rules-cache",
    "--yara-engine",
    "--hash-db",
    "--allowlist",
    "--ioc-feed",
    "--intel-url",
    "--online-provider",
    "--cache-dir",
    "--policy",
    "--baseline",
    "--write-baseline",
    "--entropy",
    "--max-file-mb",
    "--max-depth",
    "--interval",
    "--siem-out",
    "--webhook-url",
    "--metrics-addr",
    "--max-cycles",
    "--format",
    "--fail-on",
    "--output",
    "--module",
})


class _CliParserError(ValueError):
    """Internal exception converting argparse failures cleanly to exit code 1."""


class _StrictParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # noqa: D401
        raise _CliParserError(message)


def main(argv: Sequence[str] | None = None) -> int:
    """Console entry point for raksa-iocscan."""
    args = list(sys.argv[1:] if argv is None else argv)
    return run(args, stdout=sys.stdout, stderr=sys.stderr, stdin=sys.stdin)


def run(
    args: Sequence[str],
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
) -> int:
    """Execute CLI subcommands cleanly with deterministic 0/1/2 exit codes."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    inp = stdin if stdin is not None else sys.stdin

    if not args or args[0] in ("-h", "--help", "help"):
        out.write(_usage_text())
        return EXIT_OK

    subcmd = args[0]
    rest = list(args[1:])

    try:
        if subcmd == "version":
            return _cmd_version(rest, out)
        if subcmd == "rules":
            return _cmd_rules(rest, out)
        if subcmd == "mcp":
            if rest:
                raise _CliParserError("mcp accepts no positional arguments or flags")
            serve_stdio(inp, out)
            return EXIT_OK
        if subcmd == "verify-yara":
            return _cmd_verify_yara(rest, out)
        if subcmd == "hash-manifest":
            return _cmd_hash_manifest(rest, out)
        if subcmd == "diff-allowlist":
            return _cmd_diff_allowlist(rest, out)
        if subcmd == "scan":
            return _cmd_scan(rest, out, err, modules=frozenset({"hash", "yara", "static", "ioc", "archive", "policy"}))
        if subcmd == "scan-yara":
            return _cmd_scan(rest, out, err, modules=frozenset({"yara"}))
        if subcmd == "watch":
            return _cmd_watch(rest, out)
        if subcmd == "check-hash":
            return _cmd_check_hash(rest, out)
        if subcmd == "inspect-binary":
            return _cmd_inspect_binary(rest, out)
        if subcmd == "inspect-document":
            return _cmd_inspect_document(rest, out)
        if subcmd == "decode-payload":
            return _cmd_decode_payload(rest, out)
        if subcmd == "extract-iocs":
            return _cmd_extract_iocs(rest, out)
        raise _CliParserError(f"unknown subcommand: {subcmd!r}")
    except (_CliParserError, PolicyError, HashEngineError, IoCFeedError, YaraSyntaxError, YaraEngineError, ScanError, ValueError, OSError) as exc:
        err.write(f"{TOOL_NAME} error: {exc}\n")
        return EXIT_ERR


def _cmd_version(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} version", add_help=True)
    parser.add_argument("--json", action="store_true", help="emit JSON version payload")
    ns = _parse_known_strict(parser, args)
    if ns.json:
        out.write(
            json.dumps(
                {
                    "tool": TOOL_NAME,
                    "version": VERSION,
                    "schema_version": SCHEMA_VERSION,
                    "layer": LAYER_NAME,
                },
                indent=2,
            )
            + "\n"
        )
    else:
        out.write(f"{TOOL_NAME} v{VERSION} (schema {SCHEMA_VERSION}, layer {LAYER_NAME})\n")
    return EXIT_OK


def _cmd_rules(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} rules")
    parser.add_argument("--module", default="", help="filter module: hash, yara, static, ioc, archive, policy")
    parser.add_argument("--format", default="table", help="table or json")
    ns = _parse_known_strict(parser, args)
    rules = rule_catalog(ns.module)
    fmt = ns.format.strip().lower()
    if fmt == "json":
        out.write(
            json.dumps(
                {
                    "schema_version": SCHEMA_VERSION,
                    "tool": TOOL_NAME,
                    "total": len(rules),
                    "rules": [r.to_dict() for r in rules],
                },
                indent=2,
            )
            + "\n"
        )
        return EXIT_OK
    if fmt == "table":
        out.write(f"{'RULE':<9} {'SEVERITY':<9} {'MODULE':<9} {'D3FEND':<8} {'TITLE'}\n")
        out.write(f"{'-' * 9} {'-' * 9} {'-' * 9} {'-' * 8} {'-' * 36}\n")
        for r in rules:
            out.write(
                f"{r.rule_id:<9} {r.default_severity.value:<9} {r.module:<9} {r.mitre_d3fend:<8} {r.title}\n"
            )
        return EXIT_OK
    raise _CliParserError(f"unsupported format for rules: {ns.format!r}")


def _cmd_verify_yara(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} verify-yara")
    parser.add_argument("--rules", default="", help="YARA file or directory to validate")
    parser.add_argument("--rules-cache", default="", help="optional JSON rules cache file to populate/reuse")
    parser.add_argument("--format", default="table", help="table or json")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--rules")
    target = ns.rules or pos
    if not target:
        raise _CliParserError("verify-yara requires --rules <path> or positional path")
    summary = verify_rules_path(target, cache_path=Path(ns.rules_cache) if ns.rules_cache else None)
    if ns.format.strip().lower() == "json":
        out.write(json.dumps(summary, indent=2) + "\n")
    else:
        out.write(f"Valid YARA ruleset ({summary['total_rules']} rule(s)) in {target}\n")
    return EXIT_OK


def _cmd_hash_manifest(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} hash-manifest")
    parser.add_argument("--path", default=".", help="target directory or file")
    parser.add_argument("--output", default="", help="write manifest JSON to file")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    target = pos or ns.path
    out_path = Path(ns.output) if ns.output else None
    manifest = generate_hash_manifest(target, output_path=out_path)
    if out_path is not None:
        out.write(f"Wrote allowlist manifest ({manifest['count']} files) to {out_path}\n")
    else:
        out.write(json.dumps(manifest, indent=2) + "\n")
    return EXIT_OK


def _register_common_scan_args(parser: _StrictParser) -> None:
    parser.add_argument("--path", default=".", help="target file or directory")
    parser.add_argument("--workers", type=int, default=4, help="parallel file workers (1-16)")
    parser.add_argument("--rules", default="", help="custom .yar/.yara file or directory")
    parser.add_argument("--rules-cache", default="", help="JSON rules cache file for custom YARA rules")
    parser.add_argument("--no-builtin-rules", action="store_true", help="disable built-in YARA rules")
    parser.add_argument("--yara-engine", default="builtin", help="builtin or yara-x")
    parser.add_argument("--hash-db", default="", help="local blocklist/watchlist hash DB (JSON/CSV/TXT)")
    parser.add_argument("--allowlist", default="", help="SHA-256 allowlist manifest JSON")
    parser.add_argument("--ioc-feed", default="", help="IoC threat feed (STIX 2.1/JSON/CSV/TXT)")
    parser.add_argument("--online", action="store_true", help="enable optional online hash feed queries")
    parser.add_argument("--intel-url", default="", help="HTTPS/localhost endpoint for --online hash lookups")
    parser.add_argument(
        "--online-provider",
        default="custom",
        help="custom, malwarebazaar, threatfox, circl-nsrl, or virustotal",
    )
    parser.add_argument("--cache-dir", default="", help="disk cache directory for online intel")
    parser.add_argument("--no-cache", action="store_true", help="bypass online intel disk cache")
    parser.add_argument("--policy", default="", help="path to .iocscan.yml policy file")
    parser.add_argument("--baseline", default="", help="path to baseline JSON file")
    parser.add_argument("--entropy", type=float, default=None, help="override file Shannon entropy threshold")
    parser.add_argument("--max-file-mb", type=int, default=None, help="max file size in MiB for content inspection")
    parser.add_argument("--no-archives", action="store_true", help="skip in-memory archive inspection")


def _scan_config_from_ns(ns: argparse.Namespace, target: Path, *, modules: frozenset[str]) -> ScanConfig:
    provider = _validate_provider(ns.online_provider)
    return ScanConfig(
        path=target,
        workers=ns.workers,
        rules_path=Path(ns.rules) if ns.rules else None,
        rules_cache_path=Path(ns.rules_cache) if ns.rules_cache else None,
        use_builtin_rules=not ns.no_builtin_rules,
        yara_engine=ns.yara_engine,
        hash_db_path=Path(ns.hash_db) if ns.hash_db else None,
        allowlist_path=Path(ns.allowlist) if ns.allowlist else None,
        ioc_feed_path=Path(ns.ioc_feed) if ns.ioc_feed else None,
        online=ns.online,
        intel_url=ns.intel_url or None,
        online_provider=provider,
        cache_dir=Path(ns.cache_dir) if ns.cache_dir else None,
        no_cache=ns.no_cache,
        policy_path=Path(ns.policy) if ns.policy else None,
        baseline_path=Path(ns.baseline) if ns.baseline else None,
        entropy_threshold=ns.entropy,
        max_file_size_mb=ns.max_file_mb,
        scan_archives=not ns.no_archives,
        modules=modules,
    )


def _cmd_scan(args: list[str], out: TextIO, _err: TextIO, *, modules: frozenset[str]) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} scan")
    _register_common_scan_args(parser)
    parser.add_argument("--write-baseline", default="", help="write deterministic baseline JSON and suppress")
    parser.add_argument("--format", default="table", help="table, json, sarif, markdown, or ndjson")
    parser.add_argument("--fail-on", default="high", help="critical, high, medium, low, info, or none")
    parser.add_argument("--output", default="", help="write rendered report to file")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    target = Path(pos or ns.path)

    fail_thr = _parse_fail_on(ns.fail_on)
    cfg = _scan_config_from_ns(ns, target, modules=modules)
    report, _ = scan_path(cfg)
    if ns.write_baseline:
        write_baseline(ns.write_baseline, report.findings)

    rendered = format_report(report, ns.format)
    _emit_output(rendered, ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_diff_allowlist(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} diff-allowlist")
    parser.add_argument("--path", default="", help="target directory, file, or newer allowlist JSON")
    parser.add_argument("--allowlist", default="", help="baseline SHA-256 allowlist manifest JSON")
    parser.add_argument("--target-is-manifest", action="store_true", help="treat --path explicitly as manifest JSON")
    parser.add_argument("--format", default="table", help="table, json, sarif, markdown, or ndjson")
    parser.add_argument("--fail-on", default="high", help="critical, high, medium, low, info, or none")
    parser.add_argument("--output", default="", help="write output to file")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    raw_target = pos or ns.path
    if not raw_target or not ns.allowlist:
        raise _CliParserError("diff-allowlist requires --path <target> and --allowlist <manifest>")

    fail_thr = _parse_fail_on(ns.fail_on)
    diff_rep, findings = diff_allowlist(
        raw_target,
        ns.allowlist,
        target_is_manifest=ns.target_is_manifest,
    )
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
    report = Report(findings=findings)
    fmt = ns.format.strip().lower()
    if fmt == "table":
        summary_line = (
            f"[diff] added={len(diff_rep.added)} removed={len(diff_rep.removed)} "
            f"modified={len(diff_rep.modified)} unchanged={diff_rep.unchanged_count}\n"
        )
        rendered = summary_line + format_report(report, "table")
    elif fmt == "json":
        payload = report.to_dict()
        payload["allowlist_diff"] = diff_rep.to_dict()
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        rendered = format_report(report, fmt)
    _emit_output(rendered, ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_watch(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} watch")
    _register_common_scan_args(parser)
    parser.add_argument("--interval", type=float, default=2.0, help="polling interval in seconds")
    parser.add_argument("--siem-out", default="", help="append Schema v1 NDJSON alerts to file")
    parser.add_argument("--webhook-url", default="", help="HTTPS webhook URL for deduplicated alert batches")
    parser.add_argument("--metrics-addr", default="", help="host:port to serve Prometheus /metrics and /healthz")
    parser.add_argument("--once", action="store_true", help="run exactly one watch cycle and exit")
    parser.add_argument("--max-cycles", type=int, default=None, help="stop cleanly after N polling cycles")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    target = Path(pos or ns.path)

    if ns.interval <= 0:
        raise _CliParserError("--interval must be greater than 0")
    max_cycles = 1 if ns.once else ns.max_cycles
    if max_cycles is not None and max_cycles < 1:
        raise _CliParserError("--max-cycles must be >= 1")

    cfg = _scan_config_from_ns(
        ns,
        target,
        modules=frozenset({"hash", "yara", "static", "ioc", "archive", "policy"}),
    )
    run_watch(
        WatchConfig(
            scan_config=cfg,
            interval_seconds=ns.interval,
            siem_out=Path(ns.siem_out) if ns.siem_out else None,
            webhook_url=ns.webhook_url or None,
            metrics_addr=ns.metrics_addr or None,
            max_cycles=max_cycles,
        ),
        stdout=out,
    )
    return EXIT_OK


def _cmd_check_hash(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} check-hash")
    parser.add_argument("--path", default="", help="file or directory to hash and verify")
    parser.add_argument("--sha256", default="", help="direct SHA-256 hex digest to look up")
    parser.add_argument("--hash-db", default="", help="local hash DB file")
    parser.add_argument("--allowlist", default="", help="allowlist manifest JSON file")
    parser.add_argument("--online", action="store_true", help="enable online hash intel lookup")
    parser.add_argument("--intel-url", default="", help="HTTPS/localhost endpoint for online lookups")
    parser.add_argument(
        "--online-provider",
        default="custom",
        help="custom, malwarebazaar, threatfox, circl-nsrl, or virustotal",
    )
    parser.add_argument("--cache-dir", default="", help="cache directory")
    parser.add_argument("--no-cache", action="store_true", help="bypass cache")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--policy", default="")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--format", default="table")
    parser.add_argument("--fail-on", default="high")
    parser.add_argument("--output", default="")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")

    provider = _validate_provider(ns.online_provider)
    fail_thr = _parse_fail_on(ns.fail_on)
    if ns.sha256:
        digest = ns.sha256.strip().lower()
        if detect_hash_algo(digest) != "sha256":
            raise _CliParserError(f"invalid SHA-256 digest: {ns.sha256!r}")
        db = load_hash_database(ns.hash_db) if ns.hash_db else None
        allow = load_allowlist(ns.allowlist) if ns.allowlist else None
        online_cfg = (
            OnlineIntelConfig(
                intel_url=ns.intel_url,
                provider=provider,
                cache_dir=Path(ns.cache_dir) if ns.cache_dir else None,
                no_cache=ns.no_cache,
            )
            if ns.online
            else None
        )
        fh = FileHashes(sha256=digest, sha1="", md5="", size=0)
        findings = evaluate_file_hashes(
            fh,
            target_uri=f"hash://sha256/{digest}",
            hash_db=db,
            allowlist=allow,
            online_intel=online_cfg,
        )
        report = Report(findings=findings)
        _emit_output(format_report(report, ns.format), ns.output, out)
        return _gate_exit_code(report.findings, fail_thr)

    target = pos or ns.path
    if not target:
        raise _CliParserError("check-hash requires --path <target> or --sha256 <digest>")
    cfg = ScanConfig(
        path=Path(target),
        workers=ns.workers,
        hash_db_path=Path(ns.hash_db) if ns.hash_db else None,
        allowlist_path=Path(ns.allowlist) if ns.allowlist else None,
        online=ns.online,
        intel_url=ns.intel_url or None,
        online_provider=provider,
        cache_dir=Path(ns.cache_dir) if ns.cache_dir else None,
        no_cache=ns.no_cache,
        policy_path=Path(ns.policy) if ns.policy else None,
        baseline_path=Path(ns.baseline) if ns.baseline else None,
        modules=frozenset({"hash"}),
    )
    report, _ = scan_path(cfg)
    _emit_output(format_report(report, ns.format), ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_inspect_binary(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} inspect-binary")
    parser.add_argument("--path", default="", help="file or directory to inspect")
    parser.add_argument("--entropy", type=float, default=None, help="override entropy threshold")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--policy", default="")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--format", default="table")
    parser.add_argument("--fail-on", default="high")
    parser.add_argument("--output", default="")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    target = Path(pos or ns.path)
    if not ns.path and not pos:
        raise _CliParserError("inspect-binary requires --path <file_or_dir>")

    fail_thr = _parse_fail_on(ns.fail_on)
    if target.is_file() and ns.format.strip().lower() == "table":
        data = target.read_bytes()
        norm_uri = f"file://{normalize_target_path(str(target))}"
        meta, findings = inspect_binary_and_heuristics(
            data,
            filename=target.name,
            target_uri=norm_uri,
            entropy_threshold=ns.entropy if ns.entropy is not None else DEFAULT_ENTROPY_THRESHOLD,
        )
        fuzzy = compute_fuzzy_hash(data)
        report = Report(findings=findings)
        is_signed = bool(meta.hardening.get("authenticode_valid_structure") or meta.hardening.get("code_signed"))
        slice_part = f" slices={len(meta.fat_slices)}" if meta.fat_slices else ""
        summary_line = (
            f"[binary] type={meta.file_type} size={meta.size} entropy={meta.entropy:.4f} "
            f"sections={len(meta.sections)} imports={len(meta.imports)} overlay={meta.overlay_size} "
            f"signed={'yes' if is_signed else 'no'}{slice_part} "
            f"imphash={meta.imphash or 'none'} fuzzy={fuzzy or 'none'}\n"
        )
        rendered = summary_line + format_report(report, "table")
        _emit_output(rendered, ns.output, out)
        return _gate_exit_code(report.findings, fail_thr)

    cfg = ScanConfig(
        path=target,
        workers=ns.workers,
        entropy_threshold=ns.entropy,
        policy_path=Path(ns.policy) if ns.policy else None,
        baseline_path=Path(ns.baseline) if ns.baseline else None,
        modules=frozenset({"static"}),
    )
    report, _ = scan_path(cfg)
    _emit_output(format_report(report, ns.format), ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_inspect_document(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} inspect-document")
    parser.add_argument("--path", default="", help="OOXML, PDF, LNK, HTA, or SVG file to inspect")
    parser.add_argument("--format", default="table", help="table, json, sarif, markdown, or ndjson")
    parser.add_argument("--fail-on", default="high")
    parser.add_argument("--output", default="")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    raw_target = pos or ns.path
    if not raw_target:
        raise _CliParserError("inspect-document requires --path <file>")
    target = Path(raw_target)
    if not target.is_file():
        raise ScanError(f"file not found: {target}")

    fail_thr = _parse_fail_on(ns.fail_on)
    data = target.read_bytes()
    norm_uri = f"file://{normalize_target_path(str(target))}"
    doc_rep, findings = inspect_document(data, filename=target.name, target_uri=norm_uri)
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
    report = Report(findings=findings)
    fmt = ns.format.strip().lower()
    if fmt == "table":
        summary_line = (
            f"[document] type={doc_rep.doc_type} indicators={len(doc_rep.indicators)} "
            f"external_links={len(doc_rep.external_links)}\n"
        )
        rendered = summary_line + format_report(report, "table")
    elif fmt == "json":
        payload = report.to_dict()
        payload["document_metadata"] = doc_rep.to_dict()
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        rendered = format_report(report, fmt)
    _emit_output(rendered, ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_decode_payload(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} decode-payload")
    parser.add_argument("--path", default="", help="file containing obfuscated payload")
    parser.add_argument("--text", default="", help="inline payload text to decode")
    parser.add_argument("--rules", default="", help="optional custom .yar/.yara file or directory")
    parser.add_argument("--ioc-feed", default="", help="optional IoC feed for decoded stage checks")
    parser.add_argument("--max-depth", type=int, default=3, help="recursive decoding depth limit (1-5)")
    parser.add_argument("--format", default="table", help="table, json, sarif, markdown, or ndjson")
    parser.add_argument("--fail-on", default="high")
    parser.add_argument("--output", default="")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")

    if ns.max_depth < 1 or ns.max_depth > 5:
        raise _CliParserError("--max-depth must be between 1 and 5")

    fail_thr = _parse_fail_on(ns.fail_on)
    if ns.text:
        raw_data: bytes | str = ns.text
        target_uri = "inline://payload"
    else:
        raw_target = pos or ns.path
        if not raw_target:
            raise _CliParserError("decode-payload requires --path <file> or --text <payload>")
        target = Path(raw_target)
        if not target.is_file():
            raise ScanError(f"file not found: {target}")
        raw_data = target.read_bytes()
        target_uri = f"file://{normalize_target_path(str(target))}"

    ruleset = _load_combined_ruleset(ns.rules) if ns.rules else None
    feed = load_ioc_feed(ns.ioc_feed) if ns.ioc_feed else None
    stages, findings = evaluate_deobfuscated_stages(
        raw_data,
        target_uri=target_uri,
        ruleset=ruleset,
        ioc_feed=feed,
        max_depth=ns.max_depth,
    )
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
    report = Report(findings=findings)
    fmt = ns.format.strip().lower()
    if fmt == "table":
        lines = [f"[deobf] stages={len(stages)} target={target_uri}"]
        for st in stages:
            lines.append(f"  - depth={st.depth} tech={st.technique} size={len(st.decoded_bytes)} preview={st.text_preview}")
        rendered = "\n".join(lines) + "\n" + format_report(report, "table")
    elif fmt == "json":
        payload = report.to_dict()
        payload["decoded_stages"] = [s.to_dict() for s in stages]
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        rendered = format_report(report, fmt)
    _emit_output(rendered, ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _cmd_extract_iocs(args: list[str], out: TextIO) -> int:
    parser = _StrictParser(prog=f"{TOOL_NAME} extract-iocs")
    parser.add_argument("--path", default="", help="file or directory to extract indicators from")
    parser.add_argument("--ioc-feed", default="", help="optional threat feed (STIX 2.1/JSON/CSV/TXT)")
    parser.add_argument("--observables", action="store_true", help="output raw extracted observables JSON")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--policy", default="")
    parser.add_argument("--baseline", default="")
    parser.add_argument("--format", default="table")
    parser.add_argument("--fail-on", default="high")
    parser.add_argument("--output", default="")
    ns, pos = _parse_with_optional_path(parser, args, target_flag="--path")
    target = Path(pos or ns.path)
    if not ns.path and not pos:
        raise _CliParserError("extract-iocs requires --path <file_or_dir>")

    fail_thr = _parse_fail_on(ns.fail_on)
    if ns.observables:
        if not target.exists():
            raise ScanError(f"path not found: {target}")
        if target.is_file():
            raw = target.read_bytes()
            obs = extract_observables(raw, is_binary=(b"\x00" in raw[:512]))
            payload = {"target": normalize_target_path(str(target)), **obs.to_dict()}
        else:
            all_ips: set[str] = set()
            all_doms: set[str] = set()
            all_urls: set[str] = set()
            all_hashes: set[str] = set()
            for p in sorted(target.rglob("*")):
                if p.is_file():
                    raw = p.read_bytes()
                    obs = extract_observables(raw, is_binary=(b"\x00" in raw[:512]))
                    all_ips.update(obs.ips)
                    all_doms.update(obs.domains)
                    all_urls.update(obs.urls)
                    all_hashes.update(obs.hashes)
            payload = {
                "target": normalize_target_path(str(target)),
                "ips": sorted(all_ips),
                "domains": sorted(all_doms),
                "urls": sorted(all_urls),
                "hashes": sorted(all_hashes),
            }
        _emit_output(json.dumps(payload, indent=2) + "\n", ns.output, out)
        return EXIT_OK

    cfg = ScanConfig(
        path=target,
        workers=ns.workers,
        ioc_feed_path=Path(ns.ioc_feed) if ns.ioc_feed else None,
        policy_path=Path(ns.policy) if ns.policy else None,
        baseline_path=Path(ns.baseline) if ns.baseline else None,
        modules=frozenset({"ioc"}),
    )
    report, _ = scan_path(cfg)
    _emit_output(format_report(report, ns.format), ns.output, out)
    return _gate_exit_code(report.findings, fail_thr)


def _reorder_args_with_positional_path(args: list[str]) -> tuple[list[str], str]:
    """Separate optional first positional target path cleanly so flags work before or after it."""
    reordered: list[str] = []
    pos_args: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--":
            pos_args.extend(args[idx + 1 :])
            break
        if tok.startswith("-"):
            reordered.append(tok)
            if "=" not in tok and tok in _COMMON_FLAGS_WITH_VALUES and idx + 1 < len(args):
                idx += 1
                reordered.append(args[idx])
        else:
            pos_args.append(tok)
        idx += 1
    if len(pos_args) > 1:
        raise _CliParserError(f"unexpected extra positional arguments: {pos_args[1:]!r}")
    return reordered, (pos_args[0] if pos_args else "")


def _parse_known_strict(parser: _StrictParser, args: list[str]) -> argparse.Namespace:
    ns, unknown = parser.parse_known_args(args)
    if unknown:
        raise _CliParserError(f"unrecognized arguments: {' '.join(unknown)}")
    return ns


def _parse_with_optional_path(
    parser: _StrictParser,
    args: list[str],
    *,
    target_flag: str,
) -> tuple[argparse.Namespace, str]:
    reordered, pos = _reorder_args_with_positional_path(args)
    ns = _parse_known_strict(parser, reordered)
    if pos and getattr(ns, target_flag.lstrip("-").replace("-", "_"), "") not in ("", "."):
        raise _CliParserError(f"cannot specify both positional target and {target_flag}")
    return ns, pos


def _parse_fail_on(raw: str) -> Severity | None:
    norm = raw.strip().lower()
    if norm in ("none", "off", "never"):
        return None
    return parse_severity(norm)


def _gate_exit_code(findings: list[Finding], threshold: Severity | None) -> int:
    if threshold is None:
        return EXIT_OK
    for f in findings:
        if f.severity.meets_threshold(threshold):
            return EXIT_BREACH
    return EXIT_OK


def _emit_output(text: str, output_file: str, stdout: TextIO) -> None:
    if output_file:
        out_p = Path(output_file)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(text, encoding="utf-8")
    else:
        stdout.write(text)


def _load_combined_ruleset(rules_path: str) -> CompiledRuleset:
    bi = get_builtin_ruleset()
    custom = load_rules_path(rules_path)
    return CompiledRuleset(
        rules=[*bi.rules, *custom.rules],
        raw_sources=[*bi.raw_sources, *custom.raw_sources],
    )


def _validate_provider(raw: str) -> str:
    norm = raw.strip().lower() or "custom"
    if norm not in SUPPORTED_INTEL_PROVIDERS:
        raise _CliParserError(
            f"unsupported --online-provider: {raw!r} "
            f"(expected {', '.join(SUPPORTED_INTEL_PROVIDERS)})"
        )
    return norm


def _usage_text() -> str:
    return (
        f"{TOOL_NAME} v{VERSION} - Defensive Malware Defense & IoC Scanner (Layer 5)\n\n"
        "Usage:\n"
        f"  {TOOL_NAME} <subcommand> [flags]\n\n"
        "Subcommands:\n"
        "  scan              Run unified hash, Imphash/fuzzy, YARA, static, doc, deobf, IoC, archive, policy\n"
        "  scan-yara         Scan paths using built-in and/or custom YARA rules (with optional --rules-cache)\n"
        "  watch             Continuously monitor paths and stream SIEM NDJSON, webhooks, and /metrics\n"
        "  check-hash        Verify file/dir or SHA-256 against local DB, allowlist, or online providers\n"
        "  diff-allowlist    Compare directory or newer manifest against a SHA-256 allowlist baseline\n"
        "  inspect-binary    Inspect PE/ELF/Mach-O/Fat headers, Authenticode, Imphash, fuzzy, entropy\n"
        "  inspect-document  Inspect OOXML/OLE2 macros/templates/DDE, PDF objects, LNK, HTA, and SVG\n"
        "  decode-payload    Statically decode Base64/UTF-16LE/zlib/hex payload stages and scan them\n"
        "  extract-iocs      Extract IPs/domains/URLs/hashes or match STIX/JSON/CSV IoC feeds\n"
        "  hash-manifest     Generate deterministic SHA-256 allowlist manifest JSON\n"
        "  verify-yara       Validate .yar/.yara syntax cleanly (exit 0 valid, 1 error)\n"
        "  rules             List all 27 built-in IOC-* rules with MITRE D3FEND mappings\n"
        "  mcp               Launch stdio JSON-RPC 2.0 MCP server (10 tools)\n"
        "  version           Print tool version, schema version, and Raksa layer\n"
    )
