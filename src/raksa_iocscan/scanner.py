"""Parallel scan orchestrator combining hash, YARA, static binary, IoC, archive, and policy."""

from __future__ import annotations

import fnmatch
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .archive_scanner import ArchiveLimits, is_archive_filename, scan_archive_bytes
from .builtin_rules import get_builtin_ruleset
from .deobfuscator import evaluate_deobfuscated_stages
from .document_analyzer import inspect_document, is_document_filename
from .hash_engine import (
    AllowlistManifest,
    HashDatabase,
    OnlineIntelConfig,
    compute_bytes_hashes,
    compute_file_hashes,
    compute_fuzzy_hash,
    evaluate_file_hashes,
    evaluate_variant_hashes,
    load_allowlist,
    load_hash_database,
)
from .ioc_extractor import IoCFeed, evaluate_observables, load_ioc_feed
from .policy import (
    Policy,
    apply_baseline,
    apply_policy,
    discover_policy,
    evaluate_custom_rules,
    load_baseline,
)
from .schema import Finding, Report, normalize_target_path
from .static_analyzer import DEFAULT_ENTROPY_THRESHOLD, inspect_binary_and_heuristics
from .yara_engine import CompiledRuleset, evaluate_yara, load_rules_path

DEFAULT_IGNORE_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
})


class ScanError(ValueError):
    """Raised when scan target path or configuration inputs cannot be loaded."""


@dataclass(slots=True)
class ScanConfig:
    """Configuration driving unified or single-module artifact scans."""

    path: Path
    workers: int = 4
    rules_path: Path | None = None
    rules_cache_path: Path | None = None
    use_builtin_rules: bool = True
    yara_engine: str = "builtin"
    hash_db_path: Path | None = None
    allowlist_path: Path | None = None
    ioc_feed_path: Path | None = None
    online: bool = False
    intel_url: str | None = None
    online_provider: str = "custom"
    cache_dir: Path | None = None
    no_cache: bool = False
    policy_path: Path | None = None
    baseline_path: Path | None = None
    entropy_threshold: float | None = None
    max_file_size_mb: int | None = None
    scan_archives: bool = True
    modules: frozenset[str] = frozenset({"hash", "yara", "static", "ioc", "archive", "policy"})


@dataclass(slots=True)
class ScanStats:
    """Execution telemetry recorded during a scan run."""

    files_scanned: int = 0
    policy_suppressed: int = 0
    baseline_suppressed: int = 0
    skipped_oversize: int = 0
    errors: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _LoadedResources:
    policy: Policy
    ruleset: CompiledRuleset | None
    hash_db: HashDatabase | None
    allowlist: AllowlistManifest | None
    ioc_feed: IoCFeed | None
    online_intel: OnlineIntelConfig | None
    baseline_fps: set[str]
    entropy_threshold: float
    max_file_bytes: int


def scan_path(config: ScanConfig) -> tuple[Report, ScanStats]:
    """Scan a file or directory tree deterministically across configured modules."""
    target = Path(config.path)
    if not target.exists():
        raise ScanError(f"scan target not found: {target}")

    res = _load_resources(target, config)
    root_base = target if target.is_dir() else target.parent
    files = _collect_files(target, root_base, res.policy.exclude_globs)
    stats = ScanStats(files_scanned=len(files))

    workers = max(1, min(config.workers, 16))
    all_findings: list[Finding] = []
    if len(files) <= 1 or workers == 1:
        for file_path, rel_path in files:
            all_findings.extend(_scan_single_file(file_path, rel_path, config, res, stats))
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = pool.map(
                lambda item: _scan_single_file(item[0], item[1], config, res, stats),
                files,
            )
            for hits in results:
                all_findings.extend(hits)

    deduped: list[Finding] = []
    seen_ids: set[str] = set()
    for item in all_findings:
        if item.id not in seen_ids:
            seen_ids.add(item.id)
            deduped.append(item)

    kept, pol_sup = apply_policy(deduped, res.policy)
    stats.policy_suppressed = pol_sup

    kept, base_sup = apply_baseline(kept, res.baseline_fps)
    stats.baseline_suppressed = base_sup

    kept.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))
    return Report(findings=kept), stats


def _load_resources(target: Path, config: ScanConfig) -> _LoadedResources:
    policy = discover_policy(target, config.policy_path)

    rules: list = []
    raw_sources: list[str] = []
    if "yara" in config.modules and config.use_builtin_rules:
        bi = get_builtin_ruleset()
        rules.extend(bi.rules)
        raw_sources.extend(bi.raw_sources)
    if "yara" in config.modules and config.rules_path is not None:
        custom = load_rules_path(config.rules_path, cache_path=config.rules_cache_path)
        rules.extend(custom.rules)
        raw_sources.extend(custom.raw_sources)
    ruleset = CompiledRuleset(rules=rules, raw_sources=raw_sources) if rules else None

    hash_db = load_hash_database(config.hash_db_path) if config.hash_db_path else None
    allowlist = load_allowlist(config.allowlist_path) if config.allowlist_path else None
    ioc_feed = load_ioc_feed(config.ioc_feed_path) if config.ioc_feed_path else None

    online_intel: OnlineIntelConfig | None = None
    if config.online:
        online_intel = OnlineIntelConfig(
            intel_url=config.intel_url or "",
            provider=config.online_provider,
            cache_dir=config.cache_dir,
            no_cache=config.no_cache,
        )

    baseline_fps = load_baseline(config.baseline_path) if config.baseline_path else set()

    entropy_thr = (
        config.entropy_threshold
        if config.entropy_threshold is not None
        else (policy.entropy_threshold if policy.entropy_threshold is not None else DEFAULT_ENTROPY_THRESHOLD)
    )
    max_mb = config.max_file_size_mb if config.max_file_size_mb is not None else policy.max_file_size_mb
    max_bytes = max(1, max_mb) * 1024 * 1024

    return _LoadedResources(
        policy=policy,
        ruleset=ruleset,
        hash_db=hash_db,
        allowlist=allowlist,
        ioc_feed=ioc_feed,
        online_intel=online_intel,
        baseline_fps=baseline_fps,
        entropy_threshold=entropy_thr,
        max_file_bytes=max_bytes,
    )


def _collect_files(target: Path, root_base: Path, exclude_globs: list[str]) -> list[tuple[Path, str]]:
    if target.is_file():
        return [(target, normalize_target_path(target.name))]

    collected: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in DEFAULT_IGNORE_DIRS and not _matches_any(d, exclude_globs)
        )
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink():
                continue
            rel = normalize_target_path(str(full.relative_to(root_base)))
            if _matches_any(rel, exclude_globs) or _matches_any(fname, exclude_globs):
                continue
            collected.append((full, rel))
    return collected


def _matches_any(candidate: str, globs: list[str]) -> bool:
    return any(fnmatch.fnmatch(candidate, pat) for pat in globs)


def _scan_single_file(
    file_path: Path,
    rel_path: str,
    config: ScanConfig,
    res: _LoadedResources,
    stats: ScanStats,
) -> list[Finding]:
    target_uri = f"file://{normalize_target_path(str(file_path))}"
    findings: list[Finding] = []

    try:
        size = file_path.stat().st_size
    except OSError as exc:
        stats.errors.append(f"{rel_path}: {exc}")
        return findings

    if "hash" in config.modules and (res.hash_db or res.allowlist or res.online_intel):
        try:
            hashes = compute_file_hashes(file_path)
            findings.extend(
                evaluate_file_hashes(
                    hashes,
                    target_uri=target_uri,
                    rel_path=rel_path,
                    hash_db=res.hash_db,
                    allowlist=res.allowlist,
                    online_intel=res.online_intel,
                )
            )
        except OSError as exc:
            stats.errors.append(f"{rel_path}: hash error: {exc}")
            return findings

    needs_variant_hashes = bool(
        "hash" in config.modules
        and res.hash_db
        and (res.hash_db.imphashes or res.hash_db.fuzzy_hashes)
    )
    needs_content = needs_variant_hashes or bool(
        config.modules & {"yara", "static", "ioc", "archive", "policy"}
    )
    if not needs_content:
        return findings

    if size > res.max_file_bytes:
        stats.skipped_oversize += 1
        return findings

    try:
        data = file_path.read_bytes()
    except OSError as exc:
        stats.errors.append(f"{rel_path}: read error: {exc}")
        return findings

    if (
        "archive" in config.modules
        and config.scan_archives
        and (
            is_archive_filename(file_path.name)
            or data[:6] == b"7z\xbc\xaf\x27\x1c"
            or data[:6] == b"Rar!\x1a\x07"
        )
        and not is_document_filename(file_path.name)
    ):
        def _inspect_member(member_bytes: bytes, member_name: str, member_uri: str) -> list[Finding]:
            m_hits: list[Finding] = []
            if "hash" in config.modules and (res.hash_db or res.online_intel):
                m_hashes = compute_bytes_hashes(member_bytes)
                m_hits.extend(
                    evaluate_file_hashes(
                        m_hashes,
                        target_uri=member_uri,
                        rel_path=member_name,
                        hash_db=res.hash_db,
                        online_intel=res.online_intel,
                    )
                )
            m_hits.extend(_inspect_payload_bytes(member_bytes, member_name, member_name, member_uri, config, res))
            return m_hits

        findings.extend(
            scan_archive_bytes(
                data,
                archive_name=file_path.name,
                target_uri=target_uri,
                inspector=_inspect_member,
                limits=ArchiveLimits(),
            )
        )
        return findings

    findings.extend(_inspect_payload_bytes(data, file_path.name, rel_path, target_uri, config, res))
    return findings


def _inspect_payload_bytes(
    data: bytes,
    filename: str,
    rel_path: str,
    target_uri: str,
    config: ScanConfig,
    res: _LoadedResources,
) -> list[Finding]:
    findings: list[Finding] = []

    if "yara" in config.modules and res.ruleset is not None:
        findings.extend(
            evaluate_yara(
                res.ruleset,
                data,
                target_uri=target_uri,
                engine=config.yara_engine,
            )
        )

    is_binary = _looks_binary(data[:512])
    wants_variant_hash = bool(
        "hash" in config.modules
        and res.hash_db
        and (res.hash_db.imphashes or res.hash_db.fuzzy_hashes)
    )
    bin_rep = None
    if "static" in config.modules or (wants_variant_hash and res.hash_db and res.hash_db.imphashes):
        bin_rep, static_hits = inspect_binary_and_heuristics(
            data,
            filename=filename,
            target_uri=target_uri,
            entropy_threshold=res.entropy_threshold,
        )
        if "static" in config.modules:
            findings.extend(static_hits)

    if wants_variant_hash and res.hash_db is not None:
        imphash = bin_rep.imphash if (bin_rep is not None and res.hash_db.imphashes) else ""
        fuzzy = compute_fuzzy_hash(data) if res.hash_db.fuzzy_hashes else ""
        if imphash or fuzzy:
            findings.extend(
                evaluate_variant_hashes(
                    imphash=imphash,
                    fuzzy_hash=fuzzy,
                    target_uri=target_uri,
                    hash_db=res.hash_db,
                )
            )

    if "static" in config.modules and _is_document_candidate(data, filename):
        _, doc_hits = inspect_document(data, filename=filename, target_uri=target_uri)
        findings.extend(doc_hits)

    if "static" in config.modules and not is_binary:
        _, deobf_hits = evaluate_deobfuscated_stages(
            data,
            target_uri=target_uri,
            ruleset=res.ruleset if "yara" in config.modules else None,
            ioc_feed=res.ioc_feed if "ioc" in config.modules else None,
            yara_engine=config.yara_engine,
        )
        findings.extend(deobf_hits)

    if "ioc" in config.modules:
        findings.extend(
            evaluate_observables(
                data,
                target_uri=target_uri,
                is_binary=is_binary,
                feed=res.ioc_feed,
            )
        )

    if "policy" in config.modules and res.policy.custom_rules and not is_binary:
        text = data.decode("utf-8", errors="ignore")
        findings.extend(evaluate_custom_rules(rel_path, target_uri, text, res.policy.custom_rules))

    return findings


def _is_document_candidate(data: bytes, filename: str) -> bool:
    return (
        is_document_filename(filename)
        or data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        or data.lstrip()[:5] == b"%PDF-"
        or data[:4] == b"L\x00\x00\x00"
    )


def _looks_binary(head: bytes) -> bool:
    if not head:
        return False
    return b"\x00" in head
