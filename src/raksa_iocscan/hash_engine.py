"""Streaming SHA-256/SHA-1/MD5 hashing, offline DBs, allowlists, and cached online intel."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schema import Finding, Severity, normalize_target_path, parse_severity

DEFAULT_CHUNK_SIZE = 65536
DEFAULT_CACHE_TTL_SECONDS = 6 * 3600


class HashEngineError(ValueError):
    """Raised when hash database, allowlist manifest, or online query config is invalid."""


@dataclass(slots=True)
class FileHashes:
    """Cryptographic digests computed in a single streaming pass."""

    sha256: str
    sha1: str
    md5: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "sha1": self.sha1,
            "md5": self.md5,
            "size": self.size,
        }


@dataclass(slots=True)
class HashEntry:
    """Reputation record loaded from a local hash database."""

    digest: str
    algo: str
    list_kind: str  # "blocklist" or "watchlist"
    label: str = "Known indicator"
    severity: Severity = Severity.CRITICAL
    source: str = "local-db"


@dataclass(slots=True)
class HashDatabase:
    """Indexed hash reputation database supporting SHA-256, SHA-1, and MD5."""

    entries: dict[str, HashEntry] = field(default_factory=dict)

    def lookup(self, hashes: FileHashes) -> HashEntry | None:
        for digest in (hashes.sha256, hashes.sha1, hashes.md5):
            hit = self.entries.get(digest.lower())
            if hit is not None:
                return hit
        return None


@dataclass(slots=True)
class AllowlistManifest:
    """SHA-256 allowlist baseline for known-good files."""

    entries: dict[str, str] = field(default_factory=dict)  # rel_path -> sha256
    valid_digests: set[str] = field(default_factory=set)

    def is_allowed(self, rel_path: str, sha256_hex: str) -> bool:
        norm = normalize_target_path(rel_path).lstrip("./")
        digest = sha256_hex.lower()
        if norm in self.entries:
            return self.entries[norm] == digest
        return digest in self.valid_digests


@dataclass(slots=True)
class OnlineIntelConfig:
    """Configuration for optional HTTPS/localhost hash lookup with TTL disk caching."""

    intel_url: str
    cache_dir: Path | None = None
    timeout: float = 4.0
    no_cache: bool = False


def compute_file_hashes(path: Path | str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> FileHashes:
    """Compute SHA-256, SHA-1, and MD5 digests via single-pass buffered streaming."""
    h256 = hashlib.sha256()
    h1 = hashlib.sha1()
    h5 = hashlib.md5()
    total = 0
    with Path(path).open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            h256.update(chunk)
            h1.update(chunk)
            h5.update(chunk)
    return FileHashes(
        sha256=h256.hexdigest(),
        sha1=h1.hexdigest(),
        md5=h5.hexdigest(),
        size=total,
    )


def compute_bytes_hashes(data: bytes) -> FileHashes:
    """Compute SHA-256, SHA-1, and MD5 digests for an in-memory buffer."""
    return FileHashes(
        sha256=hashlib.sha256(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        md5=hashlib.md5(data).hexdigest(),
        size=len(data),
    )


def detect_hash_algo(digest: str) -> str | None:
    """Infer digest algorithm from hex length."""
    cleaned = digest.strip().lower()
    if not cleaned or any(ch not in "0123456789abcdef" for ch in cleaned):
        return None
    if len(cleaned) == 64:
        return "sha256"
    if len(cleaned) == 40:
        return "sha1"
    if len(cleaned) == 32:
        return "md5"
    return None


def load_hash_database(path: Path | str) -> HashDatabase:
    """Load blocklist/watchlist hashes from JSON, CSV, or line-delimited text."""
    db_path = Path(path)
    try:
        raw = db_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise HashEngineError(f"read hash DB {db_path}: {exc}") from exc

    db = HashDatabase()
    stripped = raw.lstrip()
    if not stripped:
        return db

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise HashEngineError(f"parse JSON hash DB {db_path}: {exc}") from exc
        _ingest_json_hash_payload(db, payload, origin=str(db_path))
        return db

    if db_path.suffix.lower() == ".csv":
        reader = csv.reader(io.StringIO(raw))
        for row in reader:
            if not row:
                continue
            first = row[0].strip()
            if not first or first.startswith("#") or first.lower() == "hash":
                continue
            algo = detect_hash_algo(first)
            if not algo:
                continue
            label = row[1].strip() if len(row) > 1 and row[1].strip() else "Known malicious sample"
            sev_raw = row[2].strip() if len(row) > 2 and row[2].strip() else "critical"
            list_kind = "watchlist" if len(row) > 3 and row[3].strip().lower() == "watchlist" else "blocklist"
            sev = _safe_severity(sev_raw, default=Severity.CRITICAL if list_kind == "blocklist" else Severity.HIGH)
            db.entries[first.lower()] = HashEntry(
                digest=first.lower(),
                algo=algo,
                list_kind=list_kind,
                label=label,
                severity=sev,
                source=db_path.name,
            )
        return db

    # Plain-text: "<hash>" or "<hash> <label>" or "<hash>,<label>"
    for line in raw.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        parts = cleaned.replace(",", " ").split(None, 1)
        algo = detect_hash_algo(parts[0])
        if not algo:
            continue
        digest = parts[0].lower()
        label = parts[1].strip() if len(parts) > 1 else "Known blocklisted hash"
        db.entries[digest] = HashEntry(
            digest=digest,
            algo=algo,
            list_kind="blocklist",
            label=label,
            severity=Severity.CRITICAL,
            source=db_path.name,
        )
    return db


def _ingest_json_hash_payload(db: HashDatabase, payload: Any, origin: str) -> None:
    if isinstance(payload, list):
        _ingest_hash_list(db, payload, list_kind="blocklist", default_sev=Severity.CRITICAL, origin=origin)
        return
    if not isinstance(payload, dict):
        raise HashEngineError(f"hash DB {origin}: expected JSON object or list")

    for key, kind, sev in (
        ("blocklist", "blocklist", Severity.CRITICAL),
        ("hashes", "blocklist", Severity.CRITICAL),
        ("watchlist", "watchlist", Severity.HIGH),
    ):
        items = payload.get(key)
        if items is not None:
            if not isinstance(items, list):
                raise HashEngineError(f"hash DB {origin}: '{key}' must be a JSON array")
            _ingest_hash_list(db, items, list_kind=kind, default_sev=sev, origin=origin)


def _ingest_hash_list(
    db: HashDatabase,
    items: list[Any],
    *,
    list_kind: str,
    default_sev: Severity,
    origin: str,
) -> None:
    for item in items:
        if isinstance(item, str):
            algo = detect_hash_algo(item)
            if not algo:
                continue
            d = item.strip().lower()
            db.entries[d] = HashEntry(
                digest=d,
                algo=algo,
                list_kind=list_kind,
                label="Known malicious hash" if list_kind == "blocklist" else "Threat watchlist hash",
                severity=default_sev,
                source=Path(origin).name,
            )
        elif isinstance(item, dict):
            raw_hash = str(
                item.get("sha256")
                or item.get("hash")
                or item.get("digest")
                or item.get("sha1")
                or item.get("md5")
                or ""
            ).strip()
            algo = detect_hash_algo(raw_hash)
            if not algo:
                continue
            d = raw_hash.lower()
            item_kind = str(item.get("kind") or list_kind).strip().lower()
            if item_kind not in ("blocklist", "watchlist"):
                item_kind = list_kind
            sev = _safe_severity(str(item.get("severity") or ""), default=default_sev)
            label = str(item.get("label") or item.get("family") or item.get("malware") or "Malicious indicator").strip()
            source = str(item.get("source") or Path(origin).name).strip()
            db.entries[d] = HashEntry(
                digest=d,
                algo=algo,
                list_kind=item_kind,
                label=label,
                severity=sev,
                source=source,
            )


def generate_hash_manifest(root: Path | str, output_path: Path | str | None = None) -> dict[str, Any]:
    """Generate a deterministic SHA-256 allowlist manifest for a directory or file."""
    target = Path(root)
    if not target.exists():
        raise HashEngineError(f"path not found: {target}")

    files_map: dict[str, str] = {}
    if target.is_file():
        hashes = compute_file_hashes(target)
        files_map[normalize_target_path(target.name)] = hashes.sha256
    else:
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if d not in (".git", "__pycache__", ".venv", ".pytest_cache", "node_modules")
            )
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                rel = normalize_target_path(str(full.relative_to(target)))
                hashes = compute_file_hashes(full)
                files_map[rel] = hashes.sha256

    manifest = {
        "schema_version": "1.0",
        "tool": "raksa-iocscan",
        "algorithm": "sha256",
        "count": len(files_map),
        "files": dict(sorted(files_map.items())),
    }
    if output_path is not None:
        Path(output_path).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_allowlist(path: Path | str) -> AllowlistManifest:
    """Load a SHA-256 allowlist manifest created by hash-manifest."""
    al_path = Path(path)
    try:
        payload = json.loads(al_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HashEngineError(f"read allowlist {al_path}: {exc}") from exc

    entries: dict[str, str] = {}
    digests: set[str] = set()
    if isinstance(payload, dict) and isinstance(payload.get("files"), dict):
        for rel, digest in payload["files"].items():
            norm_rel = normalize_target_path(str(rel)).lstrip("./")
            d = str(digest).strip().lower()
            if detect_hash_algo(d):
                entries[norm_rel] = d
                digests.add(d)
    elif isinstance(payload, list):
        for digest in payload:
            d = str(digest).strip().lower()
            if detect_hash_algo(d):
                digests.add(d)
    else:
        raise HashEngineError(f"invalid allowlist manifest structure in {al_path}")

    return AllowlistManifest(entries=entries, valid_digests=digests)


def validate_intel_url(url: str) -> str:
    """Validate optional online hash feed URL (HTTPS required, or localhost HTTP for tests)."""
    parsed = urllib.parse.urlparse(url.strip())
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return url.strip()
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return url.strip()
    raise HashEngineError(
        f"unsafe online hash lookup URL {url!r}: HTTPS required (localhost HTTP permitted only for testing)"
    )


def default_cache_dir() -> Path:
    """Return per-user cache directory for optional online hash lookups."""
    base = Path.home() / ".cache" / "raksa-iocscan"
    base.mkdir(parents=True, exist_ok=True)
    return base


def query_online_hash_feed(sha256_hex: str, config: OnlineIntelConfig) -> HashEntry | None:
    """Query a user-configured HTTPS/localhost JSON hash reputation endpoint with 6h TTL disk cache."""
    url = validate_intel_url(config.intel_url)
    cache_root = config.cache_dir or default_cache_dir()
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_key = hashlib.sha256(f"{url}|{sha256_hex.lower()}".encode("utf-8")).hexdigest()[:24]
    cache_file = cache_root / f"hash_{cache_key}.json"

    if not config.no_cache and cache_file.is_file():
        age = time.time() - cache_file.stat().st_mtime
        if age <= DEFAULT_CACHE_TTL_SECONDS:
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                return _entry_from_online_json(sha256_hex, cached, source=url)
            except (OSError, json.JSONDecodeError):
                pass

    sep = "&" if "?" in url else "?"
    req_url = f"{url}{sep}sha256={urllib.parse.quote(sha256_hex.lower())}"
    req = urllib.request.Request(
        req_url,
        headers={"Accept": "application/json", "User-Agent": "raksa-iocscan/0.1.0"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=config.timeout) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HashEngineError(f"online hash lookup failed for {req_url}: {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HashEngineError(f"online hash endpoint returned invalid JSON: {exc}") from exc

    if not config.no_cache and isinstance(payload, dict):
        try:
            cache_file.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass

    return _entry_from_online_json(sha256_hex, payload, source=url)


def _entry_from_online_json(sha256_hex: str, payload: Any, source: str) -> HashEntry | None:
    if not isinstance(payload, dict):
        return None
    matched = bool(payload.get("matched") or payload.get("malicious") or payload.get("found"))
    if not matched:
        return None
    sev = _safe_severity(str(payload.get("severity") or "high"), default=Severity.HIGH)
    label = str(payload.get("label") or payload.get("family") or "Online threat feed match").strip()
    return HashEntry(
        digest=sha256_hex.lower(),
        algo="sha256",
        list_kind="watchlist",
        label=label,
        severity=sev,
        source=str(payload.get("source") or source),
    )


def evaluate_file_hashes(
    hashes: FileHashes,
    *,
    target_uri: str,
    rel_path: str = "",
    hash_db: HashDatabase | None = None,
    allowlist: AllowlistManifest | None = None,
    online_intel: OnlineIntelConfig | None = None,
) -> list[Finding]:
    """Check computed digests against offline hash DB, online intel, and allowlist manifest."""
    findings: list[Finding] = []
    short_hash = hashes.sha256[:12]

    if hash_db is not None:
        hit = hash_db.lookup(hashes)
        if hit is not None:
            rule_id = "IOC-001" if hit.list_kind == "blocklist" else "IOC-002"
            sev = hit.severity if hit.list_kind == "blocklist" else (
                hit.severity if hit.severity.rank >= Severity.HIGH.rank else Severity.HIGH
            )
            findings.append(
                Finding(
                    id=f"{rule_id.lower()}-{short_hash}",
                    rule_id=rule_id,
                    module="hash",
                    severity=sev,
                    title=f"Hash match ({hit.list_kind}): {hit.label}",
                    description=(
                        f"File digest ({hit.algo}: {hit.digest}) matched {hit.list_kind} entry "
                        f"{hit.label!r} from {hit.source}."
                    ),
                    target=target_uri,
                    evidence={
                        "sha256": hashes.sha256,
                        "sha1": hashes.sha1,
                        "md5": hashes.md5,
                        "matched_algo": hit.algo,
                        "label": hit.label,
                        "source": hit.source,
                        "list_kind": hit.list_kind,
                    },
                    remediation="Quarantine the matched artifact immediately and investigate its origin.",
                    mitre_d3fend="D3-FH",
                )
            )

    if online_intel is not None:
        online_hit = query_online_hash_feed(hashes.sha256, online_intel)
        if online_hit is not None:
            findings.append(
                Finding(
                    id=f"ioc-002-online-{short_hash}",
                    rule_id="IOC-002",
                    module="hash",
                    severity=online_hit.severity,
                    title=f"Online threat feed hash match: {online_hit.label}",
                    description=(
                        f"SHA-256 {hashes.sha256} matched online threat intel feed ({online_hit.source})."
                    ),
                    target=target_uri,
                    evidence={
                        "sha256": hashes.sha256,
                        "label": online_hit.label,
                        "source": online_hit.source,
                    },
                    remediation="Quarantine the matched artifact and validate against authoritative SOC threat intel.",
                    mitre_d3fend="D3-FH",
                )
            )

    if allowlist is not None and not allowlist.is_allowed(rel_path or Path(target_uri).name, hashes.sha256):
        findings.append(
            Finding(
                id=f"ioc-003-{short_hash}",
                rule_id="IOC-003",
                module="hash",
                severity=Severity.MEDIUM,
                title="File missing or drifted from cryptographic allowlist",
                description=(
                    f"File SHA-256 {hashes.sha256} is absent or changed relative to the verified allowlist manifest."
                ),
                target=target_uri,
                evidence={
                    "rel_path": normalize_target_path(rel_path or Path(target_uri).name),
                    "sha256": hashes.sha256,
                    "size": hashes.size,
                },
                remediation="Verify whether this file was legitimately added or update the signed allowlist manifest.",
                mitre_d3fend="D3-AL",
            )
        )

    return findings


def _safe_severity(raw: str, default: Severity) -> Severity:
    if not raw:
        return default
    try:
        return parse_severity(raw)
    except ValueError:
        return default
