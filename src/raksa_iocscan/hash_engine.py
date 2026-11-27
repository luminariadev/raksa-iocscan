"""Streaming SHA-256/SHA-1/MD5 hashing, fuzzy/Imphash similarity, offline DBs, and online intel."""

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
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schema import Finding, Severity, normalize_target_path, parse_severity

DEFAULT_CHUNK_SIZE = 65536
DEFAULT_CACHE_TTL_SECONDS = 6 * 3600

SUPPORTED_INTEL_PROVIDERS = ("custom", "malwarebazaar", "threatfox", "circl-nsrl", "virustotal")

_PROVIDER_DEFAULT_URLS: dict[str, str] = {
    "malwarebazaar": "https://mb-api.abuse.ch/api/v1/",
    "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
    "circl-nsrl": "https://hashlookup.circl.lu/lookup/sha256/",
    "virustotal": "https://www.virustotal.com/api/v3/files/",
}


class HashEngineError(ValueError):
    """Raised when hash database, allowlist manifest, fuzzy digest, or online query config is invalid."""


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
    list_kind: str  # "blocklist", "watchlist", "imphash", or "fuzzy"
    label: str = "Known indicator"
    severity: Severity = Severity.CRITICAL
    source: str = "local-db"


@dataclass(slots=True)
class HashDatabase:
    """Indexed hash reputation database supporting SHA-256, SHA-1, MD5, Imphash, and fuzzy shingles."""

    entries: dict[str, HashEntry] = field(default_factory=dict)
    imphashes: dict[str, HashEntry] = field(default_factory=dict)
    fuzzy_hashes: list[tuple[str, HashEntry]] = field(default_factory=list)

    def lookup(self, hashes: FileHashes) -> HashEntry | None:
        for digest in (hashes.sha256, hashes.sha1, hashes.md5):
            hit = self.entries.get(digest.lower())
            if hit is not None:
                return hit
        return None


@dataclass(slots=True)
class AllowlistManifest:
    """SHA-256 allowlist baseline for known-good files."""

    entries: dict[str, str] = field(default_factory=dict)
    valid_digests: set[str] = field(default_factory=set)

    def is_allowed(self, rel_path: str, sha256_hex: str) -> bool:
        norm = normalize_target_path(rel_path).lstrip("./")
        digest = sha256_hex.lower()
        if norm in self.entries:
            return self.entries[norm] == digest
        return digest in self.valid_digests


@dataclass(slots=True)
class AllowlistDiff:
    """Deterministic drift comparison between an allowlist manifest and a target directory or second manifest."""

    added: list[dict[str, str]] = field(default_factory=list)
    removed: list[dict[str, str]] = field(default_factory=list)
    modified: list[dict[str, str]] = field(default_factory=list)
    unchanged_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": self.added,
            "removed": self.removed,
            "modified": self.modified,
            "unchanged_count": self.unchanged_count,
            "total_changes": len(self.added) + len(self.removed) + len(self.modified),
        }


@dataclass(slots=True)
class OnlineIntelConfig:
    """Configuration for optional HTTPS/localhost hash lookup with TTL disk caching."""

    intel_url: str = ""
    provider: str = "custom"
    cache_dir: Path | None = None
    timeout: float = 5.0
    no_cache: bool = False


@dataclass(slots=True)
class OnlineLookupResult:
    """Result from querying an online threat intelligence or known-good NSRL endpoint."""

    malicious_entry: HashEntry | None = None
    known_good_label: str = ""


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


def _build_gear_table() -> tuple[int, ...]:
    vals: list[int] = []
    state = 0x9E3779B9
    for idx in range(256):
        state = (state * 1664525 + 1013904223 + idx) & 0xFFFFFFFF
        vals.append(state)
    return tuple(vals)


_GEAR_TABLE: tuple[int, ...] = _build_gear_table()


def compute_fuzzy_hash(data: bytes) -> str:
    """Compute pure-Python FastCDC Gear rolling-chunk fuzzy hash (`raksa-fzh1:<bits>:<shingles>`)."""
    n = len(data)
    if n == 0:
        return "raksa-fzh1:5:"
    if n <= 128:
        single = f"{zlib.crc32(data) & 0xFFFFFFFF:08x}"
        return f"raksa-fzh1:5:{single}"

    # Target ~64 content-defined chunks with FastCDC Gear boundaries (32-byte bounded window memory).
    target = max(64, n // 64)
    bits = max(6, min(11, (target - 1).bit_length()))
    mask = (1 << bits) - 1

    shingles = _extract_cdc_shingles(data, mask)
    if len(shingles) < 6 and bits > 6:
        bits = 6
        shingles = _extract_cdc_shingles(data, (1 << bits) - 1)

    ordered = sorted(shingles)[:96]
    return f"raksa-fzh1:{bits}:{','.join(ordered)}"


def _extract_cdc_shingles(data: bytes, mask: int) -> set[str]:
    table = _GEAR_TABLE
    shingles: set[str] = set()
    start = 0
    rolling = 0
    n = len(data)
    min_chunk = max(24, (mask + 1) // 4)
    max_chunk = (mask + 1) * 4
    for i, b in enumerate(data):
        rolling = ((rolling << 1) + table[b]) & 0xFFFFFFFF
        chunk_len = i - start + 1
        if chunk_len >= min_chunk and ((rolling & mask) == 0 or chunk_len >= max_chunk):
            shingles.add(f"{zlib.crc32(data[start : i + 1]) & 0xFFFFFFFF:08x}")
            start = i + 1
            rolling = 0
            if len(shingles) >= 128:
                break
    if start < n and len(shingles) < 128:
        shingles.add(f"{zlib.crc32(data[start:n]) & 0xFFFFFFFF:08x}")
    return shingles


def fuzzy_similarity(hash_a: str, hash_b: str) -> int:
    """Return 0-100 Sorensen-Dice similarity percentage between two `raksa-fzh1` fuzzy hashes."""
    if not hash_a.startswith("raksa-fzh1:") or not hash_b.startswith("raksa-fzh1:"):
        return 0
    parts_a = hash_a.split(":", 2)
    parts_b = hash_b.split(":", 2)
    if len(parts_a) != 3 or len(parts_b) != 3:
        return 0
    set_a = {s for s in parts_a[2].split(",") if s}
    set_b = {s for s in parts_b[2].split(",") if s}
    if not set_a or not set_b:
        return 0
    overlap = len(set_a & set_b)
    return round((200 * overlap) / (len(set_a) + len(set_b)))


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
    """Load blocklist, watchlist, Imphash, and fuzzy hashes from JSON, CSV, or plain text."""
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

    imphashes = payload.get("imphashes")
    if isinstance(imphashes, dict):
        for imp_hex, meta in imphashes.items():
            d = str(imp_hex).strip().lower()
            if detect_hash_algo(d) != "md5":
                continue
            label = str(meta.get("label") if isinstance(meta, dict) else meta or "Malware family Imphash")
            sev = _safe_severity(str(meta.get("severity") if isinstance(meta, dict) else ""), Severity.MEDIUM)
            db.imphashes[d] = HashEntry(digest=d, algo="imphash", list_kind="imphash", label=label, severity=sev, source=Path(origin).name)
    elif isinstance(imphashes, list):
        for item in imphashes:
            if isinstance(item, str) and detect_hash_algo(item) == "md5":
                d = item.strip().lower()
                db.imphashes[d] = HashEntry(digest=d, algo="imphash", list_kind="imphash", label="Flagged PE Imphash", severity=Severity.MEDIUM, source=Path(origin).name)
            elif isinstance(item, dict):
                d = str(item.get("imphash") or item.get("hash") or "").strip().lower()
                if detect_hash_algo(d) != "md5":
                    continue
                label = str(item.get("label") or item.get("family") or "Flagged PE Imphash")
                sev = _safe_severity(str(item.get("severity") or ""), Severity.MEDIUM)
                db.imphashes[d] = HashEntry(digest=d, algo="imphash", list_kind="imphash", label=label, severity=sev, source=Path(origin).name)

    fuzzy_items = payload.get("fuzzy_hashes")
    if isinstance(fuzzy_items, list):
        for item in fuzzy_items:
            if isinstance(item, str) and item.startswith("raksa-fzh1:"):
                db.fuzzy_hashes.append((item, HashEntry(digest=item[:24], algo="fuzzy", list_kind="fuzzy", label="Fuzzy variant match", severity=Severity.MEDIUM, source=Path(origin).name)))
            elif isinstance(item, dict):
                fz = str(item.get("fuzzy_hash") or item.get("hash") or "").strip()
                if not fz.startswith("raksa-fzh1:"):
                    continue
                label = str(item.get("label") or item.get("family") or "Fuzzy variant match")
                sev = _safe_severity(str(item.get("severity") or ""), Severity.MEDIUM)
                db.fuzzy_hashes.append((fz, HashEntry(digest=fz[:24], algo="fuzzy", list_kind="fuzzy", label=label, severity=sev, source=Path(origin).name)))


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


def query_online_provider(sha256_hex: str, config: OnlineIntelConfig) -> OnlineLookupResult:
    """Query hash-only threat intel or NSRL allowlist provider with 6h TTL disk caching."""
    provider = config.provider.strip().lower() or "custom"
    if provider not in SUPPORTED_INTEL_PROVIDERS:
        raise HashEngineError(
            f"unsupported online provider {config.provider!r}: expected one of {', '.join(SUPPORTED_INTEL_PROVIDERS)}"
        )

    raw_url = config.intel_url.strip() or _PROVIDER_DEFAULT_URLS.get(provider, "")
    if not raw_url:
        raise HashEngineError(f"online provider {provider!r} requires --intel-url")
    url = validate_intel_url(raw_url)

    cache_root = config.cache_dir or default_cache_dir()
    cache_root.mkdir(parents=True, exist_ok=True)
    cache_key = hashlib.sha256(f"{provider}|{url}|{sha256_hex.lower()}".encode("utf-8")).hexdigest()[:24]
    cache_file = cache_root / f"hash_{cache_key}.json"

    if not config.no_cache and cache_file.is_file():
        age = time.time() - cache_file.stat().st_mtime
        if age <= DEFAULT_CACHE_TTL_SECONDS:
            try:
                cached = json.loads(cache_file.read_text(encoding="utf-8"))
                return _parse_provider_payload(provider, sha256_hex, cached, source=url)
            except (OSError, json.JSONDecodeError):
                pass

    digest = sha256_hex.lower()
    req = _build_provider_request(provider, url, digest)
    try:
        with urllib.request.urlopen(req, timeout=config.timeout) as resp:
            raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and provider in ("circl-nsrl", "virustotal"):
            payload: dict[str, Any] = {"not_found": True}
            if not config.no_cache:
                try:
                    cache_file.write_text(json.dumps(payload), encoding="utf-8")
                except OSError:
                    pass
            return OnlineLookupResult()
        raise HashEngineError(f"online {provider} lookup HTTP {exc.code}: {exc.reason}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HashEngineError(f"online {provider} lookup failed for {url}: {exc}") from exc

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HashEngineError(f"online {provider} endpoint returned invalid JSON: {exc}") from exc

    if not config.no_cache and isinstance(payload, dict):
        try:
            cache_file.write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass

    return _parse_provider_payload(provider, digest, payload, source=url)


def query_online_hash_feed(sha256_hex: str, config: OnlineIntelConfig) -> HashEntry | None:
    """Backward-compatible wrapper returning malicious HashEntry when present."""
    return query_online_provider(sha256_hex, config).malicious_entry


def _build_provider_request(provider: str, url: str, sha256_hex: str) -> urllib.request.Request:
    base_headers = {"Accept": "application/json", "User-Agent": "raksa-iocscan/0.2.0"}
    if provider == "malwarebazaar":
        body = urllib.parse.urlencode({"query": "get_info", "hash": sha256_hex}).encode("utf-8")
        headers = {**base_headers, "Content-Type": "application/x-www-form-urlencoded"}
        auth_key = os.environ.get("RAKSA_MB_AUTH_KEY", "").strip()
        if auth_key:
            headers["Auth-Key"] = auth_key
        return urllib.request.Request(url, data=body, headers=headers, method="POST")

    if provider == "threatfox":
        body = json.dumps({"query": "search_hash", "hash": sha256_hex}).encode("utf-8")
        return urllib.request.Request(
            url,
            data=body,
            headers={**base_headers, "Content-Type": "application/json"},
            method="POST",
        )

    if provider == "circl-nsrl":
        req_url = url.rstrip("/") + "/" + urllib.parse.quote(sha256_hex)
        return urllib.request.Request(req_url, headers=base_headers, method="GET")

    if provider == "virustotal":
        api_key = os.environ.get("VT_API_KEY", "").strip()
        if not api_key:
            raise HashEngineError("virustotal provider requires VT_API_KEY environment variable")
        req_url = url.rstrip("/") + "/" + urllib.parse.quote(sha256_hex)
        return urllib.request.Request(req_url, headers={**base_headers, "x-apikey": api_key}, method="GET")

    sep = "&" if "?" in url else "?"
    req_url = f"{url}{sep}sha256={urllib.parse.quote(sha256_hex)}"
    return urllib.request.Request(req_url, headers=base_headers, method="GET")


def _parse_provider_payload(
    provider: str,
    sha256_hex: str,
    payload: Any,
    source: str,
) -> OnlineLookupResult:
    if not isinstance(payload, dict) or payload.get("not_found"):
        return OnlineLookupResult()

    if provider == "circl-nsrl":
        known = str(payload.get("FileName") or payload.get("ProductName") or "").strip()
        if known or payload.get("SHA-256"):
            return OnlineLookupResult(known_good_label=known or "CIRCL NSRL verified artifact")
        return OnlineLookupResult()

    if provider == "malwarebazaar":
        if payload.get("query_status") != "ok":
            return OnlineLookupResult()
        rows = payload.get("data") or []
        first = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
        sig = str(first.get("signature") or first.get("file_type") or "MalwareBazaar match")
        return OnlineLookupResult(
            malicious_entry=HashEntry(
                digest=sha256_hex,
                algo="sha256",
                list_kind="watchlist",
                label=sig,
                severity=Severity.HIGH,
                source="malwarebazaar",
            )
        )

    if provider == "threatfox":
        if payload.get("query_status") != "ok":
            return OnlineLookupResult()
        rows = payload.get("data") or []
        first = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}
        fam = str(first.get("malware_printable") or first.get("malware") or "ThreatFox match")
        return OnlineLookupResult(
            malicious_entry=HashEntry(
                digest=sha256_hex,
                algo="sha256",
                list_kind="watchlist",
                label=fam,
                severity=Severity.HIGH,
                source="threatfox",
            )
        )

    if provider == "virustotal":
        attrs = ((payload.get("data") or {}) if isinstance(payload.get("data"), dict) else {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") if isinstance(attrs, dict) else {}
        mal_count = int((stats or {}).get("malicious") or 0)
        if mal_count <= 0:
            return OnlineLookupResult()
        label = str(((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")) or f"VirusTotal {mal_count} detections")
        sev = Severity.CRITICAL if mal_count >= 5 else Severity.HIGH
        return OnlineLookupResult(
            malicious_entry=HashEntry(
                digest=sha256_hex,
                algo="sha256",
                list_kind="watchlist",
                label=label,
                severity=sev,
                source="virustotal",
            )
        )

    matched = bool(payload.get("matched") or payload.get("malicious") or payload.get("found"))
    if not matched:
        return OnlineLookupResult()
    sev = _safe_severity(str(payload.get("severity") or "high"), default=Severity.HIGH)
    label = str(payload.get("label") or payload.get("family") or "Online threat feed match").strip()
    return OnlineLookupResult(
        malicious_entry=HashEntry(
            digest=sha256_hex,
            algo="sha256",
            list_kind="watchlist",
            label=label,
            severity=sev,
            source=str(payload.get("source") or source),
        )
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

    known_good_nsrl = False
    if online_intel is not None:
        res = query_online_provider(hashes.sha256, online_intel)
        if res.known_good_label:
            known_good_nsrl = True
        if res.malicious_entry is not None:
            online_hit = res.malicious_entry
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

    if allowlist is not None and not known_good_nsrl and not allowlist.is_allowed(
        rel_path or Path(target_uri).name, hashes.sha256
    ):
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


def evaluate_variant_hashes(
    *,
    imphash: str = "",
    fuzzy_hash: str = "",
    target_uri: str,
    hash_db: HashDatabase | None = None,
    min_similarity: int = 70,
) -> list[Finding]:
    """Match PE Imphash or fuzzy chunk hash similarity against known threat family signatures (IOC-004)."""
    if hash_db is None:
        return []

    findings: list[Finding] = []
    t_hash = hashlib.sha256(target_uri.encode("utf-8")).hexdigest()[:8]

    if imphash and imphash.lower() in hash_db.imphashes:
        hit = hash_db.imphashes[imphash.lower()]
        findings.append(
            Finding(
                id=f"ioc-004-imp-{t_hash}",
                rule_id="IOC-004",
                module="hash",
                severity=hit.severity,
                title=f"PE Imphash matches flagged family: {hit.label}",
                description=f"PE import hash {imphash.lower()} matched {hit.label!r} in {hit.source}.",
                target=target_uri,
                evidence={"match_type": "imphash", "imphash": imphash.lower(), "label": hit.label, "source": hit.source},
                remediation="Triage binary variant alongside known samples sharing the same import structure.",
                mitre_d3fend="D3-FH",
            )
        )

    if fuzzy_hash and hash_db.fuzzy_hashes:
        best_sim = 0
        best_entry: HashEntry | None = None
        for known_fz, entry in hash_db.fuzzy_hashes:
            sim = fuzzy_similarity(fuzzy_hash, known_fz)
            if sim >= min_similarity and sim > best_sim:
                best_sim = sim
                best_entry = entry
        if best_entry is not None:
            findings.append(
                Finding(
                    id=f"ioc-004-fzh-{t_hash}",
                    rule_id="IOC-004",
                    module="hash",
                    severity=best_entry.severity,
                    title=f"Fuzzy hash similarity ({best_sim}%) matches {best_entry.label}",
                    description=(
                        f"Artifact chunk similarity ({best_sim}% >= {min_similarity}%) matches {best_entry.label!r}."
                    ),
                    target=target_uri,
                    evidence={
                        "match_type": "fuzzy_hash",
                        "similarity_pct": best_sim,
                        "label": best_entry.label,
                        "source": best_entry.source,
                    },
                    remediation="Quarantine variant and inspect structural differences against the matched family sample.",
                    mitre_d3fend="D3-FH",
                )
            )

    return findings


def diff_allowlist(
    target: Path | str,
    manifest_path: Path | str,
    *,
    target_is_manifest: bool = False,
) -> tuple[AllowlistDiff, list[Finding]]:
    """Compare current target files or a newer manifest against a baseline allowlist (IOC-003)."""
    target_p = Path(target)
    if not target_p.exists():
        raise HashEngineError(f"path not found: {target_p}")

    baseline = load_allowlist(manifest_path)
    base_entries = dict(baseline.entries)

    use_manifest = target_is_manifest
    if not use_manifest and target_p.is_file() and target_p.suffix.lower() == ".json":
        try:
            probe = json.loads(target_p.read_text(encoding="utf-8"))
            if isinstance(probe, dict) and isinstance(probe.get("files"), dict) and probe.get("algorithm") == "sha256":
                use_manifest = True
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            pass

    if use_manifest:
        cur_entries = dict(load_allowlist(target_p).entries)
    else:
        cur_entries = dict(generate_hash_manifest(target_p)["files"])

    added: list[dict[str, str]] = []
    removed: list[dict[str, str]] = []
    modified: list[dict[str, str]] = []
    unchanged = 0
    findings: list[Finding] = []

    for rel in sorted(set(base_entries) | set(cur_entries)):
        h8 = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:8]
        if use_manifest or target_p.is_file():
            tgt_uri = f"file://{normalize_target_path(rel if use_manifest else str(target_p))}"
        else:
            tgt_uri = f"file://{normalize_target_path(str(target_p / rel))}"

        if rel not in base_entries:
            cur_hex = cur_entries[rel]
            added.append({"path": rel, "sha256": cur_hex})
            findings.append(
                Finding(
                    id=f"ioc-003-add-{h8}",
                    rule_id="IOC-003",
                    module="hash",
                    severity=Severity.MEDIUM,
                    title="Unexpected file added relative to allowlist baseline",
                    description=f"Path {rel!r} (SHA-256 {cur_hex[:12]}...) is not present in baseline manifest.",
                    target=tgt_uri,
                    evidence={"drift_type": "added", "rel_path": rel, "sha256": cur_hex},
                    remediation="Verify new file provenance or regenerate the signed allowlist manifest.",
                    mitre_d3fend="D3-AL",
                )
            )
        elif rel not in cur_entries:
            exp_hex = base_entries[rel]
            removed.append({"path": rel, "expected_sha256": exp_hex})
            findings.append(
                Finding(
                    id=f"ioc-003-rem-{h8}",
                    rule_id="IOC-003",
                    module="hash",
                    severity=Severity.LOW,
                    title="Allowlisted file removed or missing from target",
                    description=f"Expected baseline path {rel!r} (SHA-256 {exp_hex[:12]}...) was not found in target.",
                    target=tgt_uri,
                    evidence={"drift_type": "removed", "rel_path": rel, "expected_sha256": exp_hex},
                    remediation="Confirm whether deletion was authorized or restore the missing artifact.",
                    mitre_d3fend="D3-AL",
                )
            )
        elif base_entries[rel] != cur_entries[rel]:
            exp_hex = base_entries[rel]
            cur_hex = cur_entries[rel]
            modified.append({"path": rel, "expected_sha256": exp_hex, "actual_sha256": cur_hex})
            findings.append(
                Finding(
                    id=f"ioc-003-mod-{h8}",
                    rule_id="IOC-003",
                    module="hash",
                    severity=Severity.MEDIUM,
                    title="Allowlisted file digest modified since baseline",
                    description=f"Path {rel!r} SHA-256 changed from {exp_hex[:12]}... to {cur_hex[:12]}...",
                    target=tgt_uri,
                    evidence={
                        "drift_type": "modified",
                        "rel_path": rel,
                        "expected_sha256": exp_hex,
                        "actual_sha256": cur_hex,
                    },
                    remediation="Investigate unexpected file modification and validate binary integrity.",
                    mitre_d3fend="D3-AL",
                )
            )
        else:
            unchanged += 1

    return (
        AllowlistDiff(added=added, removed=removed, modified=modified, unchanged_count=unchanged),
        findings,
    )


def _safe_severity(raw: str, default: Severity) -> Severity:
    if not raw:
        return default
    try:
        return parse_severity(raw)
    except ValueError:
        return default
