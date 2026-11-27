"""Observable string extraction, STIX/JSON/CSV IoC feed matching, and anomaly heuristics."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .hash_engine import detect_hash_algo
from .schema import Finding, Severity

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{6,512}")
_UTF16LE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,256}")

_IPV4_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9_.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_URL_RE = re.compile(r"(?:https?|hxxps?|ftp)://[^\s'\"<>)\]]{4,256}", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9@._-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,16})(?![A-Za-z0-9_.-])",
    re.IGNORECASE,
)
_SHA256_RE = re.compile(r"\b([a-f0-9]{64})\b", re.IGNORECASE)

_CODE_AND_DOC_TLDS = frozenset({
    "py", "pyc", "go", "rs", "js", "ts", "tsx", "jsx", "json", "yml", "yaml",
    "toml", "xml", "md", "txt", "csv", "log", "pdf", "doc", "docx", "xls",
    "xlsx", "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "woff", "woff2",
    "exe", "dll", "so", "dylib", "bin", "elf", "sys", "whl", "jar", "zip",
    "tar", "gz", "tgz", "bz2", "xz", "yar", "yara", "sh", "bash", "ps1",
    "bat", "cmd", "vbs", "php", "rb", "c", "h", "cpp", "hpp", "html", "css",
    "lock", "sum", "env", "ini", "cfg", "conf",
})

_VALID_COMMON_TLDS = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "ai", "app",
    "dev", "info", "biz", "xyz", "top", "club", "site", "online", "cloud",
    "me", "cc", "tv", "pw", "tk", "ml", "ga", "cf", "gq", "ru", "cn", "de",
    "uk", "fr", "jp", "nl", "au", "ca", "br", "in", "id", "sg", "onion",
    "invalid", "localdomain", "test", "example",
})

_STIX_PATTERN_RE = re.compile(
    r"\[\s*(ipv4-addr|ipv6-addr|domain-name|url|file:hashes\.'SHA-256')(?::value)?\s*(?:=|LIKE)\s*'([^']+)'\s*\]",
    re.IGNORECASE,
)

# Behavioral IOC patterns constructed without literal payload strings in source.
_RAW_IP_DOWNLOAD_RE = re.compile(
    r"\b(?:cur" + r"l|wg" + r"et|Invoke-Web" + r"Request|iwr|Download" + r"String|Download" + r"File)\b[^\n]{0,120}\bhttps?://(?:\d{1,3}\.){3}\d{1,3}",
    re.IGNORECASE,
)
_ONION_URL_RE = re.compile(r"https?://[a-z2-7]{16,56}\.on" + r"ion\b", re.IGNORECASE)
_REVERSE_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("net-shell-dev-redir", re.compile(r"/dev/(?:tc" + r"p|ud" + r"p)/[A-Za-z0-9.-]+/\d{1,5}")),
    ("netcat-exec-shell", re.compile(r"\bnc(?:at)?\b[^\n]{0,40}\s-(?:e|c)\s+(?:/bin/)?(?:ba)?sh\b")),
    ("preload-persistence", re.compile(r"/etc/ld\.so\.pre" + r"load\b")),
    ("win-runkey-persist", re.compile(r"\\CurrentVersion\\Run" + r"(?:Once)?\b", re.IGNORECASE)),
)


class IoCFeedError(ValueError):
    """Raised when an IoC threat feed file cannot be loaded."""


@dataclass(slots=True)
class Observables:
    """Extracted network and hash indicators from text or binary strings."""

    ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "ips": self.ips,
            "domains": self.domains,
            "urls": self.urls,
            "hashes": self.hashes,
        }


@dataclass(slots=True)
class IoCFeed:
    """Loaded malicious IoC sets for fast O(1) matching."""

    ips: dict[str, str] = field(default_factory=dict)       # indicator -> label
    domains: dict[str, str] = field(default_factory=dict)   # domain -> label
    urls: dict[str, str] = field(default_factory=dict)      # url -> label
    hashes: dict[str, str] = field(default_factory=dict)    # sha256 -> label
    source_name: str = "ioc-feed"


def refang_indicator(raw: str) -> str:
    """Normalize common defanged threat-intel notations back to canonical observables."""
    text = raw.strip()
    text = text.replace("hxxps://", "https://").replace("hxxp://", "http://")
    text = text.replace("HXXPS://", "https://").replace("HXXP://", "http://")
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    text = text.replace("[://]", "://").replace("[:]", ":")
    return text


def extract_strings(data: bytes, min_len: int = 6, max_strings: int = 4000) -> list[str]:
    """Extract deduplicated printable ASCII and UTF-16LE strings from binary data."""
    if min_len != 6:
        ascii_re = re.compile(rf"[\x20-\x7e]{{{min_len},512}}".encode("ascii"))
    else:
        ascii_re = _PRINTABLE_ASCII_RE

    seen: set[str] = set()
    out: list[str] = []
    for match in ascii_re.finditer(data):
        s = match.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out

    for match in _UTF16LE_RE.finditer(data):
        s = match.group(0).decode("utf-16le", errors="ignore")
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out
    return out


def extract_observables(content: str | bytes, is_binary: bool = False) -> Observables:
    """Extract deduplicated IPs, domains, URLs, and SHA-256 observables cleanly."""
    if isinstance(content, bytes):
        text = "\n".join(extract_strings(content)) if is_binary else content.decode("utf-8", errors="ignore")
    else:
        text = content

    norm_text = refang_indicator(text)

    ips: list[str] = []
    seen_ips: set[str] = set()
    for m in _IPV4_CANDIDATE_RE.finditer(norm_text):
        candidate = m.group(1)
        prefix = norm_text[max(0, m.start() - 12) : m.start()].lower()
        if any(tok in prefix for tok in ("version", "ver ", "v.", "release ", "rfc")):
            continue
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            continue
        # Exclude RFC1918 local networks to prevent LAN config noise.
        if (
            ip_obj in ipaddress.ip_network("10.0.0.0/8")
            or ip_obj in ipaddress.ip_network("172.16.0.0/12")
            or ip_obj in ipaddress.ip_network("192.168.0.0/16")
        ):
            continue
        ip_str = str(ip_obj)
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            ips.append(ip_str)

    urls: list[str] = []
    seen_urls: set[str] = set()
    for m in _URL_RE.finditer(norm_text):
        url_val = m.group(0).rstrip(".,;:")
        if url_val not in seen_urls:
            seen_urls.add(url_val)
            urls.append(url_val)

    domains: list[str] = []
    seen_domains: set[str] = set()
    for m in _DOMAIN_RE.finditer(norm_text):
        dom = m.group(1).lower().strip(".")
        tld = dom.rsplit(".", 1)[-1]
        if tld in _CODE_AND_DOC_TLDS or tld not in _VALID_COMMON_TLDS:
            continue
        if dom not in seen_domains:
            seen_domains.add(dom)
            domains.append(dom)

    hashes: list[str] = []
    seen_hashes: set[str] = set()
    for m in _SHA256_RE.finditer(norm_text):
        h = m.group(1).lower()
        if h not in seen_hashes:
            seen_hashes.add(h)
            hashes.append(h)

    return Observables(ips=ips, domains=domains, urls=urls, hashes=hashes)


def load_ioc_feed(path: Path | str) -> IoCFeed:
    """Load an IoC feed from STIX 2.1 JSON bundle, native JSON, CSV, or plain text."""
    feed_path = Path(path)
    try:
        raw = feed_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise IoCFeedError(f"read IoC feed {feed_path}: {exc}") from exc

    feed = IoCFeed(source_name=feed_path.name)
    stripped = raw.lstrip()
    if not stripped:
        return feed

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise IoCFeedError(f"parse JSON IoC feed {feed_path}: {exc}") from exc
        if isinstance(payload, dict) and payload.get("type") == "bundle" and isinstance(payload.get("objects"), list):
            _ingest_stix_bundle(feed, payload)
        else:
            _ingest_json_ioc_feed(feed, payload, feed_path.name)
        return feed

    if feed_path.suffix.lower() == ".csv":
        reader = csv.reader(io.StringIO(raw))
        for row in reader:
            if not row or not row[0].strip() or row[0].strip().startswith("#"):
                continue
            first = refang_indicator(row[0])
            second = refang_indicator(row[1]) if len(row) > 1 else ""
            if first.lower() in ("type", "indicator", "ioc"):
                continue
            label = row[2].strip() if len(row) > 2 and row[2].strip() else "Malicious IoC"
            if first.lower() in ("ip", "ipv4", "ipv6", "domain", "url", "hash", "sha256") and second:
                _add_typed_indicator(feed, first.lower(), second, label)
            else:
                _auto_add_indicator(feed, first, second or "Malicious IoC")
        return feed

    for line in raw.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        _auto_add_indicator(feed, refang_indicator(cleaned), "Plain-text IoC feed")
    return feed


def _ingest_stix_bundle(feed: IoCFeed, bundle: dict[str, Any]) -> None:
    for obj in bundle.get("objects", []):
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "indicator":
            continue
        label = str(obj.get("name") or obj.get("description") or "STIX 2.1 indicator").strip()
        pattern = str(obj.get("pattern") or "")
        for kind, val in _STIX_PATTERN_RE.findall(pattern):
            norm_val = refang_indicator(val)
            lk = kind.lower()
            if lk.startswith("ipv"):
                feed.ips[norm_val] = label
            elif lk == "domain-name":
                feed.domains[norm_val.lower()] = label
            elif lk == "url":
                feed.urls[norm_val] = label
            elif "sha-256" in lk:
                feed.hashes[norm_val.lower()] = label


def _ingest_json_ioc_feed(feed: IoCFeed, payload: Any, source: str) -> None:
    if isinstance(payload, list):
        for entry in payload:
            if isinstance(entry, str):
                _auto_add_indicator(feed, refang_indicator(entry), source)
            elif isinstance(entry, dict):
                ind = refang_indicator(str(entry.get("indicator") or entry.get("value") or ""))
                kind = str(entry.get("type") or "").strip().lower()
                label = str(entry.get("label") or source).strip()
                if kind and ind:
                    _add_typed_indicator(feed, kind, ind, label)
                elif ind:
                    _auto_add_indicator(feed, ind, label)
        return

    if not isinstance(payload, dict):
        raise IoCFeedError("JSON IoC feed must be an object or array")

    for field_name, bucket in (
        ("ips", feed.ips),
        ("domains", feed.domains),
        ("urls", feed.urls),
        ("hashes", feed.hashes),
    ):
        vals = payload.get(field_name) or []
        if not isinstance(vals, list):
            continue
        for item in vals:
            if isinstance(item, str):
                v = refang_indicator(item)
                key = v.lower() if field_name in ("domains", "hashes") else v
                bucket[key] = f"Known malicious {field_name[:-1]} ({source})"
            elif isinstance(item, dict):
                v = refang_indicator(str(item.get("value") or item.get("indicator") or ""))
                if not v:
                    continue
                label = str(item.get("label") or source).strip()
                key = v.lower() if field_name in ("domains", "hashes") else v
                bucket[key] = label


def _add_typed_indicator(feed: IoCFeed, kind: str, value: str, label: str) -> None:
    if kind in ("ip", "ipv4", "ipv6"):
        feed.ips[value] = label
    elif kind in ("domain", "hostname"):
        feed.domains[value.lower()] = label
    elif kind == "url":
        feed.urls[value] = label
    elif kind in ("hash", "sha256"):
        feed.hashes[value.lower()] = label


def _auto_add_indicator(feed: IoCFeed, value: str, label: str) -> None:
    if not value:
        return
    if "://" in value:
        feed.urls[value] = label
        return
    try:
        ipaddress.ip_address(value)
        feed.ips[value] = label
        return
    except ValueError:
        pass
    if detect_hash_algo(value):
        feed.hashes[value.lower()] = label
        return
    feed.domains[value.lower()] = label


def evaluate_observables(
    content: str | bytes,
    *,
    target_uri: str,
    is_binary: bool = False,
    feed: IoCFeed | None = None,
) -> list[Finding]:
    """Evaluate observables against IoC feeds and built-in suspicious URL/behavior heuristics."""
    if isinstance(content, bytes):
        text = "\n".join(extract_strings(content)) if is_binary else content.decode("utf-8", errors="ignore")
    else:
        text = content

    obs = extract_observables(text, is_binary=False)
    findings: list[Finding] = []
    t_hash = hashlib.sha256(target_uri.encode("utf-8")).hexdigest()[:8]

    if feed is not None:
        for ip in obs.ips:
            if ip in feed.ips:
                findings.append(
                    Finding(
                        id=f"ioc-301-{t_hash}-{_short_hash(ip)}",
                        rule_id="IOC-301",
                        module="ioc",
                        severity=Severity.HIGH,
                        title=f"Embedded IP matches IoC feed: {ip}",
                        description=f"Artifact contains public IP {ip} matching threat feed ({feed.ips[ip]}).",
                        target=target_uri,
                        evidence={"indicator": ip, "type": "ip", "label": feed.ips[ip], "feed": feed.source_name},
                        remediation="Remove or quarantine artifact and block egress to this IP at firewall/DNS.",
                        mitre_d3fend="D3-DA",
                    )
                )

        matched_domains: set[str] = set()
        for url in obs.urls:
            if url in feed.urls:
                findings.append(
                    Finding(
                        id=f"ioc-302-url-{t_hash}-{_short_hash(url)}",
                        rule_id="IOC-302",
                        module="ioc",
                        severity=Severity.HIGH,
                        title="Embedded URL matches malicious IoC feed",
                        description=f"Artifact references flagged URL ({feed.urls[url]}).",
                        target=target_uri,
                        evidence={"indicator": url, "type": "url", "label": feed.urls[url], "feed": feed.source_name},
                        remediation="Quarantine artifact and inspect host/network logs for connections to this URL.",
                        mitre_d3fend="D3-DA",
                    )
                )

        for dom in obs.domains:
            hit_label = feed.domains.get(dom)
            if not hit_label:
                for fd, lbl in feed.domains.items():
                    if dom.endswith("." + fd):
                        hit_label = lbl
                        break
            if hit_label and dom not in matched_domains:
                matched_domains.add(dom)
                findings.append(
                    Finding(
                        id=f"ioc-302-dom-{t_hash}-{_short_hash(dom)}",
                        rule_id="IOC-302",
                        module="ioc",
                        severity=Severity.HIGH,
                        title=f"Embedded domain matches IoC feed: {dom}",
                        description=f"Artifact contains domain {dom} matching threat feed ({hit_label}).",
                        target=target_uri,
                        evidence={"indicator": dom, "type": "domain", "label": hit_label, "feed": feed.source_name},
                        remediation="Quarantine artifact and investigate DNS telemetry for queries to this domain.",
                        mitre_d3fend="D3-DA",
                    )
                )

    # IOC-303: Suspicious .onion URL or raw-IP download command
    onion_hit = _ONION_URL_RE.search(text)
    raw_ip_dl = _RAW_IP_DOWNLOAD_RE.search(text)
    if onion_hit or raw_ip_dl:
        sample = (onion_hit or raw_ip_dl).group(0)[:120]
        findings.append(
            Finding(
                id=f"ioc-303-{t_hash}-{_short_hash(sample)}",
                rule_id="IOC-303",
                module="ioc",
                severity=Severity.MEDIUM,
                title="Suspicious anonymizing or raw-IP payload transfer URL detected",
                description="Artifact embeds an anonymizing hidden-service URL or raw-IP remote downloader command.",
                target=target_uri,
                evidence={"sample": sample, "kind": "onion_url" if onion_hit else "raw_ip_download"},
                remediation="Review whether the external download target is authorized and pinned via TLS/checksum.",
                mitre_d3fend="D3-NCI",
            )
        )

    # IOC-304: Network shell redirection or host persistence indicators
    for kind, pattern in _REVERSE_SHELL_PATTERNS:
        m = pattern.search(text)
        if m is not None:
            findings.append(
                Finding(
                    id=f"ioc-304-{t_hash}-{kind}",
                    rule_id="IOC-304",
                    module="ioc",
                    severity=Severity.MEDIUM,
                    title=f"Embedded reverse-shell or persistence indicator ({kind})",
                    description=f"Artifact contains suspicious behavior pattern matching {kind}.",
                    target=target_uri,
                    evidence={"indicator_kind": kind, "sample": m.group(0)[:120]},
                    remediation="Inspect artifact for unauthorized remote shell or persistence setup before execution.",
                    mitre_d3fend="D3-PSA",
                )
            )
            break

    return findings


def _short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
