"""Continuous incremental directory/file watch daemon with SIEM NDJSON, webhooks, and /metrics."""

from __future__ import annotations

import json
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable, TextIO

from .hash_engine import validate_intel_url
from .policy import apply_baseline, apply_policy
from .report import format_ndjson
from .scanner import (
    ScanConfig,
    ScanError,
    ScanStats,
    _collect_files,
    _load_resources,
    _scan_single_file,
)
from .schema import LAYER_NAME, SCHEMA_VERSION, TOOL_NAME, Finding, Report, Severity, normalize_target_path


@dataclass(slots=True)
class WatchConfig:
    """Configuration for continuous filesystem triage, SIEM NDJSON export, and Prometheus telemetry."""

    scan_config: ScanConfig
    interval_seconds: float = 2.0
    siem_out: Path | None = None
    webhook_url: str | None = None
    metrics_addr: str | None = None
    max_cycles: int | None = None


@dataclass(slots=True)
class WatchStats:
    """Cumulative telemetry emitted during a watch run."""

    cycles: int = 0
    files_scanned: int = 0
    findings_emitted: int = 0
    siem_events_written: int = 0
    webhook_deliveries: int = 0
    errors: list[str] = field(default_factory=list)
    metrics_url: str = ""


class _MetricsState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.cycles = 0
        self.files_scanned = 0
        self.findings_total = 0
        self.siem_events_written = 0
        self.webhook_deliveries = 0
        self.last_posture_score = 100
        self.by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}

    def record_cycle(
        self,
        *,
        scanned_count: int,
        new_findings: list[Finding],
        posture_score: int,
        siem_written: int,
        webhook_ok: bool,
    ) -> None:
        with self._lock:
            self.cycles += 1
            self.files_scanned += scanned_count
            self.findings_total += len(new_findings)
            self.siem_events_written += siem_written
            self.last_posture_score = posture_score
            if webhook_ok:
                self.webhook_deliveries += 1
            for f in new_findings:
                key = f.severity.value
                self.by_severity[key] = self.by_severity.get(key, 0) + 1

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP raksa_iocscan_watch_cycles_total Total watch polling cycles completed.",
                "# TYPE raksa_iocscan_watch_cycles_total counter",
                f"raksa_iocscan_watch_cycles_total {self.cycles}",
                "# HELP raksa_iocscan_files_scanned_total Total changed or initial files scanned.",
                "# TYPE raksa_iocscan_files_scanned_total counter",
                f"raksa_iocscan_files_scanned_total {self.files_scanned}",
                "# HELP raksa_iocscan_findings_total Total deduplicated findings emitted by watch.",
                "# TYPE raksa_iocscan_findings_total counter",
                f"raksa_iocscan_findings_total {self.findings_total}",
                "# HELP raksa_iocscan_findings_by_severity_total Watch findings broken down by severity.",
                "# TYPE raksa_iocscan_findings_by_severity_total counter",
            ]
            for sev_name in ("critical", "high", "medium", "low", "info"):
                lines.append(
                    f'raksa_iocscan_findings_by_severity_total{{severity="{sev_name}"}} {self.by_severity.get(sev_name, 0)}'
                )
            lines.extend(
                [
                    "# HELP raksa_iocscan_siem_events_written_total Total Schema v1 NDJSON events written.",
                    "# TYPE raksa_iocscan_siem_events_written_total counter",
                    f"raksa_iocscan_siem_events_written_total {self.siem_events_written}",
                    "# HELP raksa_iocscan_webhook_deliveries_total Successful watch webhook deliveries.",
                    "# TYPE raksa_iocscan_webhook_deliveries_total counter",
                    f"raksa_iocscan_webhook_deliveries_total {self.webhook_deliveries}",
                    "# HELP raksa_iocscan_last_posture_score Posture score (0-100) from the most recent scan batch.",
                    "# TYPE raksa_iocscan_last_posture_score gauge",
                    f"raksa_iocscan_last_posture_score {self.last_posture_score}",
                ]
            )
            return "\n".join(lines) + "\n"


def _parse_metrics_addr(raw: str) -> tuple[str, int]:
    addr = raw.strip()
    if ":" not in addr:
        raise ScanError(f"invalid metrics address {raw!r}: expected host:port (e.g. 127.0.0.1:9108)")
    host_part, port_part = addr.rsplit(":", 1)
    host = host_part.strip("[] ") or "127.0.0.1"
    try:
        port = int(port_part)
    except ValueError as exc:
        raise ScanError(f"invalid metrics port in {raw!r}") from exc
    if port < 0 or port > 65535:
        raise ScanError(f"metrics port out of range (0-65535): {port}")
    return host, port


def _start_metrics_server(metrics_addr: str, state: _MetricsState) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    host, port = _parse_metrics_addr(metrics_addr)

    class _ReusableHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/metrics":
                body = state.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/healthz":
                body = json.dumps({"status": "ok", "tool": TOOL_NAME, "layer": LAYER_NAME}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    try:
        server = _ReusableHTTPServer((host, port), _Handler)
    except OSError as exc:
        raise ScanError(f"failed to bind metrics server on {host}:{port}: {exc}") from exc

    bound_host, bound_port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, f"http://{bound_host}:{bound_port}"


def _deliver_webhook(url: str, findings: list[Finding]) -> str | None:
    payload = json.dumps(
        {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "layer": LAYER_NAME,
            "count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"{TOOL_NAME}/watch",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            _ = resp.read(4096)
        return None
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
        return f"webhook delivery failed for {url}: {exc}"


def run_watch(
    config: WatchConfig,
    *,
    stdout: TextIO | None = None,
    stop_event: threading.Event | None = None,
    on_ready: Callable[[WatchStats], None] | None = None,
) -> WatchStats:
    """Continuously poll target paths, deduplicate findings, and emit SIEM NDJSON, webhooks, and /metrics."""
    target = Path(config.scan_config.path)
    if not target.exists():
        raise ScanError(f"watch target not found: {target}")

    validated_webhook = validate_intel_url(config.webhook_url) if config.webhook_url else ""
    res = _load_resources(target, config.scan_config)
    root_base = target if target.is_dir() else target.parent
    interval = max(0.05, float(config.interval_seconds))
    workers = max(1, min(config.scan_config.workers, 16))
    out_stream = stdout if stdout is not None else sys.stdout

    stats = WatchStats()
    metrics_state = _MetricsState()
    http_server: ThreadingHTTPServer | None = None
    http_thread: threading.Thread | None = None

    if config.metrics_addr:
        http_server, http_thread, metrics_url = _start_metrics_server(config.metrics_addr, metrics_state)
        stats.metrics_url = metrics_url

    if on_ready is not None:
        on_ready(stats)

    seen_files: dict[str, tuple[int, int]] = {}
    emitted_keys: set[tuple[str, int, int, str]] = set()
    sig_by_uri: dict[str, tuple[str, int, int]] = {}

    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                break

            files = _collect_files(target, root_base, res.policy.exclude_globs)
            active_keys: set[str] = set()
            to_scan: list[tuple[Path, str, str, tuple[int, int]]] = []

            for file_path, rel_path in files:
                key = normalize_target_path(str(file_path))
                active_keys.add(key)
                try:
                    st = file_path.stat()
                except OSError as exc:
                    stats.errors.append(f"{rel_path}: {exc}")
                    continue
                sig = (st.st_mtime_ns, st.st_size)
                if seen_files.get(key) != sig:
                    to_scan.append((file_path, rel_path, key, sig))

            for old_key in [k for k in seen_files if k not in active_keys]:
                seen_files.pop(old_key, None)

            cycle_stats = ScanStats(files_scanned=len(to_scan))
            raw_findings: list[Finding] = []
            if len(to_scan) == 1 or workers == 1:
                for file_path, rel_path, key, sig in to_scan:
                    hits = _scan_single_file(file_path, rel_path, config.scan_config, res, cycle_stats)
                    seen_files[key] = sig
                    base_uri = f"file://{key}"
                    sig_by_uri[base_uri] = (key, sig[0], sig[1])
                    raw_findings.extend(hits)
            elif to_scan:
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    batch_hits = pool.map(
                        lambda item: _scan_single_file(item[0], item[1], config.scan_config, res, cycle_stats),
                        to_scan,
                    )
                    for (file_path, _, key, sig), hits in zip(to_scan, batch_hits):
                        seen_files[key] = sig
                        sig_by_uri[f"file://{key}"] = (key, sig[0], sig[1])
                        raw_findings.extend(hits)

            stats.errors.extend(cycle_stats.errors)

            deduped: list[Finding] = []
            seen_ids: set[str] = set()
            for item in raw_findings:
                if item.id not in seen_ids:
                    seen_ids.add(item.id)
                    deduped.append(item)

            kept, _ = apply_policy(deduped, res.policy)
            kept, _ = apply_baseline(kept, res.baseline_fps)
            kept.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.target, f.id))

            if len(emitted_keys) > 50000:
                emitted_keys.clear()

            new_findings: list[Finding] = []
            for f in kept:
                base_uri = f.target.split("#", 1)[0].split("!", 1)[0]
                if base_uri.startswith("archive://"):
                    base_uri = "file://" + base_uri[len("archive://") :]
                sig_entry = sig_by_uri.get(base_uri, (base_uri, 0, 0))
                ev_key = (sig_entry[0], sig_entry[1], sig_entry[2], f.id)
                if ev_key not in emitted_keys:
                    emitted_keys.add(ev_key)
                    new_findings.append(f)

            siem_written = 0
            if config.siem_out is not None and new_findings:
                config.siem_out.parent.mkdir(parents=True, exist_ok=True)
                ndjson_chunk = format_ndjson(Report(findings=new_findings))
                with config.siem_out.open("a", encoding="utf-8") as fh:
                    fh.write(ndjson_chunk)
                    fh.flush()
                siem_written = len(new_findings)

            webhook_ok = False
            if validated_webhook and new_findings:
                err_msg = _deliver_webhook(validated_webhook, new_findings)
                if err_msg is None:
                    webhook_ok = True
                    stats.webhook_deliveries += 1
                else:
                    stats.errors.append(err_msg)

            posture_score = Report(findings=kept).posture.score if to_scan else metrics_state.last_posture_score
            metrics_state.record_cycle(
                scanned_count=len(to_scan),
                new_findings=new_findings,
                posture_score=posture_score,
                siem_written=siem_written,
                webhook_ok=webhook_ok,
            )

            stats.cycles += 1
            stats.files_scanned += len(to_scan)
            stats.findings_emitted += len(new_findings)
            stats.siem_events_written += siem_written

            if stdout is not None:
                out_stream.write(
                    f"[watch] cycle={stats.cycles} scanned={len(to_scan)} "
                    f"new_findings={len(new_findings)} score={posture_score}/100\n"
                )
                out_stream.flush()

            if config.max_cycles is not None and stats.cycles >= config.max_cycles:
                break

            if stop_event is not None:
                if stop_event.wait(interval):
                    break
            else:
                time.sleep(interval)
    except KeyboardInterrupt:
        pass
    finally:
        if http_server is not None:
            http_server.shutdown()
            http_server.server_close()
        if http_thread is not None:
            http_thread.join(timeout=2.0)

    return stats
