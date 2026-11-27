from __future__ import annotations

import io
import json
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from raksa_iocscan.hash_engine import HashEngineError, diff_allowlist, generate_hash_manifest
from raksa_iocscan.scanner import ScanConfig
from raksa_iocscan.watcher import WatchConfig, run_watch


def test_diff_allowlist_detects_added_modified_removed_and_clean(tmp_path) -> None:
    target = tmp_path / "release"
    target.mkdir()
    (target / "a.txt").write_text("alpha-1\n", encoding="utf-8")
    (target / "b.txt").write_text("beta-1\n", encoding="utf-8")

    manifest_path = tmp_path / "baseline.json"
    generate_hash_manifest(target, output_path=manifest_path)

    diff_clean, hits_clean = diff_allowlist(target, manifest_path)
    assert diff_clean.to_dict()["total_changes"] == 0
    assert diff_clean.unchanged_count == 2
    assert hits_clean == []

    # Mutate live directory: modify b.txt, remove a.txt, add c.txt
    (target / "a.txt").unlink()
    (target / "b.txt").write_text("beta-modified\n", encoding="utf-8")
    (target / "c.txt").write_text("gamma-new\n", encoding="utf-8")

    diff_live, hits_live = diff_allowlist(target, manifest_path)
    assert [x["path"] for x in diff_live.added] == ["c.txt"]
    assert [x["path"] for x in diff_live.removed] == ["a.txt"]
    assert [x["path"] for x in diff_live.modified] == ["b.txt"]
    assert diff_live.unchanged_count == 0
    assert all(f.rule_id == "IOC-003" for f in hits_live)
    assert len(hits_live) == 3

    # Also test manifest-vs-manifest comparison
    newer_manifest = tmp_path / "newer.json"
    generate_hash_manifest(target, output_path=newer_manifest)
    diff_man, hits_man = diff_allowlist(newer_manifest, manifest_path)
    assert diff_man.to_dict() == diff_live.to_dict()
    assert len(hits_man) == 3


def test_watch_daemon_incremental_siem_ndjson_webhook_and_prometheus_metrics(tmp_path) -> None:
    watch_dir = tmp_path / "watched"
    watch_dir.mkdir()
    (watch_dir / "clean.txt").write_text("harmless text\n", encoding="utf-8")

    siem_path = tmp_path / "siem.ndjson"
    received_webhooks: list[dict] = []

    class HookHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n).decode("utf-8")
            received_webhooks.append(json.loads(raw))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    hook_srv = HTTPServer(("127.0.0.1", 0), HookHandler)
    hook_thread = threading.Thread(target=hook_srv.serve_forever, daemon=True)
    hook_thread.start()

    stop_ev = threading.Event()
    ready_ev = threading.Event()
    metrics_holder: dict[str, str] = {}
    out_buf = io.StringIO()

    # Non-HTTPS external webhook fails closed cleanly
    with pytest.raises(HashEngineError, match="HTTPS required"):
        run_watch(
            WatchConfig(
                scan_config=ScanConfig(path=watch_dir),
                webhook_url="http://untrusted.example.com/hook",
                max_cycles=1,
            )
        )

    hook_url = f"http://127.0.0.1:{hook_srv.server_address[1]}/ingest"
    stats_box: list = []

    def _runner() -> None:
        st = run_watch(
            WatchConfig(
                scan_config=ScanConfig(path=watch_dir),
                interval_seconds=0.1,
                siem_out=siem_path,
                webhook_url=hook_url,
                metrics_addr="127.0.0.1:0",
            ),
            stdout=out_buf,
            stop_event=stop_ev,
            on_ready=lambda ws: (metrics_holder.__setitem__("url", ws.metrics_url), ready_ev.set()),
        )
        stats_box.append(st)

    t = threading.Thread(target=_runner, daemon=True)
    try:
        t.start()
        assert ready_ev.wait(timeout=5.0)
        m_url = metrics_holder["url"]

        # Verify /healthz endpoint
        with urllib.request.urlopen(f"{m_url}/healthz", timeout=3.0) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"
            assert health["tool"] == "raksa-iocscan"

        # Drop a malicious disguised file after initial clean cycle
        time.sleep(0.25)
        (watch_dir / "dropped.pdf").write_bytes(b"\x7fELF" + b"\x00" * 60)

        deadline = time.time() + 5.0
        while time.time() < deadline and not received_webhooks:
            time.sleep(0.05)

        assert received_webhooks, "expected watch webhook delivery after file drop"
        assert any(f["rule_id"] == "IOC-202" for f in received_webhooks[0]["findings"])

        # Let at least one more unchanged poll cycle pass to verify deduplication
        time.sleep(0.3)
        with urllib.request.urlopen(f"{m_url}/metrics", timeout=3.0) as resp:
            prom_txt = resp.read().decode("utf-8")
        assert "raksa_iocscan_watch_cycles_total" in prom_txt
        assert "raksa_iocscan_siem_events_written_total 1" in prom_txt
    finally:
        stop_ev.set()
        t.join(timeout=5.0)
        hook_srv.shutdown()
        hook_srv.server_close()

    assert stats_box
    stats = stats_box[0]
    assert stats.cycles >= 2
    assert stats.siem_events_written == 1
    assert stats.webhook_deliveries == 1
    assert len(received_webhooks) == 1  # unchanged dropped.pdf must NOT re-alert

    nd_lines = siem_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(nd_lines) == 1
    assert json.loads(nd_lines[0])["rule_id"] == "IOC-202"
