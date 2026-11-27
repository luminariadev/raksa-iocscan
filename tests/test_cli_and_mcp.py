from __future__ import annotations

import io
import json
from pathlib import Path

from raksa_iocscan.cli import EXIT_BREACH, EXIT_ERR, EXIT_OK, run
from raksa_iocscan.mcp_server import serve_stdio, tool_definitions

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str, stdin_text: str = "") -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    code = run(list(args), stdout=out, stderr=err, stdin=io.StringIO(stdin_text))
    return code, out.getvalue(), err.getvalue()


def test_cli_all_subcommands_fixtures_and_self_dogfood(tmp_path) -> None:
    clean_dir = REPO_ROOT / "testdata" / "clean"
    susp_dir = REPO_ROOT / "testdata" / "suspicious"
    custom_yar = REPO_ROOT / "examples" / "custom-rules.yar"
    sample_feed = REPO_ROOT / "examples" / "sample-ioc-feed.json"
    src_dir = REPO_ROOT / "src"

    # 1. version --json
    code, out, err = _run_cli("version", "--json")
    assert code == EXIT_OK, err
    ver = json.loads(out)
    assert ver["tool"] == "raksa-iocscan"
    assert ver["version"] == "0.1.0"
    assert ver["layer"] == "ioc-defense"

    # 2. rules --format json
    code, out, err = _run_cli("rules", "--format", "json")
    assert code == EXIT_OK, err
    rules_obj = json.loads(out)
    assert rules_obj["total"] == 20

    # 3. verify-yara valid & invalid
    code, out, err = _run_cli("verify-yara", "--rules", str(custom_yar), "--format", "json")
    assert code == EXIT_OK, err
    assert json.loads(out)["total_rules"] == 1

    bad_yar = tmp_path / "broken.yar"
    bad_yar.write_text('rule Bad { strings: $a = "x" condition: $nope }', encoding="utf-8")
    code, _, err = _run_cli("verify-yara", "--rules", str(bad_yar))
    assert code == EXIT_ERR
    assert "error:" in err

    # 4. Self-dogfood: src/ MUST score 100/100 (A+) with exit 0
    code, out, err = _run_cli("scan", "--path", str(src_dir), "--fail-on", "low", "--format", "json")
    assert code == EXIT_OK, f"stderr={err}\nout={out}"
    self_rep = json.loads(out)
    assert self_rep["posture"]["score"] == 100
    assert self_rep["posture"]["grade"] == "A+"
    assert self_rep["summary"]["total"] == 0

    # 5. Clean fixture -> 100/100 A+, exit 0 (positional path after flags too)
    code, out, err = _run_cli("scan", str(clean_dir), "--fail-on", "low", "--format", "table")
    assert code == EXIT_OK, err
    assert "100/100 (A+)" in out

    # 6. hash-manifest + check-hash
    manifest_file = tmp_path / "clean-manifest.json"
    code, _, err = _run_cli("hash-manifest", "--path", str(clean_dir), "--output", str(manifest_file))
    assert code == EXIT_OK, err
    code, out, err = _run_cli("check-hash", "--path", str(clean_dir), "--allowlist", str(manifest_file), "--fail-on", "low")
    assert code == EXIT_OK, err

    code, out, err = _run_cli("check-hash", "--path", str(susp_dir), "--hash-db", str(sample_feed), "--format", "json")
    assert code == EXIT_BREACH, err
    assert any(f["rule_id"] == "IOC-001" for f in json.loads(out)["findings"])

    # 7. Suspicious fixture with custom rules + IoC feed + SARIF / Markdown / NDJSON / Baseline
    sarif_file = tmp_path / "out.sarif"
    baseline_file = tmp_path / "base.json"
    code, out, err = _run_cli(
        "scan",
        str(susp_dir),
        "--rules",
        str(custom_yar),
        "--hash-db",
        str(sample_feed),
        "--ioc-feed",
        str(sample_feed),
        "--format",
        "sarif",
        "--output",
        str(sarif_file),
    )
    assert code == EXIT_BREACH, err
    sarif_obj = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_obj["version"] == "2.1.0"
    found_rules = {r["ruleId"] for r in sarif_obj["runs"][0]["results"]}
    assert {"IOC-001", "IOC-102", "IOC-202", "IOC-206", "IOC-301", "IOC-302", "IOC-303"} <= found_rules

    # Markdown & NDJSON formats
    code, md_out, _ = _run_cli("scan", str(susp_dir), "--format", "markdown")
    assert code == EXIT_BREACH
    assert "## Raksa IOCScan Security Report" in md_out

    code, nd_out, _ = _run_cli("scan", str(susp_dir), "--format", "ndjson")
    assert code == EXIT_BREACH
    assert len(nd_out.strip().splitlines()) >= 3

    # Write baseline then re-scan with --baseline -> exit 0
    code, _, _ = _run_cli(
        "scan",
        str(susp_dir),
        "--rules",
        str(custom_yar),
        "--hash-db",
        str(sample_feed),
        "--ioc-feed",
        str(sample_feed),
        "--write-baseline",
        str(baseline_file),
        "--fail-on",
        "none",
    )
    assert code == EXIT_OK
    code, out, _ = _run_cli(
        "scan",
        str(susp_dir),
        "--rules",
        str(custom_yar),
        "--hash-db",
        str(sample_feed),
        "--ioc-feed",
        str(sample_feed),
        "--baseline",
        str(baseline_file),
        "--fail-on",
        "low",
        "--format",
        "json",
    )
    assert code == EXIT_OK
    assert json.loads(out)["summary"]["total"] == 0

    # 8. inspect-binary, scan-yara, extract-iocs, unknown subcommand
    code, out, _ = _run_cli("inspect-binary", "--path", str(susp_dir / "masquerade.pdf"), "--format", "table")
    assert code == EXIT_BREACH
    assert "[binary] type=elf" in out

    code, out, _ = _run_cli("scan-yara", "--path", str(susp_dir), "--rules", str(custom_yar), "--format", "json")
    assert code == EXIT_BREACH
    assert any(f["rule_id"] == "IOC-102" for f in json.loads(out)["findings"])

    code, out, _ = _run_cli("extract-iocs", "--path", str(susp_dir / "suspicious_dropper.sh"), "--observables")
    assert code == EXIT_OK
    obs = json.loads(out)
    assert "198.51.100.77" in obs["ips"]
    assert "c2.example.invalid" in obs["domains"]

    code, _, _ = _run_cli("nonexistent-subcommand")
    assert code == EXIT_ERR


def test_mcp_stdio_lifecycle_all_7_tools() -> None:
    assert len(tool_definitions()) == 7

    clean_dir = str((REPO_ROOT / "testdata" / "clean")).replace("\\", "/")
    masq_file = str((REPO_ROOT / "testdata" / "suspicious" / "masquerade.pdf")).replace("\\", "/")
    custom_yar = str((REPO_ROOT / "examples" / "custom-rules.yar")).replace("\\", "/")
    sample_feed = str((REPO_ROOT / "examples" / "sample-ioc-feed.json")).replace("\\", "/")
    trigger_file = str((REPO_ROOT / "testdata" / "suspicious" / "custom_trigger.txt")).replace("\\", "/")
    dropper_file = str((REPO_ROOT / "testdata" / "suspicious" / "suspicious_dropper.sh")).replace("\\", "/")

    reqs = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        _call(3, "iocscan_list_rules", {"module": "yara"}),
        _call(4, "iocscan_scan_path", {"path": clean_dir}),
        _call(5, "iocscan_scan_yara", {"path": trigger_file, "rules_path": custom_yar}),
        _call(6, "iocscan_check_hash", {"path": trigger_file, "hash_db_path": sample_feed}),
        _call(7, "iocscan_inspect_binary", {"path": masq_file}),
        _call(8, "iocscan_extract_iocs", {"path": dropper_file, "ioc_feed_path": sample_feed}),
        _call(9, "iocscan_verify_yara", {"rules_path": custom_yar}),
    ]

    out = io.StringIO()
    serve_stdio(io.StringIO("\n".join(reqs) + "\n"), out)
    lines = out.getvalue().strip().splitlines()
    # 9 ID-bearing requests (notification returns no line)
    assert len(lines) == 9

    init_res = json.loads(lines[0])["result"]
    assert init_res["serverInfo"]["name"] == "raksa-iocscan"

    listed_tools = json.loads(lines[1])["result"]["tools"]
    assert len(listed_tools) == 7

    list_rules_txt = _extract_text(lines[2])
    assert json.loads(list_rules_txt)["total"] == 3

    clean_scan = json.loads(_extract_text(lines[3]))
    assert clean_scan["posture"]["score"] == 100
    assert clean_scan["posture"]["grade"] == "A+"

    yara_scan = json.loads(_extract_text(lines[4]))
    assert any(f["rule_id"] == "IOC-102" for f in yara_scan["findings"])

    hash_scan = json.loads(_extract_text(lines[5]))
    assert any(f["rule_id"] == "IOC-001" for f in hash_scan["findings"])

    bin_scan = json.loads(_extract_text(lines[6]))
    assert bin_scan["binary_metadata"]["file_type"] == "elf"
    assert any(f["rule_id"] == "IOC-202" for f in bin_scan["findings"])

    ioc_scan = json.loads(_extract_text(lines[7]))
    assert "198.51.100.77" in ioc_scan["observables"]["ips"]
    assert any(f["rule_id"] == "IOC-301" for f in ioc_scan["findings"])

    verify_res = json.loads(_extract_text(lines[8]))
    assert verify_res["valid"] is True
    assert verify_res["total_rules"] == 1


def _call(req_id: int, tool_name: str, arguments: dict) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
    )


def _extract_text(raw_line: str) -> str:
    res = json.loads(raw_line)["result"]
    assert res["isError"] is False, res
    return res["content"][0]["text"]
