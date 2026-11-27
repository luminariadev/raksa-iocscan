# Defensive Threat Model (`raksa-iocscan`)

`raksa-iocscan` inspects untrusted artifacts that could be adversarial or malformed. All parsers are designed defensively so analysis itself never executes untrusted code or destabilizes the host.

## Trust Boundaries & Mitigations

1. **Strict Static Analysis (Zero Target Execution)**:
   - Binaries, scripts, archives, and YARA rules are never executed or imported via Python `eval()`/`exec()`.
   - Custom `.yar` conditions execute solely inside an explicit recursive-descent AST evaluator supporting bounded arithmetic, boolean logic, string hit counts, and bounds-checked integer reads.
2. **Resource Exhaustion & DoS Bounds**:
   - **File sizes**: Content reads respect configurable `max_file_size_mb` (default `50 MiB`), while hash calculation uses constant `64 KiB` streaming chunks.
   - **Archives**: In-memory inspection caps members (`500`), per-member uncompressed size (`20 MiB`), cumulative archive expansion (`50 MiB`), compression ratio (`100:1` over `1 MiB`), and recursion depth (`2`), stopping before full stream expansion on bomb hits (`IOC-402`).
   - **Path traversal & symlinks**: `os.walk(..., followlinks=False)` skips directory symlinks; archive entries with `../`, rooted paths, or Windows drive letters trigger `IOC-401` and are never written to disk.
   - **MCP stdio framing**: Input lines are capped at `2 MiB` before JSON parsing.
3. **Network Egress & Online Threat Feeds**:
   - All network lookups are disabled by default (`online=False`).
   - When `--online --intel-url <url>` is explicitly passed, URL validation requires `https://` (allowing `http://localhost` / `127.0.0.1` solely for local integration tests), and responses are bounded to `256 KiB` with disk TTL caching.
4. **Terminal Output & Governance Fail-Closed Guarantees**:
   - ANSI CSI/OSC escape sequences and C0 control bytes in filenames or metadata are stripped by `sanitize_terminal` before rendering `table` or `markdown`.
   - Policy waivers in `.iocscan.yml` fail closed (`exit 1`) without a written `reason` or once `expires_on` has passed.
