# Defensive Threat Model (`raksa-iocscan`)

`raksa-iocscan` inspects untrusted artifacts that could be adversarial or malformed. All parsers are designed defensively so analysis itself never executes untrusted code or destabilizes the host.

## Trust Boundaries & Mitigations

1. **Strict Static Analysis (Zero Target Execution)**:
   - Binaries, scripts, Office documents, PDFs, shortcuts, archives, and YARA rules are never executed or imported via Python `eval()`/`exec()`.
   - Custom `.yar` conditions execute solely inside an explicit recursive-descent AST evaluator supporting bounded arithmetic, boolean logic, positional `at`/`in` checks, `pe.imphash()`, and `math.entropy()`.
2. **Resource Exhaustion & DoS Bounds**:
   - **File sizes**: Content reads respect configurable `max_file_size_mb` (default `50 MiB`), while hash calculation uses constant `64 KiB` streaming chunks.
   - **Deobfuscation (`deobfuscator.py`)**: Recursive static unfolding enforces `max_depth = 3`, `max_bytes = 256 KiB` per stage, SHA-256 stage deduplication, `max_stages = 12`, and `zlib`/`gzip` output truncation to stop compressed expansion bombs.
   - **Documents & Archives (`document_analyzer.py`, `archive_scanner.py`)**: Standard `.zip`/`.tar` inspection caps members (`500`), per-member uncompressed bytes (`20 MiB`), cumulative expansion (`50 MiB`), compression ratio (`100:1` over `1 MiB`), and depth (`2`). OOXML package analysis enforces explicit ZIP caps (`300` entries, `10 MiB` entry, `25 MiB` cumulative) and blocks Zip Slip paths (`IOC-401`). PDF `#XX` name unescaping and `.lnk`/`.hta`/`.svg` string extraction inspect bounded byte windows without external parsers.
   - **Path traversal & symlinks**: `os.walk(..., followlinks=False)` skips directory symlinks; archive and OOXML entries with `../`, rooted paths, or Windows drive letters trigger `IOC-401` and are never written to disk.
   - **MCP stdio framing**: Input lines are capped at `2 MiB` before JSON parsing.
3. **Network Egress & Hash-Only Threat Feeds**:
   - All network lookups are disabled by default (`online=False`).
   - When `--online` is explicitly passed with `--intel-url` or `--online-provider` (`custom`, `malwarebazaar`, `threatfox`, `circl-nsrl`, `virustotal`), only cryptographic hash digests are transmitted (never raw files or filenames). URL validation requires `https://` (allowing `http://localhost` / `127.0.0.1` solely for local integration tests), and responses are bounded to `256 KiB` with disk TTL caching.
4. **Terminal Output & Governance Fail-Closed Guarantees**:
   - ANSI CSI/OSC escape sequences and C0 control bytes in filenames or metadata are stripped by `sanitize_terminal` before rendering `table` or `markdown`.
   - Policy waivers in `.iocscan.yml` fail closed (`exit 1`) without a written `reason` or once `expires_on` has passed.
