# Defensive Threat Model (`raksa-iocscan`)

`raksa-iocscan` inspects untrusted artifacts that could be adversarial or malformed. All parsers are designed defensively so analysis itself never executes untrusted code or destabilizes the host.

## Trust Boundaries & Mitigations

1. **Strict Static Analysis (Zero Target Execution & Zero Unsafe Deserialization)**:
   - Binaries, scripts, Office OOXML/OLE2 documents, PDFs, shortcuts, 7z/RAR/ZIP/TAR archives, and YARA rules are never executed or imported via Python `eval()`/`exec()`.
   - YARA `--rules-cache` files serialize exclusively to schema-versioned JSON (`raksa-yara-cache-v1`) verified by SHA-256 source fingerprints; Python `pickle` is never used.
   - Custom `.yar` conditions execute solely inside an explicit recursive-descent AST evaluator supporting bounded arithmetic, boolean logic, positional `at`/`in` checks, `pe.*`, `elf.*`, and `math.entropy()`.
2. **Resource Exhaustion & DoS Bounds**:
   - **File sizes**: Content reads respect configurable `max_file_size_mb` (default `50 MiB`), while hash calculation uses constant `64 KiB` streaming chunks.
   - **ASN.1 DER & Mach-O Slices (`static_analyzer.py`)**: PKCS#7 DER walking bounds tag lengths to certificate boundaries, enforces explicit TLV offsets, caps tree depth at `24` and node visits at `2048`. Universal Fat Mach-O slicing caps architecture headers at `16` (`1 <= nfat <= 16`) and checks each slice independently within buffer bounds.
   - **Deobfuscation (`deobfuscator.py`)**: Recursive static unfolding enforces `max_depth = 3`, `max_bytes = 256 KiB` per stage, SHA-256 stage deduplication, `max_stages = 12`, and `zlib`/`gzip` output truncation to stop compressed expansion bombs.
   - **Documents & Archives (`document_analyzer.py`, `archive_scanner.py`)**: Standard `.zip`/`.tar` inspection caps members (`500`), per-member uncompressed bytes (`20 MiB`), cumulative expansion (`50 MiB`), compression ratio (`100:1` over `1 MiB`), and depth (`2`). OOXML analysis enforces ZIP bounds (`300` entries, `10 MiB` entry, `25 MiB` total); OLE2 CFBF walking caps FAT reads (`64` FAT sectors) and uses a visited-sector set (`max_sectors = 256`) to stop cyclic FAT loops; 7z and RAR4/RAR5 block walkers cap parsed headers at `2 * max_members` and LEB128/7z vint widths at `8..10` bytes.
   - **Path traversal & symlinks**: `os.walk(..., followlinks=False)` skips directory symlinks; ZIP/TAR/7z/RAR and OOXML entries with `../`, rooted paths, or Windows drive letters trigger `IOC-401` and are never written to disk.
   - **MCP stdio framing**: Input lines are capped at `2 MiB` before JSON parsing.
3. **Network Egress, Watch Daemon & Hash-Only Threat Feeds**:
   - All network lookups and watch servers are disabled by default.
   - Online hash queries (`--online --online-provider ...`) transmit cryptographic hashes only (never raw samples) and validate `https://` URLs (localhost HTTP permitted only for integration tests) with `256 KiB` response caps.
   - `watch --webhook-url` validates endpoints up front using strict HTTPS requirements (`validate_intel_url`), and `--metrics-addr` serves read-only `/metrics` and `/healthz` responses cleanly without directory traversal or state mutation.
4. **Terminal Output & Governance Fail-Closed Guarantees**:
   - ANSI CSI/OSC escape sequences and C0 control bytes in filenames or metadata are stripped by `sanitize_terminal` before rendering `table` or `markdown`.
   - Policy waivers in `.iocscan.yml` fail closed (`exit 1`) without a written `reason` or once `expires_on` has passed.
