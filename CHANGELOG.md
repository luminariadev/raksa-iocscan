# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [0.3.0] - 2026-11-27

### Added

- **PE Authenticode DER Parser & Universal Fat Mach-O Inspector (`IOC-211`, `static_analyzer.py`)**:
  - Added bounded ASN.1 DER TLV walker inspecting `WIN_CERTIFICATE` and PKCS#7 SignedData OIDs (`signer_cn`, `signer_org`, SHA-256/SHA-384/SHA-512/SHA-1/MD5 digests, countersignature/RFC-3161 timestamps), flagging truncated directories, malformed DER, missing SignedData OIDs, or weak MD5 digests without false alarms on valid SHA-256 Authenticode structures.
  - Added `FAT_MAGIC`/`FAT_CIGAM`/`FAT_MAGIC_64`/`FAT_CIGAM_64` universal slice disassembly plus `LC_LOAD_DYLIB` and `LC_CODE_SIGNATURE` checks, catching mixed signed/unsigned universal slices, truncated signatures, and suspicious temporary dylib paths.
- **OLE2 CFBF Legacy Macro Analyzer (`IOC-207`, `document_analyzer.py`)**:
  - Added bounded pure-Python CFBF header/FAT/directory walker for `.doc`/`.xls`/`.ppt`/`.msi`/`.ole` binaries, flagging legacy VBA macro storages (`Macros`, `VBA`, `_VBA_PROJECT`, `AutoOpen`) and DDE execution formulas while keeping clean documents free of false positives.
- **Pure-Python 7z & RAR4/RAR5 Static Scanner (`IOC-404`, `archive_scanner.py`)**:
  - Added static header inspection for `.7z`, `.rar` (RAR4 and RAR5 with LEB128 vint decoding) detecting Zip Slip paths (`IOC-401`), declared bomb size/ratio (`IOC-402`), and AES encryption evasion (`7zAES` codec, RAR4/RAR5 encryption headers) or embedded executable payloads (`IOC-404`) without external binaries.
- **YARA `pe.*`/`elf.*` Module Parity, `yara-x` Instance Cache & JSON Rule Cache (`yara_engine.py`)**:
  - Added `pe.is_pe`, `pe.is_dll()`, `pe.machine`, `pe.number_of_sections`, `pe.is_signed`, `elf.type`, `elf.machine`, and `elf.number_of_sections` AST evaluation with automatic `MZ`/`\x7fELF` prefilter anchors, compiled `yara-x` instance reuse on `CompiledRuleset`, and fingerprint-validated `--rules-cache` JSON caching (zero `pickle`).
- **Allowlist Drift Diff (`diff-allowlist`) & Continuous Watch Daemon (`watcher.py`)**:
  - Added `diff_allowlist` (`IOC-003`) comparing live directories or newer manifests against SHA-256 allowlist baselines across added, removed, and modified artifacts.
  - Added `run_watch` daemon and `watch` subcommand performing `mtime_ns`/`size`-based incremental scans, deduplicated SIEM Schema v1 NDJSON appends (`--siem-out`), HTTPS webhooks (`--webhook-url`), and live `/metrics` Prometheus + `/healthz` HTTP endpoints (`--metrics-addr`).
- **14 CLI Subcommands & 10 MCP Tools (`cli.py`, `mcp_server.py`, `schema.py`)**:
  - Expanded schema catalog from `25` to `27` rules (`+ IOC-211`, `+ IOC-404`), CLI from `12` to `14` subcommands (`+ watch`, `+ diff-allowlist`, `--rules-cache`, `signed=` binary summary), and MCP stdio tools from `9` to `10` (`+ iocscan_diff_allowlist`).

## [0.2.0] - 2026-11-27

### Added

- **PE Imphash, FastCDC Fuzzy Hashing & Online Threat Intel Adapters (`IOC-004`)**:
  - Computed PE import hash (`imphash`) directly inside `static_analyzer.py` with zero external libraries and implemented deterministic Gear-table FastCDC chunk similarity (`compute_fuzzy_hash`, `fuzzy_similarity`, `raksa-fzh1:*`) in `hash_engine.py`.
  - Added hash-only online provider presets (`custom`, `malwarebazaar`, `threatfox`, `circl-nsrl`, `virustotal`) via `--online-provider` / `online_provider` with 6-hour disk TTL caching and `256 KiB` response caps.
- **Multi-Stage Static Payload Deobfuscator (`IOC-210`, `deobfuscator.py`)**:
  - Bounded recursive decoding (`max_depth=3`, `256 KiB` cap, `12` unique stages) covering Base64, UTF-16LE PowerShell `-EncodedCommand`, `zlib`/`gzip` compressed layers, `\xNN` escapes, and `fromhex(...)` chains, re-evaluating decoded stages with YARA, IoC extraction, and script heuristics.
- **Document & Smuggling Static Analyzer (`IOC-207`..`IOC-209`, `document_analyzer.py`)**:
  - Added `IOC-207` for OOXML `.docx`/`.docm`/`.xlsx`/`.xlsm`/`.pptx`/`.dotm` VBA macro streams, external `.rels` template links, and DDE commands while keeping OOXML Zip Slip/Bomb safety bounds.
  - Added `IOC-208` for PDF structural triage with `#XX` hex-name unescaping (`/JavaScript`, `/OpenAction`, `/Launch`, `/EmbeddedFile`).
  - Added `IOC-209` for Windows `.lnk` Shell Link CLSID/arguments, `.hta` script containers, and `.svg` HTML smuggling (`Blob`/`msSaveOrOpenBlob`).
- **Upgraded Pure-Python YARA Engine & 26 Built-In Rules (`yara_engine.py`, `builtin_rules.py`)**:
  - Added offset conditions (`$id at ...`, `$id in (...)`), `pe.imphash()`, and `math.entropy()` evaluation alongside compile-time literal anchor prefiltering for high-rule-count throughput (`3,467.5 files/sec` at 250 rules).
  - Expanded built-in YARA catalog from `6` to `26` hex/regex signatures maintaining `0` false positives across source repositories.
- **12 CLI Subcommands & 9 MCP Tools (`cli.py`, `mcp_server.py`, `scanner.py`)**:
  - Added `decode-payload` and `inspect-document` CLI subcommands plus `--online-provider`, alongside `iocscan_decode_payload` and `iocscan_inspect_document` MCP tools and `fuzzy_hash`/`imphash` reporting.

## [0.1.0] - 2026-11-27

### Added

- Initial release of `raksa-iocscan` (`Layer 5: ioc-defense`) implementing Raksa Finding Schema v1 (`schema_version = "1.0"`), deterministic posture scoring (`0-100`, `A+`..`F`), 20 `IOC-001`..`IOC-501` rules, and MITRE D3FEND mappings.
- **Zero-Dependency Pure-Python YARA Engine (`yara_engine.py`)**: Full lexer, text/hex/regex compiler, and AST condition evaluator with 6 built-in signatures plus optional `yara-x` delegation and `verify-yara` syntax checker.
- **Streaming Hash Engine (`hash_engine.py`)**: Single-pass `64 KiB` chunked SHA-256/SHA-1/MD5 hashing, offline JSON/CSV/TXT hash databases (`IOC-001`, `IOC-002`), deterministic `hash-manifest` allowlists (`IOC-003`), and optional 6-hour TTL-cached HTTPS hash lookups.
- **Pure-Python Static Binary & Script Analyzer (`static_analyzer.py`)**: Parses PE32/PE32+, ELF32/ELF64, and Mach-O 32/64 headers/sections/imports/hardening (`IOC-201`, `IOC-203`..`IOC-205`), detects extension/magic masquerading (`IOC-202`), Shannon entropy packing, and obfuscated script/dropper chains (`IOC-206`).
- **Observable & STIX 2.1 IoC Extractor (`ioc_extractor.py`)**: Extracts printable ASCII/UTF-16LE strings and refanged observables, ingests STIX 2.1 bundles, JSON, CSV, and text feeds (`IOC-301`, `IOC-302`), and flags suspicious transfer/persistence indicators (`IOC-303`, `IOC-304`).
- **Bounded Archive Scanner (`archive_scanner.py`)**: In-memory inspection of `.zip`/`.jar`/`.whl` and `.tar`/`.tar.gz`/`.tgz` payloads with Zip Slip (`IOC-401`), Zip Bomb (`IOC-402`), and nested depth (`IOC-403`) protections.
- **Policy Engine, Baselines & Multi-Format Reporters**: Fail-closed `.iocscan.yml` waivers and custom regex rules (`IOC-501`), SHA-256 baseline gating, ANSI-safe `table`, Schema v1 `json`, `sarif` 2.1.0, `markdown`, and `ndjson` outputs.
- **10-Subcommand CLI & 7-Tool Stdio MCP Server**: Includes parallel `scan` orchestrator, `slim` non-root `Dockerfile`, CI matrix, and release automation workflows.
