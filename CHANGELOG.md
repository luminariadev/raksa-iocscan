# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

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
