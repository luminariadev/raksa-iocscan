# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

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
