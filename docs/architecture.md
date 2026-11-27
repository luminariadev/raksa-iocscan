# Architecture Overview (`raksa-iocscan`)

`raksa-iocscan` implements Layer 5 (`ioc-defense`) of the Raksa Security Suite as a zero-mandatory-dependency Python `>=3.11` package and non-root container CLI + stdio MCP server.

## Component Layout

- `schema.py`: Raksa Finding Schema v1 (`schema_version = "1.0"`, `layer = "ioc-defense"`), deterministic posture scoring (`0-100`, `A+`..`F`), and the 20-rule `IOC-001`..`IOC-501` catalog with MITRE D3FEND mappings (`D3-FH`, `D3-AL`, `D3-FA`, `D3-FE`, `D3-BA`, `D3-PSA`, `D3-DA`, `D3-NCI`).
- `hash_engine.py`: Single-pass buffered streaming (`64 KiB` chunks) computing SHA-256, SHA-1, and MD5 digests; JSON/CSV/TXT hash DB matching (`IOC-001`, `IOC-002`), SHA-256 allowlist baseline generation/checking (`IOC-003`), and optional HTTPS/localhost hash lookup with a 6-hour disk TTL cache.
- `yara_engine.py` & `builtin_rules.py`: Pure-Python `.yar`/`.yara` lexer, pattern compiler (ASCII/wide/nocase/fullword literals, hex wildcards/jumps/alternations, byte regexes), and recursive-descent AST condition evaluator (`uint16`/`uint32`, `filesize`, `N of ($*)`, `#id`, `@id`), plus an optional `yara-x` backend flag.
- `static_analyzer.py`: Pure-Python magic-byte detector, masquerading check (`IOC-202`), PE32/PE32+ header/section/import/hardening parser (`IOC-201`, `IOC-203`..`IOC-205`), ELF32/ELF64 program/section header parser, Mach-O 32/64 segment inspector, Shannon entropy analyzer, and script obfuscation/dropper detector (`IOC-206`).
- `ioc_extractor.py`: Printable ASCII and UTF-16LE string extractor, defanged indicator normalizer (`[.]`, `hxxp://`), observable filter eliminating version-number and private/loopback noise, STIX 2.1 / JSON / CSV / TXT feed matcher (`IOC-301`, `IOC-302`), and behavioral URL/persistence checks (`IOC-303`, `IOC-304`).
- `archive_scanner.py`: Bounded in-memory ZIP (`zipfile`) and TAR/TGZ (`tarfile`) inspector enforcing path-traversal blocking (`IOC-401`), decompression size/ratio bomb limits (`IOC-402`), member caps (`500`), and nested depth (`<= 2`) forwarding to per-member inspection (`IOC-403`).
- `scanner.py`: Deterministic file discovery (`followlinks=False`) and `ThreadPoolExecutor` orchestration feeding `policy.py` (`.iocscan.yml` fail-closed waivers, `IOC-501` custom regex rules, SHA-256 baselines) and `report.py` (`table`, `json`, `sarif`, `markdown`, `ndjson`).
- `mcp_server.py`: Line-bounded (`2 MiB`) stdio JSON-RPC 2.0 server exposing 7 defensive tools for IDE and AI agent workflows.
