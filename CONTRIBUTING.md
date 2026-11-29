# Contributing to raksa-iocscan

Thank you for your interest in contributing to `raksa-iocscan` (Layer 5 (ioc-defense))!

## Getting Started

1. Questions or feature ideas? Start a thread in [GitHub Discussions](https://github.com/luminariadev/raksa-iocscan/discussions) or open an issue using our templates.
2. Fork the repository and create a topic branch from `main`.
3. Run the full verification suite locally before opening a Pull Request:

```bash
python -m pytest -q
```

## Guidelines

- Keep all files formatted with pure LF (`\n`) line endings.
- Include unit/integration tests for new rules, CLI flags, or MCP tools (preserving explicit 4-hint MCP annotations).
- Never include real credentials or live attack targets in fixtures; use synthetic RFC 5737 / TEST-NET addresses and dummy literals.
- Pair programming? Include a `Co-authored-by: Name <email>` trailer in your commit message so GitHub credits both contributors.

## Security Issues

Do not open public issues for security vulnerabilities. Use [GitHub Security Advisories](https://github.com/luminariadev/raksa-iocscan/security/advisories/new).
