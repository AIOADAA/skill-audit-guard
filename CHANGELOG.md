# Changelog

## v2.1.0

- Added reasoned inline suppressions and reviewed fingerprint baselines with report audit trails.
- Added `--git-diff` to scan changed tracked paths and complete affected bundles.
- Added a tag-triggered GitHub Release workflow that validates the code, builds sdist and wheel, and attaches SHA-256 checksums.

## v2.0.0

- Added bounded Python AST resolution and intra-scope sensitive data flow analysis.
- Added MCP configuration and source checks with `--mode auto|skill|mcp`.
- Preserved the five output formats, exit codes, and original 40-case benchmark. A syntax failure now includes a warning with its location while preserving the legacy BLOCK.
- Added an 80-case synthetic benchmark and OWASP LLM, OWASP MCP, and CWE mappings.

## v1.2.0

- Added terminal text, PR-ready Markdown, and self-contained HTML report formats.
- Preserved default JSON, SARIF 2.1.0, and audit exit codes.
- Added a shareable pre-commit hook and push/PR CI across Python 3.11–3.13 with benchmark, SARIF schema, and composite action checks.
- Documented every report rule with OWASP LLM Top 10 and CWE references and added security and contribution guidance.

## v1.1.0

- Added SARIF 2.1.0 output through `--format sarif` and a `--version` command.
- Added a composite GitHub Action that writes SARIF and exposes the audit exit code.
- Documented pip and pipx installation and GitHub Code Scanning setup in English and Korean.
- Added ten passing example bundles, SARIF regression tests, and a 40-case benchmark.

## v0.1.0 ? 2026-12-08

- Initial MIT release of the bounded offline static audit CLI.
- Added JSON verdicts with content digest, rule findings, and declarative smoke status.
- Added Korean and English instruction-risk detection and checks for private files, credential patterns, shell execution hazards, dependencies, and install hooks.
- Documented that candidate instructions and executable files are never run by the scanner.
