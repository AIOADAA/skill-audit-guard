# Changelog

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
