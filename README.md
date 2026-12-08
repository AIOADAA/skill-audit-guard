# Skill Audit Guard

[한국어](README.ko.md)

Skill Audit Guard checks agent skill bundles offline using only the Python standard library. It reads bounded UTF-8 text and structured files. Candidate scripts, package hooks, and instructions are never executed, and reports omit matched source text.

## Installation

Requires Python 3.11 or later. From a checkout of this repository, use one of these commands:

```sh
python -m pip install .
pipx install .
```

Check the installed command with `skill-audit-guard --version`. You can also run `python skill_audit_guard.py` from the checkout.

## CLI and reports

```sh
skill-audit-guard ./examples/meeting-summary
skill-audit-guard ./candidate --allow-domain docs.python.org --format sarif > audit.sarif
```

| Exit code | Meaning |
| --- | --- |
| `0` | PASS with a passing declarative smoke check |
| `1` | WARN or an incomplete smoke check |
| `2` | BLOCK |

JSON is the default and retains `verdict`, `score`, `findings`, `sha256`, `smoke_passed`, and `candidate`. SARIF 2.1.0 maps block findings to `error` and warnings to `warning`. A failed smoke check after a clean static audit produces a `smoke-check` warning in SARIF. SARIF paths are relative to the working directory for bundles under it and file URIs for bundles elsewhere.

The scanner checks for instruction overrides in English and Korean, private-file and credential access, shell channels, dynamic evaluation, hardcoded credential patterns, excess permissions, unregistered hosts, install hooks, and unlocked dependencies. It parses Python syntax and applies limits of 256 entries, 512 KiB per file, 4 MiB total, and 12 path levels. A passing bundle includes a recognized open-source license and a heading in `SKILL.md`. Source files also require a `smoke.json` manifest with declarative string checks. Review the report and bundle before use. A passing result covers the static checks performed.

## GitHub Actions

The composite action expects a checkout and Python 3.11 or later. It scans `directory` from the checkout root and accepts optional `allow-domains`, one hostname per line. It exposes `sarif-file` and `exit-code` before returning the audit status. The caller can upload the report to GitHub Code Scanning if the repository has Code Scanning access. Results without a source location remain in the SARIF report, and GitHub shows file alerts for results with a source location. [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

This example uses the local action in this repository. To call it from another repository after release, replace `uses: ./` with `uses: AIOADAA/skill-audit-guard@v1.1.0` once that ref is published.

```yaml
name: Audit skill bundle
on: push
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v6
      - uses: actions/setup-python@v6
        with:
          python-version: '3.12'
      - uses: ./
        id: audit
        with:
          directory: examples/meeting-summary
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.audit.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.audit.outputs.sarif-file }}
```

## Development and benchmark

```sh
python -m pip install ".[test]"
python -m ruff check
python -m pytest
python -m benchmarks.run
```

The [examples](examples/) include ten passing bundles. The benchmark checks each original and three local variants covering incomplete smoke checks, missing licenses, and unregistered domains. It reports 40 expected-outcome checks and the median and maximum audit time.

## License

[MIT](LICENSE)