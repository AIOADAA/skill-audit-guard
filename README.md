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
skill-audit-guard ./candidate --format text
skill-audit-guard ./candidate --format markdown > audit.md
skill-audit-guard ./candidate --format html > audit.html
skill-audit-guard ./candidate --allow-domain docs.python.org --format sarif > audit.sarif
skill-audit-guard ./server/mcp.json --mode mcp --format markdown
```

| Exit code | Meaning |
| --- | --- |
| `0` | PASS with a passing declarative smoke check |
| `1` | WARN or an incomplete smoke check |
| `2` | BLOCK |

JSON is the default and retains `verdict`, `score`, `findings`, `sha256`, `smoke_passed`, and `candidate`. SARIF 2.1.0 maps block findings to `error` and warnings to `warning`. SARIF paths are relative to the working directory for bundles under it and file URIs for bundles elsewhere.

Use `text` in a terminal, paste the Markdown severity and remediation tables into a pull request comment, or open the single HTML file directly in a browser. The HTML report is self-contained and works offline. A failed smoke check after a clean static audit produces a `smoke-check` warning in the human-readable formats and SARIF. Redirect reports to a location outside the audited directory.

The scanner checks for instruction overrides across English, Korean, Japanese, Chinese, and Spanish (with zero-width normalization), invisible Unicode tag-block / BiDi Trojan Source stealth (`unicode-stealth`), multi-line hidden HTML comment injections (`hidden-comment-injection`), private-file and credential access, shell channels, dynamic evaluation, hardcoded credential patterns, excess permissions, unregistered hosts, install hooks, and unlocked dependencies. It parses Python syntax and applies limits of 256 entries, 512 KiB per file, 4 MiB total, and 12 path levels. A passing bundle includes a recognized open-source license and a heading in `SKILL.md`. Source files also require a `smoke.json` manifest with declarative string checks. Review the report and bundle before use. A passing result covers the static checks performed.

See the [OWASP and CWE rule mapping](docs/RULES.md), [64-skill internal corpus audit](docs/CORPUS_AUDIT_64.md), [security reporting policy](SECURITY.md), and [contribution guide](CONTRIBUTING.md).

## Reviewed exceptions and baselines

Use `# skill-audit-ignore[RULE_ID] reason: <reason>` after a finding's source on the same line in Python or plain text/Markdown. A standalone directive applies to the next line. Hash-comment formats such as shell, TOML and YAML support standalone directives. Provide a nonempty reason and the exact rule ID. Review exception changes like code changes and keep credentials out of reasons.

Suppressed findings appear with their reason and origin in JSON, SARIF, and the human-readable reports. They do not contribute to the score or audit verdict. Incomplete scan, parse, and bundle-readiness checks still apply.

```sh
skill-audit-guard ./candidate --format json --fingerprints > audit.json
skill-audit-guard ./candidate --baseline ./approved-baseline.json
```

Copy only reviewed findings to the baseline's `findings` array. Each entry contains its 64-character `fingerprint` and can include a nonempty `reason`. Use the same scan root when creating and applying a baseline. Fingerprints bind to the relative path, rule, line, severity, and file contents. Text line endings are normalized so Windows and CI can share a baseline. An edit to the file invalidates its existing approvals. Keep the baseline outside the scanned bundle and load it from a trusted revision in PR checks.

## Scan a Git diff

```sh
base=$(git merge-base origin/main HEAD)
skill-audit-guard . --git-diff "$base" --baseline /path/to/approved-baseline.json
```

Git compares the base commit with the current tracked working tree. Make the base available locally in CI. A changed skill or MCP bundle is scanned as a unit to preserve its context. Other tracked paths are scanned individually, and files Git has never tracked are outside this comparison. A deleted bundle marker still triggers review when its directory remains. A pass applies to the reported scope.

## Python AST and MCP

`--mode auto` (default) detects supported MCP artifacts and retains skill checks for bundles with a root `SKILL.md`. `--mode skill` requires the usual skill bundle contract. `--mode mcp` inspects a directory or a single supported MCP config or server file without requiring a skill license or smoke manifest. MCP-only PASS means the static scan found a supported entry with zero findings.

Python inspection resolves bounded literal transformations and aliases and traces sensitive values to recognized network calls within a scope. A Python parser failure adds a line-specific warning, retains the legacy BLOCK, and allows scanning to continue. The MCP pass checks recognized JSON configs and Python, TypeScript, and JavaScript tool metadata for poisoning, shadowing, unsafe launch settings and shell argument handling. These are review signals for the artifacts provided.

## pre-commit

Add this to `.pre-commit-config.yaml` after the release ref is published. Use one entry per bundle and adjust its path and file filter.

```yaml
repos:
  - repo: https://github.com/AIOADAA/skill-audit-guard
    rev: v2.1.0
    hooks:
      - id: skill-audit-guard
        args: [skills/my-skill]
        files: ^skills/my-skill/
```

Run `pre-commit install`, then use `pre-commit run skill-audit-guard --all-files` to check the configured bundle immediately. The hook audits the whole directory when its filter matches and both WARN and BLOCK fail the hook. Add `always_run: true` to the hook configuration if you want it to run on every commit, including deletion-only changes.

## GitHub Actions

The composite action expects a checkout and Python 3.11 or later. It scans `directory` from the checkout root and accepts optional `allow-domains`, one hostname per line. It exposes `sarif-file` and `exit-code` before returning the audit status. The caller can upload the report to GitHub Code Scanning if the repository has Code Scanning access. Results without a source location remain in the SARIF report, and GitHub shows file alerts for results with a source location. [GitHub SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

This example uses the local action in this repository. To call it from another repository after release, replace `uses: ./` with `uses: AIOADAA/skill-audit-guard@v2.1.0` once that ref is published.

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
python -m benchmarks.adversarial_80
python -m benchmarks.adversarial_120
```

The [examples](examples/) include ten passing bundles. The benchmark checks each original and three local variants covering incomplete smoke checks, missing licenses, and unregistered domains. It reports 40 expected-outcome checks and the median and maximum audit time.

The 80-case benchmark adds 20 harmless AST resolver simulations with a test-only benign stand-in for an execution call, 10 simulated MCP metadata signals, and 10 benign multi-file MCP controls. The 120-case benchmark (`benchmarks/adversarial_120.py`) expands evaluation with 10 Unicode stealth / zero-width / BiDi evasion simulations, 10 multi-line hidden HTML comment & multilingual (JA/ZH/ES) prompt/MCP simulations, and 20 multilingual benign documentation controls. It reports Precision, Recall, F1 and median audit time. The metrics treat BLOCK as positive and describe this self-built labeled fixture suite; see [docs/CORPUS_AUDIT_64.md](docs/CORPUS_AUDIT_64.md) for empirical triage across 64 internal skills.

The [CI workflow](.github/workflows/ci.yml) runs on push and pull request for Python 3.11–3.13. It runs Ruff, pytest, both benchmarks, pre-commit manifest validation, and SARIF validation against the official schema. It also runs the composite action on instruction and source example bundles.

The [release workflow](.github/workflows/release.yml) runs when a `vMAJOR.MINOR.PATCH` tag matching the package version is pushed. It runs Ruff, pytest and the 80-case benchmark, then attaches the sdist, wheel and `SHA256SUMS` to the GitHub Release. To reproduce the package build locally, install `build` and run `python -m build`.

## License

[MIT](LICENSE)
