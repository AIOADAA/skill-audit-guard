# Contributing

## Run the checks

```sh
python -m pip install ".[test]"
python -m ruff check
python -m pytest
python -m benchmarks.run
pre-commit validate-manifest .pre-commit-hooks.yaml
```

CI runs these checks on Python 3.11, 3.12, and 3.13. To include SARIF schema validation locally, save the published OASIS schema and set `SKILL_AUDIT_SARIF_SCHEMA` to its path before running pytest. [SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)

## Change a rule or reporter

- Preserve existing rule IDs, default JSON fields, and exit codes. Explain contract changes in the changelog.
- Pair rule changes with synthetic positive and benign cases. State the expected finding and why the benign case should pass. Keep real credentials and candidate source out of fixtures.
- Document changes in [the rule catalog](docs/RULES.md) and update fixed remediation text when a finding changes.
- Render untrusted report values as text and test that markup in paths stays inert. Keep candidate content out of report snippets.
- Report security defects through the private channel in the [security policy](SECURITY.md).
