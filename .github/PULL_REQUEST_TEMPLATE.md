## Summary
- Describe the rule, analyzer, reporter, or benchmark change.
- Confirm that candidate code is never executed and matched source lines are never printed in reports.

## Checklist
- [ ] `python -m ruff check` passes with 0 errors
- [ ] `python -m pytest` passes (including SARIF 2.1.0 schema checks)
- [ ] `python -m benchmarks.adversarial_200`, `benchmarks.redteam_evasion`, and `benchmarks.supply_chain_60` pass (`300/300`)
- [ ] New built-in rules are documented in `docs/RULES.md` and mapped in `RULE_GUIDANCE`, `RULE_STANDARDS`, and `RULE_CAPABILITY_DOMAIN`
- [ ] Zero third-party runtime dependencies added to `pyproject.toml`
