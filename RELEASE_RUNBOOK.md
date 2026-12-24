# Release & Handoff Runbook (`skill-audit-guard`)

Purpose: Document repeatable verification, release, and rollback procedures so another maintainer can reproduce any release without relying on implicit context.

## 1. Pre-Release Checks
```bash
git status
python -m pytest -q
ruff check .
```
- Verify zero Ruff issues and record the exact pytest pass count + subtests + benchmark denominator separately (never mix test counts with CI matrix job counts).

## 2. Tag & Publish
1. Bump version in `pyproject.toml` and `skill_audit_guard.py`.
2. Update `CHANGELOG.md` with rule additions, calibrations, and any known false-positive or recall trade-offs.
3. Verify build artifacts (`python -m build`) and run CLI smoke tests (`--format json`, `--format sarif`, `--autofix --dry-run`).
4. Tag cleanly and publish only after explicit review:
   ```bash
   git tag -a vX.Y.Z -m "Release vX.Y.Z"
   git push origin main --tags
   ```

## 3. Rollback & Policy Safety
- Hold any default rule calibration that removes a previously reviewed true-positive BLOCK signal.
- If a regression appears after release, revert the single rule change, add a minimal synthetic fixture test, and publish a patch release.
- Keep `docs/` and historical benchmark snapshots pinned to their exact original commit SHAs.
