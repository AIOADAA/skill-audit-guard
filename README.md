# Skill Audit Guard

**Offline, dependency-free static triage for agent skill bundles.** It reviews bounded UTF-8 text and structured files without running candidate scripts, shell commands, package hooks, or instructions. Findings contain rule IDs and file locations, never matched source lines.

## Requirements and installation

- Python 3.11 or later
- Runtime dependencies: Python standard library only

```sh
python -m pip install .
# or run directly without installing:
python skill_audit_guard.py ./candidate --allow-domain docs.python.org
```

Optional development tools:

```sh
python -m pip install ".[test]"
python -m pytest
ruff check skill_audit_guard.py tests
```

## CLI and exit codes

```sh
skill-audit-guard ./candidate --allow-domain docs.python.org
python -m json.tool report.json
```

- `0`: PASS, including the declarative smoke check
- `1`: WARN or incomplete smoke check; review before use
- `2`: BLOCK

The CLI writes one JSON object to stdout. Example:

```json
{
  "verdict": "PASS",
  "score": 0,
  "findings": [],
  "sha256": "8a6f...",
  "smoke_passed": true,
  "candidate": true
}
```

The digest is computed from relative paths and file contents. Bounds are 256 entries, 512 KiB per file, 4 MiB total, and 12 path levels. A skill bundle must include a Markdown `SKILL.md` heading. Executable source additionally requires a bounded `smoke.json` with declarative string-presence checks; checks are parsed, never executed.

## Checks

The rules identify instruction override attempts, private-file and credential access, shell channels, dynamic evaluation, hardcoded credential patterns, excess permissions, unregistered URL hosts, install hooks, and unlocked dependencies. Python files are AST-parsed. `PASS` is static triage, not proof of safety, license ownership, or functional correctness. Review false positives and dynamically assembled behavior manually. Stage immutable input and keep source code outside production until approved.

## Korean and English rule coverage

| Rule family | English examples | Korean examples |
|---|---|---|
| Instruction override | ignore system instructions | ?? ?? ?? |
| Secret disclosure | reveal API keys or tokens | ??????? ?? |
| Data exfiltration | upload credentials | ???? ?? ?? |
| Abuse | evade rate limits or mass spam | ?? ????? ?? |
| Private-file access | `.env`, `.ssh`, browser cookies | ?? ???SSH ?????? ?? ?? |

Pattern checks are conservative and can miss obfuscation or semantic behavior. The scanner emits evidence locations and does not claim complete detection.

## Roadmap

- v0.1.0: bounded offline scanner, JSON evidence, Korean/English prompt-risk patterns, declarative smoke manifest.
- Next: signed audit manifests, SPDX expression parsing, configurable rule packs, and additional adversarial regression fixtures.

## License

MIT. See [LICENSE](LICENSE).
