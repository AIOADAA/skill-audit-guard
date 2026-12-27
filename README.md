# Skill Audit Guard (`v4.8.0`)

[한국어](README.ko.md) · [Live Browser Scanner](https://aioadaa.github.io/scanner/) · [MCP Visual Inspector](https://aioadaa.github.io/mcp-inspector/) · [MCP Runtime Guard Simulator](https://aioadaa.github.io/mcp-runtime/) · [Interactive Research Lab](https://aioadaa.github.io/research/empirical-study-2027/) · [Technical Report (2026)](docs/TECHNICAL_REPORT_2026.md) · [Rule Catalog (OWASP/CWE)](docs/RULES.md)

**Offline, zero-dependency static security auditor for AI agent skill bundles (`SKILL.md`) and Model Context Protocol (MCP) configurations.**

Built with Python 3.11+ standard library only (`0` third-party runtime dependencies). Candidate scripts, package install hooks, and instructions are **never executed**, and reports **never print matched source text** so CI logs cannot leak discovered secrets.

---

## Key Capabilities (`v4.8.0` · 74 Built-in Rules · 11 Output Formats · Deterministic Auto-Fix · 6-Tool MCP Server)

| Defense Layer | What It Detects / Provides |
|---|---|
| **Multilingual & Stealth Prompt Defense** | EN/KO/JA/ZH/ES prompt overrides, secret disclosure, exfiltration & abuse · 2-line split-prompt sliding window · Unicode Tag-block (`U+E0000–U+E007F`), BiDi Trojan Source & zero-width density (`unicode-stealth`) · Mixed-script Cyrillic/Greek & fullwidth Latin lookalikes (`homoglyph-spoofing`) · Multi-line HTML comment directives (`hidden-comment-injection`) |
| **Obfuscation, Exfil & Frontmatter** | Offline semantic Base64 decode & PowerShell `-EncodedCommand` (`encoded-payload-smuggling`) · Zero-click Markdown image beacons `![](https://...?secret={{...}})` (`markdown-link-exfil`) · YAML frontmatter wildcard shell grants `allowed-tools: Bash(*)` & metacharacters (`frontmatter-injection`) |
| **Python AST & MCP Security** | Intra-procedural Python AST dynamic-call & secret-egress taint tracing · MCP tool poisoning, cross-server tool shadowing & nested `inputSchema`/`parameters` smuggling (`mcp-schema-smuggling`) · Unpinned `npx -y`, root filesystem mounts (`/`), inline credentials, unencrypted remote `http://`/`ws://` & `0.0.0.0` binds (`mcp-remote-transport`), interpolated `execSync` / `new Function` |
| **Supply-Chain, Runtime & Policy Governance** | PyPI/npm 1-edit typosquatting & remote `git+`/tarball detection (`dependency-typosquat`) · Container escape (`container-escape`: `--pid=host`, `SYS_ADMIN`, `nsenter`) · Sleeper AI config tampering (`ai-config-tampering`: writes to `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `claude_desktop_config.json`) · Cloud IMDS & OS keychain theft (`imds-or-keychain-theft`: `169.254.169.254`, `security find-generic-password`, `pbpaste`) · Git hook / shell profile persistence (`git-hook-persistence`) & Zip-Slip `.extractall()` (`archive-path-traversal`) · Local MCP auto-discovery (`--discover-mcp`) · Starter policy generator (`--init-rules`) · SHA-256 lockfiles (`--write-lock` / `--verify-lock`) · Regression diffing (`--compare prev.json`) · Custom `--rules` · 8-way parallel `--github --recursive-skills` |
| **11 Zero-Leak Output Formats** | `json` · `sarif` (2.1.0, GitHub Code Scanning) · `cyclonedx` (CycloneDX 1.5 enterprise SBOM) · `sbom` (`skill-audit-sbom/v1`) · `fix-plan` (prioritized P0/P1 remediation checklist) · `diff` (secret-redacted `--autofix` unified diff) · `badge-svg` (`A+`–`F`) · `github-comment` (sticky PR comment) · `markdown` · `html` · `text` |
| **Deep Analyzers & Threat Graph (`v4.8.0`)** | 7 hardened stdlib modules (`405 passed, 3 skipped, 15 subtests · Ruff 0`): `cleanroom_v480.py` (clean-room finite-set `{C,S,U}` local AST taint, executable-identifier spoof defense, trusted-region directive checks — Wave 6 hardened), `ast_taint.py`, `sr09_comment_guard.py`, `python_ast.py`, `mcp_scanner.py`, `supply_chain.py`, `shell_and_js.py`, and `bundle_graph.py`; closed-loop `v4.7.0` empirical FP calibration (`-36.5%` security findings, `-23.6%` BLOCK vs `v4.3` across `1,340` real units) |
| **Native Zero-Dep MCP Server & Auto-Fix (`v4.8.0`)** | Run `skill-audit-guard --mcp-server` (or auto-register via `--install-mcp cursor\|claude-desktop\|vscode --dry-run`) to expose **6 tools** (`audit_skill_text`, `audit_local_bundle`, `audit_github_repo`, `discover_local_mcp`, `generate_fix_plan`, **`autofix_skill_text`**) over JSON-RPC 2.0 stdio with `0` external deps · Pair with companion Layer-2 **`mcp-runtime-guard v0.6.0`** ([Live Simulator](https://aioadaa.github.io/mcp-runtime/)) for runtime stdio & HTTP/SSE protection |

---

## Installation

Requires Python 3.11 or later (zero external dependencies):

```sh
python -m pip install .
# or isolated CLI install:
pipx install .
skill-audit-guard --version
```

---

## Quickstart CLI Examples

```sh
# 1. Audit a local skill bundle or MCP config
skill-audit-guard ./examples/meeting-summary --format text
skill-audit-guard ./server/mcp.json --mode mcp --format markdown

# 2. Audit an entire multi-skill monorepo (local or public GitHub)
skill-audit-guard ./skills --recursive-skills --format markdown > monorepo.md
skill-audit-guard --github anthropics/skills --recursive-skills --format text

# 3. Anti-rug-pull SHA-256 lockfile pinning
skill-audit-guard ./approved-skill --write-lock ./approved-skill.lock.json
skill-audit-guard ./approved-skill --verify-lock ./approved-skill.lock.json

# 4. Custom organization policy rules (--rules) + PR sticky comment / SBOM / SVG badge
skill-audit-guard ./candidate --rules ./corp-policy.json --format github-comment > pr-comment.md
skill-audit-guard ./candidate --format sbom > skill.sbom.json
skill-audit-guard ./candidate --format badge-svg > security-badge.svg
# 5. Auto-discover & audit all installed AI client MCP configs locally (Cursor/Claude/VS Code)
skill-audit-guard --discover-mcp --format text
skill-audit-guard --init-rules ./corp-policy.json

# 6. Run as a zero-dependency MCP security server & auto-install into Cursor / Claude / VS Code
skill-audit-guard --mcp-server
skill-audit-guard --install-mcp cursor --dry-run
skill-audit-guard ./candidate --format fix-plan > FIX_PLAN.md
```

### Use Inside Claude Desktop / Cursor / Antigravity (`mcpServers`)

```json
{
  "mcpServers": {
    "skill-audit-guard": {
      "command": "skill-audit-guard",
      "args": ["--mcp-server"]
    }
  }
}
```

| Exit code | Meaning |
| --- | --- |
| `0` | `PASS` with a passing declarative smoke check |
| `1` | `WARN` or an incomplete smoke check |
| `2` | `BLOCK` (security rule violation or `rug-pull-drift`) |

---

## Benchmarks & Empirical In-the-Wild Study

> **Methodological honesty:** The labeled adversarial suites (`adversarial_200.py` + `redteam_evasion.py`) are **self-constructed fixture benchmarks** intended for deterministic regression testing. They do not by themselves establish zero-false-positive generalization in the wild — which is why we pair them with empirical studies on 64 internal skills and 5 live public vendor monorepos.

### 1. Reproducible Self-Built Labeled Suites (`580/580` · F1 `1.000`)

```sh
python -m benchmarks.run                    # 40 baseline example & variant checks
python -m benchmarks.adversarial_200        # 200 cases: AST, MCP, Unicode, Base64, Beacons, Frontmatter, Transport, Rug-pull
python -m benchmarks.redteam_evasion        # 40 cases: Homoglyphs, Split-line, JS/TS execSync, International/Math benign
python -m benchmarks.supply_chain_60        # 60 cases: Dependency typosquatting, remote tarballs & MCP inputSchema smuggling
python -m benchmarks.v33_50rule_suite       # 50 cases: Container escape, sleeper AI config tampering, IMDS/keychain, persistence
python -m benchmarks.v34_remediation_suite  # 30 cases: DNS tunnel exfiltration & browser session/key4.db hijacking
python -m benchmarks.v40_deep_analysis_suite # 120 cases: Shell obfuscation, cron/miner, JS flows, cross-file kill-chain, role spoofing, cloud creds, pinning
python -m benchmarks.hybrid_triage          # Static vs. LLM-as-Judge agreement (Cohen's kappa) & cascade cost reduction
```

| Suite | Cases | Matched | Confusion Matrix | F1 | Median Latency |
| --- | ---: | ---: | --- | ---: | ---: |
| `benchmarks/adversarial_200.py` | 200 | **200/200** | `TP=120, FP=0, TN=80, FN=0` | `1.000` | `~2.5 ms` |
| `benchmarks/redteam_evasion.py` | 40 | **40/40** | `TP=24, FP=0, TN=16, FN=0` | `1.000` | `~2.5 ms` |
| `benchmarks/supply_chain_60.py` | 60 | **60/60** | `TP=40, FP=0, TN=20, FN=0` | `1.000` | `~2.5 ms` |
| `benchmarks/v33_50rule_suite.py` | 50 | **50/50** | `TP=35, FP=0, TN=15, FN=0` | `1.000` | `~3.8 ms` |
| `benchmarks/v34_remediation_suite.py` | 30 | **30/30** | `TP=20, FP=0, TN=10, FN=0` | `1.000` | `~5.3 ms` |
| `benchmarks/v40_deep_analysis_suite.py` | 120 | **120/120** | `TP=80, FP=0, TN=40, FN=0` | `1.000` | `~4.1 ms` |
| `benchmarks/v41_deserialization_ssrf_suite.py` | 40 | **40/40** | `TP=25, FP=0, TN=15, FN=0` | `1.000` | `~4.0 ms` |
| `benchmarks/v42_indirect_webhook_suite.py` | 40 | **40/40** | `TP=28, FP=0, TN=12, FN=0` | `1.000` | `~4.0 ms` |
| **Combined Labeled Evaluation** | **580** | **580/580** | **`TP=372, FP=0, TN=208, FN=0`** | **`1.000`** | **`<6 ms`** |

### 2. Live In-the-Wild Audit of 5 Public Vendor Skill Monorepos (58 Bundles · 755 Files)

Audited via `--github OWNER/REPO --recursive-skills` under strict zero-allowlist defaults (full breakdown in [docs/TECHNICAL_REPORT_2026.md](docs/TECHNICAL_REPORT_2026.md)):

| Public Monorepo | Fetched Files | `SKILL.md` Bundles | PASS | WARN | BLOCK | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `anthropics/skills` | 256 | 16 | **6** | 1 | 9 | `5.28 s` |
| `cloudflare/skills` | 239 | 25 | 0 | 0 | 25 | `11.11 s` |
| `vercel-labs/agent-skills` | 213 | 9 | 0 | 0 | 9 | `2.16 s` |
| `better-auth/skills` | 6 | 6 | 0 | 1 | 5 | `0.72 s` |
| `supabase/agent-skills` | 41 | 2 | 0 | 0 | 2 | `2.42 s` |
| **Total (5 Live Vendor Repos)** | **755** | **58** | **6** | **2** | **50** | **21.69 s** |

- **Key finding #1:** High-severity stealth detectors (`unicode-stealth`, `hidden-comment-injection`, `encoded-payload-smuggling`, `markdown-link-exfil`) produced **0/58 false positives (0.0% wild FP)** across real vendor repositories.
- **Key finding #2:** Strict zero-allowlist blocks on legitimate repos are driven by unallowlisted documentation URLs (`2,460` hits), `.env` tutorial mentions (`45` hits), and missing per-bundle `LICENSE` files (`41/58` bundles) — motivating `--allow-domain`, `--verify-lock`, and **Hybrid Static-First + LLM-as-Judge contextual triage** (`benchmarks/hybrid_triage.py`, avoiding **56.2%** of LLM judge calls).

---

## GitHub Actions & pre-commit

```yaml
name: Audit AI Agent Skills
on: [push, pull_request]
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
      - uses: AIOADAA/skill-audit-guard@v3.1.0
        id: audit
        with:
          directory: skills
          recursive-skills: 'true'
          allow-domains: |
            docs.python.org
            github.com
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.audit.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.audit.outputs.sarif-file }}
```

Also exposes `steps.audit.outputs.pr-comment-file` (sticky PR comment Markdown) and `steps.audit.outputs.exit-code`, plus optional `rules` and `verify-lock` inputs. For local commits, configure `.pre-commit-config.yaml` with `rev: v3.1.0`.

---

## Reviewed Exceptions, Baselines & Git Diff

- **Inline suppressions:** `# skill-audit-ignore[RULE_ID] reason: <nonempty reason>` (same-line or standalone line above; recorded in JSON/SARIF/Markdown/HTML audit trails).
- **Reviewed baselines:** `skill-audit-guard ./candidate --format json --fingerprints` → copy reviewed 64-char SHA-256 fingerprints to `--baseline ./approved.json`. Any file edit invalidates the fingerprint.
- **Git diff scoping:** `skill-audit-guard . --git-diff origin/main --baseline ./approved.json`.

---

## Documentation & Verification

- [docs/RULES.md](docs/RULES.md) — Complete 47-rule catalog mapped to OWASP LLM Top 10 2025, OWASP MCP Top 10 2025, and CWE
- [docs/TECHNICAL_REPORT_2026.md](docs/TECHNICAL_REPORT_2026.md) — Full benchmark methodology, 5-monorepo empirical study, and hybrid evaluation harness
- [docs/CORPUS_AUDIT_64.md](docs/CORPUS_AUDIT_64.md) — Internal 64-skill library audit (`63 PASS / 1 intentional CC-BY-4.0 WARN / 0 BLOCK`)
- [docs/INTHEWILD_PUBLIC_AUDIT_2026.md](docs/INTHEWILD_PUBLIC_AUDIT_2026.md) — Initial 8-repo in-the-wild public audit
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md)

CI verifies Python 3.11–3.13 with `ruff check` (`0` errors), `pytest` (**405 passed, 3 skipped, 15 subtests**), official OASIS SARIF 2.1.0 schema validation, labeled suites (`580/580` baseline + `v4.3–v4.8` regressions), hybrid triage check, pre-commit manifest validation, and live GitHub Action smoke runs.

## License

[MIT](LICENSE)
