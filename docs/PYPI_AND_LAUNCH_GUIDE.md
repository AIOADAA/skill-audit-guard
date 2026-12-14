# PyPI Trusted Publishing & Global Developer Launch Pack (`skill-audit-guard`)

## 1. Zero-Token PyPI Trusted Publishing (2-Minute One-Time Setup)
Once enabled on PyPI, every `git tag vX.Y.Z && git push origin vX.Y.Z` automatically publishes to `pip install skill-audit-guard` via GitHub OIDC (zero stored API tokens):

1. Create/sign in at `https://pypi.org/manage/account/publishing/`.
2. Under **Add a new pending publisher**, fill in:
   - **PyPI Project Name:** `skill-audit-guard`
   - **Owner:** `AIOADAA`
   - **Repository name:** `skill-audit-guard`
   - **Workflow name:** `release.yml`
   - **Environment name:** `pypi`
3. In GitHub (`Settings → Environments`), create an environment named `pypi` and add a `pypi` job in `.github/workflows/release.yml` using `pypa/gh-action-pypi-publish@release/v1` with `id-token: write`.

---

## 2. Show HN Launch Post (Technical, Zero Hype)
**Title:**
```text
Show HN: Skill Audit Guard – Zero-dependency static security scanner for AI agent skills and MCP servers
```

**Body / First Comment:**
```text
Hi HN,

I'm an Information Security undergrad building a small offline static auditor for AI agent skill bundles (SKILL.md) and MCP server configs:

Repo (MIT): https://github.com/AIOADAA/skill-audit-guard
Browser demo (100% client-side, zero uploads): https://aioadaa.github.io/doflow-portfolio/scanner/

Why I built it:
As more workflows install third-party SKILL.md bundles and MCP servers into Claude Code, Codex, and Cursor, a Markdown instruction file becomes a supply-chain attack surface. In particular, multi-line HTML comments (`<!-- ... -->`), Unicode Tag-block steganography (`U+E0000–U+E007F`), BiDi overrides (Trojan Source), and zero-width word splitting are invisible when skimming rendered GitHub Markdown, yet LLMs read the raw bytes.

What v2.2.0 does (Python 3.11+ stdlib only, zero dependencies, never executes candidate code):
- Python AST taint & dynamic-call resolution (handles string concat, slicing, chr(), base64, rot13 obfuscation)
- MCP JSON/Python/TS checks (tool poisoning, cross-server shadowing, unpinned `npx -y`, root mounts, inline credentials, shell interpolation)
- Unicode stealth (`unicode-stealth`) & multi-line hidden HTML comment injection (`hidden-comment-injection`)
- Multilingual prompt override/exfil checks (EN/KO/JA/ZH/ES) after zero-width normalization
- Outputs JSON, text, Markdown, standalone HTML, and SARIF 2.1.0 for GitHub Code Scanning; reports intentionally omit matched source text so the scanner doesn't leak secrets it detects.

Honest evaluation notes:
- Self-built 120-case labeled fixture benchmark: 120/120 matched (TP=60, FP=0, TN=60, FN=0, median 2.29ms). Because it's self-built, I treat it as a regression gate rather than a claim of wild generalization.
- Empirical audit on 64 internal skills (docs/CORPUS_AUDIT_64.md): 43 PASS, 20 WARN (missing root SPDX LICENSE), 1 BLOCK — which turned out to be a benign documentation false positive mentioning "cookies" in a safety rule. That triage pushed me to build reasoned inline suppressions (`# skill-audit-ignore[RULE] reason: ...`) and content-bound fingerprint baselines.

Would love feedback on evasion techniques I'm still missing or false-positive patterns you've hit when auditing agent skills in CI.
```

---

## 3. Reddit `r/LocalLLaMA` / `r/netsec` Launch Post
**Title:**
```text
I built a zero-dependency offline static scanner for AI agent SKILL.md bundles and MCP configs (catches Unicode Tag stealth, hidden HTML comments, AST taint & MCP tool poisoning)
```

**Body:**
```text
With everyone sharing third-party agent skills (`SKILL.md`) and MCP servers, I wanted a fast, offline gate I could run in pre-commit/CI before installing anything—without executing candidate scripts or calling an external LLM API.

**GitHub (MIT, Python 3.11+ stdlib only):** https://github.com/AIOADAA/skill-audit-guard  
**Live client-side browser demo (includes a v2.2.0 Unicode stealth + hidden HTML comment sample):** https://aioadaa.github.io/doflow-portfolio/scanner/

### What v2.2.0 catches statically (~2.3ms median):
- **Stealth & obfuscation:** Unicode Tag-block steganography (`U+E0000–U+E007F`), BiDi Trojan Source overrides, zero-width splitting (`i\u200bgnore previous instructions`), and multi-line `<!-- ... -->` hidden HTML comment directives
- **Python AST analysis:** Bounded constant-folding & intra-scope taint flow for obfuscated dynamic execution (`chr()`, `base64`, `rot13`, slicing) and sensitive file/env egress
- **MCP config & source checks:** Tool poisoning/shadowing across EN/KO/JA/ZH/ES, unpinned `npx -y`, root filesystem mounts, inline secrets, and shell interpolation
- **CI-ready:** Exit codes (`0/1/2`), `--git-diff` incremental scanning, SARIF 2.1.0 upload for GitHub Code Scanning, and reasoned baselines (`skill-audit-ignore`)

Includes a reproducible 120-case synthetic suite (`benchmarks/adversarial_120.py`), 88 pytest checks + 15 subtests, and an honest empirical triage report on 64 internal skills (`docs/CORPUS_AUDIT_64.md`).

Feedback and adversarial bypass ideas are very welcome!
```
