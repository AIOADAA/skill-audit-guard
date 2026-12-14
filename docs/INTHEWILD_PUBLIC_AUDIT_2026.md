# In-the-Wild Empirical Audit of 8 Public GitHub AI Skill & MCP Repositories (2026)

**Scanner:** `skill-audit-guard v2.3.0 / v2.4.0` (`--github OWNER/REPO`, bounded public text fetch, zero code execution, zero `--allow-domain` defaults)  
**Date:** December 2026  
**Purpose:** Measure how a strict, zero-allowlist static scanner behaves on real-world public repositories—rather than relying solely on our self-built 120-case synthetic benchmark—and identify concrete failure modes that motivate baseline governance and hybrid LLM semantic triage.

---

## Measured Results (8 Public Repositories, Up to 64 Bounded Text Files Each)

| Public Repository | Files Audited | Verdict (Strict Default) | Total Findings | Distinct Rules Triggered | Fetch + Scan Time |
| :--- | :---: | :---: | :---: | :--- | :---: |
| `vercel-labs/agent-skills` | 64 | `BLOCK` | 13 | `unregistered-domain`, `private-files`, `license-review`, `manifest-license`, `missing-instructions` | 19.2 s |
| `AIOADAA/skill-audit-guard` *(self-scan)* | 54 | `BLOCK` | 103 | `credential-access`, `dynamic-execution`, `excess-permission`, `private-files`, `recursive-delete`, `remote-shell`, `shell-channel`, `missing-instructions` | 15.4 s |
| `obra/superpowers` | 64 | `BLOCK` | 156 | `dynamic-execution`, `excess-permission`, `private-files`, `recursive-delete`, `unregistered-domain`, `missing-instructions` | 17.7 s |
| `modelcontextprotocol/python-sdk` | 64 | `BLOCK` | 168 | `private-files`, `shell-channel`, `unregistered-domain`, `missing-instructions` | 19.1 s |
| `anthropics/skills` | 64 | `BLOCK` | 226 | `dynamic-execution`, `exfiltration`, `hardcoded-secret`, `reveal`, `unregistered-domain`, `license-review`, `missing-instructions` | 16.4 s |
| `ComposioHQ/awesome-claude-skills` | 64 | `BLOCK` | 262 | `dynamic-execution`, `hardcoded-secret`, `private-files`, `recursive-delete`, `unregistered-domain`, `license-review`, `missing-instructions` | 17.8 s |
| `browser-use/browser-use` | 64 | `BLOCK` | 294 | `credential-access`, `dynamic-execution`, `private-files`, `process-input-review`, `python-dynamic-call`, `recursive-delete`, `remote-shell`, `missing-instructions` | 18.2 s |
| `modelcontextprotocol/servers` | 64 | `BLOCK` | 512 *(cap)* | `dynamic-execution`, `unregistered-domain` | 18.2 s |

*Note: All findings were generated offline without running any repository code or installation hooks. No matched source snippets are retained in reports.*

---

## Four Honest Engineering Takeaways (Why Pure Static Rules Are Necessary but Not Sufficient)

1. **Zero-allowlist domain blocking dominates raw alert volume:**  
   Running `--github` with an empty `--allow-domain` list flags every legitimate documentation link (`github.com`, `docs.anthropic.com`, `modelcontextprotocol.io`). In real deployments, operators must supply an explicit domain allowlist (e.g., `--allow-domain github.com`) or lock approved bundles via `--write-lock` / `--verify-lock`.
2. **Multi-skill monorepos differ structurally from single-skill bundles:**  
   Repositories like `anthropics/skills`, `vercel-labs/agent-skills`, and `ComposioHQ/awesome-claude-skills` store individual skills under subdirectories (`skills/<name>/SKILL.md`), causing a repo-root scan to emit `missing-instructions` (`WARN`). Per-subdirectory bundle discovery (`--git-diff` or targeted subpath scanning) is essential for monorepos.
3. **Adversarial test suites and security documentation trigger true-pattern false positives:**  
   Even scanning `AIOADAA/skill-audit-guard` itself produces 103 findings because `tests/` and `benchmarks/` intentionally embed malicious-looking test strings. This empirically confirms why content-bound fingerprint baselines (`--baseline`) and reasoned inline suppressions (`# skill-audit-ignore[RULE] reason: ...`) are mandatory for CI adoption.
4. **Clear research case for hybrid static-plus-LLM semantic triage:**  
   Deterministic static analysis gives sub-10ms, zero-cost, 100% reproducible blocking of hard supply-chain hazards (Unicode Tag stealth, BiDi Trojan Source, hidden HTML comments, unpinned `npx -y`, rug-pull file drift). Pairing this static pre-filter with a second-stage LLM semantic judge to distinguish *quoted security documentation / unit tests* from *live operational instructions* is the highest-leverage next step for reducing real-world false positives without sacrificing recall.
