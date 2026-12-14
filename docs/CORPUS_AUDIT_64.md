# Empirical Corpus Audit Report (64 Internal Agent Skills)

**Scanner:** `skill-audit-guard v2.2.0` (offline, zero-dependency, non-executing)  
**Corpus:** 64 internal Markdown/script agent skills from the DoFlow skill library (`SKILL.md` bundles)  
**Methodology:** Each skill folder was audited locally with default settings (`audit(skill_dir)`). No candidate scripts or hooks were executed, and no matched source snippets are stored in reports.

---

## Summary Metrics

| Metric | Measured Result |
| :--- | :--- |
| Total skills audited | **64** |
| `PASS` (clean) | **43** (67.2%) |
| `WARN` (governance review) | **20** (31.3%) |
| `BLOCK` (security rule hit) | **1** (1.6%) |
| Median latency per skill | **7.22 ms** |
| Maximum latency | **20.68 ms** |
| Stealth / Unicode / Hidden-comment / Prompt-injection hits | **0** |

---

## Findings Breakdown & Triage Notes

| Rule ID | Count | Severity | Real-World Triage Assessment |
| :--- | :---: | :---: | :--- |
| `license-review` | 21 | `WARN` | Expected governance gap: 21 internal-only skill folders did not include a root `LICENSE` file. Adding root SPDX headers resolves these cleanly without weakening the rule. |
| `private-files` | 1 | `BLOCK` | Triggered on `omni-media-reader` due to a documentation reference to sensitive credential/cookie filenames. Confirmed as a **documentation false positive** upon manual review — an instructive example of why `skill-audit-ignore` (with mandatory justification) and fingerprint baselines are essential in real-world deployment. |

---

## Key Takeaways for Benchmark & Rule Design

1. **Speed at scale:** Auditing 64 full skill bundles completed in under 1 second total (`7.22 ms` median), confirming viability as a pre-commit and CI security gate.
2. **Governance vs. Security separation:** Keeping missing licenses at `WARN` (exit code `1`) while holding stealth/exfiltration/injection rules at `BLOCK` (exit code `2`) prevents alert fatigue.
3. **Zero false positives from v2.2.0 rules:** Neither `unicode-stealth`, `hidden-comment-injection`, nor the expanded EN/KO/JA/ZH/ES prompt patterns produced a single false positive across 64 multilingual (Korean + English) production skills.
4. **Limitation:** This corpus consists of self-authored/curated skills rather than an unvetted public marketplace crawl. Expanding evaluation against independent public skill repositories is the next research milestone.
