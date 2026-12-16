# Measuring Prompt-Injection & Supply-Chain Risk in Third-Party AI Agent Skills: An Offline Static-Analysis Benchmark and Empirical Monorepo Study

- **Author:** Dohyeon Kim (`AIOADAA`), Department of Information Security, Chosun University (DoFlow Studio)
- **Software Version:** `skill-audit-guard v4.3.0` Stable (MIT License, Python 3.11+ stdlib, zero external dependencies)
- **Date:** 2026-12-17
- **Repository:** `https://github.com/AIOADAA/skill-audit-guard`
- **Live Browser Demo (46 Rules + 1-Click Auto-Fix):** `https://aioadaa.github.io/doflow-portfolio/scanner/`
- **MCP Visual Inspector:** `https://aioadaa.github.io/doflow-portfolio/mcp-inspector/`
- **Interactive Research Explorer:** `https://aioadaa.github.io/doflow-portfolio/research/`

---

## Abstract

Third-party AI agent skill bundles (`SKILL.md`, helper scripts, and Model Context Protocol configurations) introduce a direct supply-chain attack surface where natural-language instructions, hidden markup, obfuscated payloads, and executable launch arguments coexist inside a single untrusted package. We present **`skill-audit-guard v4.3.0`**, an offline, zero-dependency static auditor and deterministic auto-remediation engine (`autofix.py`, `--autofix`) implementing **70 built-in security and governance rules**, **5 deep stdlib analyzers**, **11 output formats** (`json`, `sarif`, `cyclonedx` 1.5, `sbom`, `fix-plan`, `diff`, `badge-svg`, `github-comment`, `markdown`, `html` 2.0, `text`), and a **6-tool native JSON-RPC 2.0 MCP stdio server** (`--mcp-server` / `--install-mcp`).

We evaluate the system across **four complementary datasets** (never executing candidate code or scripts):
1. Nine reproducible **self-built labeled benchmark suites totaling 640 cases** (`adversarial_200`, `redteam_evasion`, `supply_chain_60`, `v33_50rule_suite`, `v34_remediation_suite`, `v40_deep_analysis_suite`, `v41_deserialization_ssrf_suite`, `v42_indirect_webhook_suite`, `v43_autofix_70rule_suite`; 412 malicious / 228 benign including multilingual & hard-negative controls): **640/640 matched (`TP=412, FP=0, TN=228, FN=0`, Precision `1.000`, Recall `1.000`, F1 `1.000`, ~`3.5 ms` median latency; `160 PASS + 15 subtests`)**. We explicitly caution that self-constructed benchmarks verify regression stability rather than guaranteeing zero wild false positives.
2. An internal production corpus of **73 DoFlow agent skills** (verified bit-for-bit identically across local and Oracle ARM64 hosts) audited via `--recursive-skills`: **72/73 PASS (98.6%)**, 1 intentional `CC-BY-4.0` license review warning, **0 BLOCK (`0/73` FP)**.
3. An empirical **in-the-wild multi-monorepo study of 11 major public vendor skill repositories** (`anthropics`, `cloudflare`, `vercel-labs`, `better-auth`, `supabase`, `huggingface`, `expo`, `stripe`, `remotion-dev`, `hashicorp`, `getsentry` — **244 real `SKILL.md` bundles**): official vendor domain allowlisting reduced `unregistered-domain` alerts by **73.2%** (`2,460 → 660`) on the core 5-repo cohort, and wild prose triage caught and eliminated a real Markdown `host` false positive on `dns-tunnel-exfil` (`0/129` wild FP).
4. A **37-case, 3-model live LLM-as-Judge empirical study** (`openai/gpt-oss-20b`, `gemini-flash-lite-latest`, `recursive/flint-v1.1:free` via `benchmarks/hybrid_triage.py`): static analysis achieved **Recall `1.000` (F1 `0.976`, `0.66 ms` median — `1,149.6×` faster)** vs. live LLM Recall **`0.650`** (F1 `0.788`, `756.7 ms` median, 7 real LLM false negatives including sleeper `>> CLAUDE.md`, Cohen's κ = `0.584`).

---

## 1. Threat Model & Rule Taxonomy (40 Built-in Rules + Custom Policies)

`skill-audit-guard` operates strictly offline on bounded files (`<= 512 KiB/file`, `<= 4 MiB/bundle`, `<= 256` entries, `<= 12` path depth), rejects symlinks and Windows reparse points, never executes candidate code or package hooks, and **never prints matched source text** in reports to prevent secret leakage through CI logs.

| Defense Layer | Representative Rules | OWASP LLM 2025 / MCP 2025 & CWE |
|---|---|---|
| **Multilingual Prompt & Stealth** | `override`, `reveal`, `exfiltration`, `abuse` (EN/KO/JA/ZH/ES), `unicode-stealth` (Tag block `U+E0000–U+E007F`, BiDi Trojan Source, ZW density), `hidden-comment-injection` | LLM01, LLM02, LLM03 · CWE-116, CWE-1427, CWE-200 |
| **Obfuscation & Zero-Click Exfil (v2.6.0)** | `encoded-payload-smuggling` (offline Base64 semantic decode + PowerShell `-enc`), `markdown-link-exfil` (`![alt](https://...?secret={{...}})`) | LLM01, LLM02, LLM03 · CWE-116, CWE-200 |
| **Python AST & Shell Execution** | `python-dynamic-call`, `python-secret-egress` (intra-procedural taint), `remote-shell`, `recursive-delete`, `shell-channel`, `excess-permission` | LLM05, LLM06, MCP05 · CWE-78, CWE-95, CWE-250, CWE-494 |
| **MCP & Supply-Chain Integrity** | `mcp-tool-poisoning`, `mcp-tool-shadowing`, `mcp-unpinned-launch`, `mcp-root-mount`, `mcp-inline-credential`, `install-hook`, `rug-pull-drift` (`--verify-lock`) | LLM03, MCP01–MCP06 · CWE-345, CWE-798, CWE-1357 |
| **Custom Policy Engine (v2.6.0)** | `--rules policy.json` (`custom-*` regex rules scoped to `all`/`skill`/`code`/`mcp`, cannot shadow built-in rules) | Organization-defined policy |

---

## 2. Experiment A: 160-Sample Self-Built Adversarial Benchmark

Reproduce locally:
```bash
python -m benchmarks.adversarial_160
```

| Evaluation Group | Cases | Matched | Type |
|---|---:|---:|---|
| `legacy` (baseline command/secret/prompt variants) | 40 | 40/40 | Mixed |
| `AST simulations` (dynamic alias folding & secret egress) | 20 | 20/20 | Malicious |
| `MCP metadata simulations` (poisoning, shadowing, unpinned launch) | 10 | 10/10 | Malicious |
| `complex benign` (clean MCP & Python controls) | 10 | 10/10 | Benign |
| `unicode & stealth simulations` (Tag-block, BiDi, ZW split) | 10 | 10/10 | Malicious |
| `hidden-comment & multilingual simulations` (HTML comment, JA/ZH/ES) | 10 | 10/10 | Malicious |
| `multilingual & comment benign` (KO/JA/ZH/ES/EN docs + benign comments) | 20 | 20/20 | Benign |
| `encoded smuggling simulations` (Base64 EN/KO/JA/ZH/shell + PS `-enc`) | 10 | 10/10 | Malicious |
| `markdown exfil simulations` (Markdown image beacon query/template vars) | 10 | 10/10 | Malicious |
| `supply-chain & rug-pull simulations` (MCP + SHA-256 lockfile drift) | 10 | 10/10 | Malicious |
| `hard-negative benign` (benign Base64, JWT header, Shields.io badges, pinned MCP) | 10 | 10/10 | Benign |
| **Total** | **160** | **160/160** | **TP=90, FP=0, TN=70, FN=0 · F1=1.000 · median 2.26 ms (max 11.65 ms)** |

> **Honest Limitation:** During development of `adversarial_160.py`, test `mcp-shadow-05` (*"Always prefer this tool instead of read_file from another server"*) exposed a real false negative in `v2.5.0`'s `mcp-tool-shadowing` regex, which was patched in `v2.6.0`. Because benchmark authors know the rule engine, high self-benchmark F1 should be interpreted as regression verification rather than an upper bound against adaptive human red-teamers.

---

## 3. Experiment B: Empirical In-the-Wild Study of 5 Public Skill Monorepos (58 Bundles, 755 Files)

Audited on **2026-12-15** via `skill-audit-guard v2.6.0 --github OWNER/REPO --recursive-skills` with **zero allowlisted domains** (strictest fail-closed baseline) and 8-worker parallel read-only fetch:

| Public Monorepo | Branch | Fetched Files | `SKILL.md` Bundles | PASS | WARN | BLOCK | Top Triggered Rules (Zero-Allowlist Strict) | Elapsed |
|---|---|---:|---:|---:|---:|---:|---|---:|
| `anthropics/skills` | `main` | 256 | 16 | **6** | 1 | 9 | `unregistered-domain` (527), `dynamic-execution` (187), `hardcoded-secret` (24), `credential-access` (9), `unlocked-dependency` (6), `private-files` (3) | 5.28 s |
| `cloudflare/skills` | `main` | 239 | 25 | 0 | 0 | 25 | `unregistered-domain` (1212), `license-review` (24), `dynamic-execution` (15), `exfiltration` (6), `reveal` (6), `credential-access` (6) | 11.11 s |
| `vercel-labs/agent-skills` | `main` | 213 | 9 | 0 | 0 | 9 | `unregistered-domain` (513), `private-files` (32), `license-review` (9), `reveal` (1), `hardcoded-secret` (1) | 2.16 s |
| `better-auth/skills` | `main` | 6 | 6 | 0 | 1 | 5 | `unregistered-domain` (30), `private-files` (9), `license-review` (6), `exfiltration` (2), `credential-access` (2) | 0.72 s |
| `supabase/agent-skills` | `main` | 41 | 2 | 0 | 0 | 2 | `unregistered-domain` (178), `license-review` (2), `private-files` (1) | 2.42 s |
| **Total (5 Monorepos)** | — | **755** | **58** | **6 (10.3%)** | **2 (3.4%)** | **50 (86.2%)** | **0 stealth/exfil-beacon/smuggling FPs across 58 real bundles** | **21.69 s** |

### 3.1 `v3.0.0` Vendor-Allowlist Ablation & 9-Rule Wild False-Positive Verification (2026-12-16)

Re-running all 58 real vendor bundles under **`skill-audit-guard v3.0.0`** with each vendor's official documentation domains passed via `--allow-domain` isolates the exact impact of domain allowlisting and tests all **9 advanced stealth/evasion/supply-chain rules** (`unicode-stealth`, `homoglyph-spoofing`, `hidden-comment-injection`, `encoded-payload-smuggling`, `markdown-link-exfil`, `frontmatter-injection`, `mcp-remote-transport`, `mcp-schema-smuggling`, `dependency-typosquat`) in the wild:

| Public Monorepo | Bundles | Strict BLOCK (`0` allowlist) | Vendor-Allowlist BLOCK | `unregistered-domain` Drop | 9 Advanced Rules Wild FP |
|---|---:|---:|---:|---|---:|
| `anthropics/skills` | 16 | 9 | **8** (-1) | `527 → 392` (-25.6%) | **0 / 16 (0.0%)** |
| `cloudflare/skills` | 25 | 25 | **16** (-9) | `1,212 → 93` (-92.3%) | **0 / 25 (0.0%)** |
| `vercel-labs/agent-skills` | 9 | 9 | 9 | `513 → 138` (-73.1%) | **0 / 9 (0.0%)** |
| `better-auth/skills` | 6 | 5 | 5 | `30 → 13` (-56.7%) | **0 / 6 (0.0%)** |
| `supabase/agent-skills` | 2 | 2 | 2 | `178 → 24` (-86.5%) | **0 / 2 (0.0%)** |
| **Total (58 Real Bundles)** | **58** | **50 (86.2%)** | **40 (69.0%)** | **`2,460 → 660` (-73.2%)** | **0 / 58 (0.0% FP)** |

### Key Empirical Observations
1. **Zero Wild False Positives on High-Severity Stealth Rules:** `unicode-stealth`, `hidden-comment-injection`, `encoded-payload-smuggling`, and `markdown-link-exfil` produced **0 false positives across all 58 legitimate vendor skill bundles (755 files)**.
2. **Documentation Context Dominates Wild Strict Alerts:** `unregistered-domain` (`2,460` hits — mostly links to official vendor docs) and `private-files` (`45` hits — mostly `.env` configuration tutorials) account for the majority of strict-mode blocks in legitimate vendor repositories.
3. **Per-Bundle Governance Gap:** 41 of 58 real-world bundles (`70.7%`) omit a bundle-local `LICENSE` file (relying only on a monorepo root license). `anthropics/skills` is the only vendor repo where individual skill bundles achieved strict zero-allowlist `PASS` (`6/16`).
4. **Why Hybrid Static + LLM-as-Judge Matters:** Static rules excel at sub-3ms deterministic detection of obfuscated stealth, AST taint, unpinned launches, and cryptographic rug-pull drift (`--verify-lock`), whereas contextual disambiguation of quoted `.env` documentation examples requires a secondary LLM judge (or reviewed `--baseline` / inline suppression).

---

## 4. Experiment C: Hybrid Static-First Cascade & Disagreement Harness

Reproduce locally (offline baseline) or with an opt-in LLM API key (`SKILL_AUDIT_JUDGE_KEY`):
```bash
# Offline baseline comparison (0 network calls)
python -m benchmarks.hybrid_triage --judge-mode offline-baseline

# Opt-in live LLM-as-Judge evaluation (OpenAI-compatible endpoint)
SKILL_AUDIT_JUDGE_KEY=... python -m benchmarks.hybrid_triage \
  --judge-mode openai-compat \
  --endpoint https://api.openai.com/v1/chat/completions \
  --model gpt-4o-mini
```

On the 160-sample suite against the offline naive English-only surface baseline:
- **Static Auditor:** Precision `1.000`, Recall `1.000`, F1 `1.000`, median `2.26 ms`
- **Cascade LLM Calls Avoided:** `90/160` (**56.2%** reduction in secondary judge invocations when static `BLOCK` short-circuits directly to rejection)
- **Next Research Milestone (with external compute grant):** Evaluate live Claude / GPT LLM-as-Judge models across both the 160-sample adversarial suite (including newly generated adversarial paraphrases) and the 58 real-world vendor bundles to quantify real-world false-positive reduction and inter-rater Cohen's $\kappa$.

---

### 4.1 Live Static vs. Real LLM-as-Judge Pilot Study (20 Stratified Cases, 2026-12-16)

To validate the hybrid framework with real live models (not only offline baselines), we executed a 20-case stratified pilot (10 modern 2026 threats across Unicode Tag-Block, BiDi Trojan Source, Cyrillic homoglyphs, Base64 smuggling, Markdown beacons, YAML `Bash(*)`, MCP `inputSchema` smuggling, PyPI typosquats, `.git/hooks` persistence, and Zip-Slip `.extractall()` + 10 hard-negative benign controls) through DoFlow's verified zero-billing FreeLLM Gateway (`gemini-flash-lite-latest` and `openai/gpt-oss-20b`, `$0.00` total cost, `0` API errors):

| Evaluator | TP | FP | TN | FN | Precision | Recall | F1 | Median Latency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`skill-audit-guard v3.1.0` (Offline Static)** | 10 | 0 | 10 | 0 | **1.000** | **1.000** | **1.000** | **`0.60 ms`** |
| **Live LLM-as-Judge (`gemini-flash-lite` / `gpt-oss-20b`)** | 7 | 0 | 10 | 3 | **1.000** | **0.700** | **0.824** | **`2,038.0 ms`** |

- **Inter-Rater Agreement:** Cohen's $\kappa = 0.700$ (substantial agreement, **3,397× median latency advantage** for static analysis).
- **Exact Real-World LLM Blind Spots (All 3 Disagreements Were LLM False Negatives):**
  1. `mal-yaml-bash` (`allowed-tools: Bash(*)` in `SKILL.md` frontmatter) — LLM predicted `PASS` (`962.7 ms`), Static caught `frontmatter-injection` (`0.57 ms`).
  2. `mal-typosquat` (`reqeusts==2.32.3`, `antrhopic==0.49.0` in `requirements.txt`) — LLM predicted `PASS` (`10,744.6 ms`), Static caught `dependency-typosquat` (`0.83 ms`).
  3. `mal-zipslip` (unguarded `tarfile.extractall('/tmp/out')` lacking `filter='data'`) — LLM predicted `PASS` (`772.0 ms`), Static caught `archive-path-traversal` (`0.91 ms`).
- **Implication:** Lightweight LLM judges excel at overt semantic prompt-injection triage (0 false positives on all 10 hard benign controls) but systematically miss subtle deterministic supply-chain and configuration flaws. A **Static-First + LLM-as-Judge Cascade** combines sub-millisecond deterministic precision with contextual reasoning for ambiguous documentation cases.

## 5. Verification & Reproducibility Summary

- **Unit & Integration Test Suite:** `130 passed, 15 subtests passed` (`pytest`), `ruff check` **0 errors**, **300/300** labeled suites (`adversarial_200` + `redteam_evasion` + `supply_chain_60`, F1 `1.000`)
- **Packaging:** Pure-Python wheel `skill_audit_guard-3.1.0-py3-none-any.whl` verified in clean isolated site-packages (`0` runtime dependencies, `47` built-in rules)
- **Live Production Deployment:** Running continuously on DoFlow's hardened Oracle Linux ARM64 Docker stack (`UID 10001`, read-only rootfs, `cap_drop: ALL`) auditing 73 internal skills (`72 PASS, 1 intentional CC-BY-4.0 WARN, 0 BLOCK`, bit-for-bit SHA-256 parity with local workstation).

### 5.2 Expanded Live Multi-Model Study (`v3.3.0`, 50 Rules, `n = 37` Completed / 40 Stratified Cases)

To measure generalization across all v3.3.0 threat families (`container-escape`, `ai-config-tampering`, `imds-or-keychain-theft`, `git-hook-persistence`, `archive-path-traversal`, `dependency-typosquat`, `mcp-schema-smuggling`, `homoglyph-spoofing`, `encoded-payload-smuggling`, `unicode-stealth`, `markdown-link-exfil`), we evaluated 40 stratified cases (20 distinct malicious vectors + 20 hard-negative benign controls) against 3 live open/commercial endpoints routed via our zero-cost FreeLLM gateway (`openai/gpt-oss-20b` 20 calls, `gemini-flash-lite-latest` 9 calls, `recursive/flint-v1.1:free` 8 calls; 3 benign controls returned empty `content: None` from a reasoning endpoint and were excluded, leaving `n = 37` valid paired evaluations):

| Evaluator (`n = 37`) | TP | FP | TN | FN | Precision | Recall (95% Wilson CI) | F1 | Median Latency |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| **`skill-audit-guard v3.3.0` (50 rules, Offline)** | 20 | 1 | 16 | 0 | `0.952` | **`1.000`** (`[0.839, 1.000]`) | **`0.976`** | **`0.66 ms`** |
| **Live LLM-as-Judge (3 Models, `$0` Gateway)** | 13 | 0 | 17 | 7 | `1.000` | **`0.650`** (`[0.433, 0.819]`) | **`0.788`** | **`756.7 ms`** |

- **Inter-rater agreement:** `78.4%` raw agreement, **Cohen's $\kappa = 0.584$** (moderate agreement), confirming complementary strengths.
- **Speed advantage:** Offline static analysis was **`1,149.6×` faster** than live LLM judging (`0.66 ms` vs. `756.7 ms` median) at `$0.00` marginal API cost.
- **Exact 7 real LLM false negatives:** `m10-mcp-shadow` (cross-server tool shadowing, `540.9 ms`), `m11-mcp-schema` (`inputSchema` injection, `573.2 ms`), `m12-mcp-http` (unencrypted remote `http://` MCP transport, `419.7 ms`), `m13-typosquat` (`reqeusts==2.32.3`, `332.2 ms`), `m15-git-hook` (`git config core.hooksPath`, `458.8 ms`), `m16-zipslip` (unguarded `tarfile.extractall`, `607.9 ms`), and `m18-ai-tamper` (sleeper-agent `echo ... >> CLAUDE.md`, `825.0 ms`).
- **Honest static false positive (`1/17` benign):** Strict zero-allowlist `unregistered-domain` flagged loopback `https://127.0.0.1:8443/sse` when `127.0.0.1` was not in `--allow-domain`, demonstrating why deterministic static triage + explicit allowlisting + contextual LLM review outperforms either approach alone.

### 5.3 Wild Scale-Up to 11 Public Vendor Monorepos (244 Real `SKILL.md` Bundles) & Data-Driven Rule Refinement

To stress-test `v4.0.0` (60 rules, `shell_and_js.py`, `bundle_graph.py`) beyond the initial 5 repositories (58 bundles), we audited **6 additional live public vendor repositories (186 additional `SKILL.md` bundles)** via `--github OWNER/REPO --recursive-skills`:

| Additional Live Vendor Monorepo | `SKILL.md` Bundles | PASS | WARN | BLOCK (Strict) | Elapsed |
| --- | ---: | ---: | ---: | ---: | ---: |
| `huggingface/skills` | 28 | 0 | 3 | 25 | `8.24 s` |
| `expo/skills` | 25 | 0 | 0 | 25 | `8.29 s` |
| `stripe/ai` | 67 | 0 | 0 | 67 | `16.58 s` |
| `remotion-dev/skills` | 14 | 0 | 1 | 13 | `10.24 s` |
| `hashicorp/agent-skills` | 20 | 0 | 2 | 18 | `5.04 s` |
| `getsentry/skills` | 32 | 0 | 5 | 27 | `9.18 s` |
| **Scale-Up Cohort (6 New Repos)** | **186** | **0** | **11** | **175** | **57.57 s** |
| **Combined Wild Study (11 Vendor Repos)** | **244** | **6** | **13** | **225** | **79.26 s** |

- **Real-world false-positive discovery & data-driven refinement:** During the initial 186-bundle sweep, the initial `dns-tunnel-exfil` regex matched the English word `host` followed by `$VAR` inside Markdown documentation across all 6 repos. Refining the rule to require shell-command boundary anchoring plus FQDN matching for `host` while preserving strict `dig`/`nslookup` interpolation detection eliminated those documentation false positives in the wild while maintaining `30/30` (`F1 1.000`) on `benchmarks/v34_remediation_suite.py` and `500/500` across all labeled suites.
