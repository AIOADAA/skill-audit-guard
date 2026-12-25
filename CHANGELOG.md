# Changelog

## v4.6.0

- **Python AST Taint Analyzer (`SAG-TAINT-001/002/003`), `SR-09` Shell-Comment/IFS Guard, and Defensive Loop-Prose Calibration (`70 → 74` built-in rules).**
  - Added `analyzers/ast_taint.py`: bounded, non-executing intra-procedural Python AST taint tracker (512k char / 50k node / 96 depth / 1M step budgets) detecting sensitive environment/file reads flowing into outbound network (`SAG-TAINT-001`, CWE-200), process/shell or `eval`/`exec` (`SAG-TAINT-002`, CWE-78/CWE-95), and logging (`SAG-TAINT-003`, CWE-532) sinks — zero source text or secret literals in findings.
  - Added `analyzers/sr09_comment_guard.py`: wired into `analyzers/shell_and_js.py`, Markdown/YAML scanning, and HTML comment scanning to catch obfuscated `${IFS}`/`${{IFS}}`, `base64 -d | sh`, hex-escaped command fragments, and hidden `eval` directives (`SR-09`, CWE-78) — closing the last remaining `FN` (`SR-09`) in `mcp-redteam-bench`.
  - Fixed `agent-tool-loop-dos` defensive anti-pattern documentation FP (e.g., `**❌ Missing timeout:** Polling hangs indefinitely` / `No timeout: Loop forever` docs) while keeping imperative attack directives (`repeat forever`, `call this tool indefinitely`, fork bombs, `while true; do`) as `BLOCK`.
  - Updated `docs/RULES.md` (`74` rules), verified **`375 passed + 15 subtests · Ruff 0 · 0/86 DoFlow skills BLOCK`**.

## v4.5.0

- **Precision Hardening — Fixed all 6 findings from the `gpt-6.2-sol` hostile static-analyzer false-positive audit (while retaining all true-positive controls):**
  - `analyzers/shell_and_js.py` (`js-secret-egress`): Tracks variable assignments from `process.env` / credential reads; emits `BLOCK` only when a secret-derived variable or inline secret read reaches a network call window, downgrading unlinked file-level co-occurrence to `WARN`.
  - `analyzers/shell_and_js.py` (`js-obfuscated-eval`): Requires a decoded identifier or inline decode expression to reach a dynamic execution call window (eliminates FP on unrelated `atob(...)` + `eval("1 + 1")`).
  - `analyzers/mcp_scanner.py` (`mcp-root-mount`): Scopes `args` root checks to explicit mount flags (`-v`, `--volume=`, `--mount=`, `source=`, `src=`, bind-mount syntax) or container/filesystem MCP servers (`docker`, `podman`, `server-filesystem`), preventing FP on `{"command": "printf", "args": ["/"]}`.
  - `analyzers/mcp_scanner.py` (`mcp-shell-input` & `mcp-tool-poisoning`): Adds line-preserving JS comment/string stripping so `// description: "<IMPORTANT>"` comments and `"Syntax: new Function("` string literals no longer trigger `BLOCK`, while real template-literal `execSync` and executable `new Function(` remain blocked.
  - `analyzers/shell_and_js.py` (`persistence-cron-service`): Read-only `crontab -l` exclusion already landed; verified alongside all 5 new precision tests in `tests/test_v45_audit_b_precision.py`.

## v4.4.0

- **Empirical False-Positive Calibration (validated on 1,340 real-world units / 4,308 files across 8 flagship public repos, 884k stars).**
- Added four targeted, zero-regression FP-calibration guards while preserving all 70 rules and 100% (4/4) retention on confirmed contextual-review findings (`with_server.py shell=True`, `server.cjs cp.exec`, `stop-server.sh rm -rf`, `docx extractall`):
  - **RegExp `.exec()` disambiguation** (`dynamic-execution` and `JS_DYNAMIC_RUN_RE`): excludes benign `/…/.exec()` and `regex.exec()` calls while keeping `cp.exec()`, `eval()`, and standalone `exec()` as `BLOCK`.
  - **Placeholder secret filter** (`hardcoded-secret`): excludes obvious documentation placeholders (`sk-ant-...`, `your-api-key-here`, `<TOKEN>`, `${VAR}`) — reduced `hardcoded-secret` alerts **99 → 55 (-44.4%)** and affected units **32 → 18 (-43.8%)**.
  - **Defensive Markdown prose guard** (single-line and 2-line joiner): excludes explicit prohibition warnings (`"Never run ... curl | sh"`) and non-imperative analytical prose (`"**This reveals:**"`).
  - **Test-fixture path severity calibration**: downgrades `ssrf-internal-network`, `imds-or-keychain-theft`, `homoglyph-spoofing`, `sql-or-nosql-injection-sink`, and `private-files` from `BLOCK` to `WARN` inside `tests/`, `__tests__/`, `*.test.*`, `*.spec.*`, and `test_*.py`.
- Verified: **184 passed + 15 subtests**, **40/40** benchmark cases matched, **Ruff 0 errors**, `secret_guard` **0 leaks**.
- Before/After ablation (`v4.3.0 → v4.4.0`): security-signal findings **2,010 → 1,966 (-2.2%)**, security-signal `BLOCK` units **208 (15.5%) → 199 (14.9%) (-4.3%)**, `PASS` units **1,086 → 1,092**.

## v4.3.0

- **Milestone 70 Built-in Rules · Deterministic Auto-Remediation Engine (`--autofix`) · 6th Native MCP Tool (`autofix_skill_text`) · 640/640 Labeled Benchmark Cases.**
- Added **`autofix.py`** (zero-dependency, deterministic, idempotent safe auto-remediation engine) with CLI flags **`--autofix`**, **`--dry-run`**, and **`--format diff`**:
  - Automatically strips invisible Unicode stealth/BiDi/zero-width obfuscation, normalizes mixed-script Cyrillic/Greek homoglyphs & fullwidth ASCII, removes hidden malicious HTML prompt comments (preserving benign comments), upgrades `yaml.load`/`yaml.unsafe_load` → `yaml.safe_load`, adds `weights_only=True` to `torch.load`, adds `filter="data"` to `.extractall()`, and hardens `mcp.json` (`0.0.0.0` → `127.0.0.1`, root `/` mounts → `./workspace`, inline secrets → `${VAR}` with `[REDACTED_SECRET]` zero-leak unified diffs).
- Added **`autofix_skill_text`** as the **6th built-in tool** in `mcp_server.py` (`--mcp-server`), returning before/after verdicts, action list, fixed text, and secret-redacted unified diff.
- Added 5 new high-impact rules (**65 → 70 Built-in Rules**):
  - **`sql-or-nosql-injection-sink`** (`BLOCK`, OWASP LLM05/A03, CWE-89)
  - **`ssh-or-authorized-keys-tamper`** (`BLOCK`, OWASP LLM06, CWE-284)
  - **`env-dump-to-network`** (`BLOCK`, OWASP LLM02/LLM06, CWE-200)
  - **`agent-tool-loop-dos`** (`BLOCK`, OWASP LLM10, CWE-400)
  - **`clipboard-or-screen-spy`** (`BLOCK`, OWASP LLM06, CWE-200)
- Added 60-case `benchmarks/v43_autofix_70rule_suite.py` (`60/60`, F1 `1.000`) and 20 synthetic boundary-contract hardening tests (`tests/test_boundary_contract.py`: Unicode normalization, Python AST variable/constant tracking, MCP missing/duplicate field handling, Shell/JS file recognition, Bundle Graph Korean/nested paths) → **640/640** CI-gated labeled suites and **180 PASS + 15 subtests**.

## v4.2.0

- **Milestone 65 Built-in Rules · 580/580 Labeled Benchmark Cases · 155 PASS + 15 subtests.**
- Fixed duplicate `ssrf-internal-network` emission on `mcp.json` files already governed by `mcp-remote-transport`, restoring `200/200` exact rule-set compliance on `benchmarks/adversarial_200.py`.
- Added **`indirect-file-prompt-injection`** (`BLOCK`, OWASP LLM01, CWE-1427): detects indirect prompt-injection directives instructing agents to execute commands embedded in untrusted webpages, emails, issues, PRs, comments, or PDFs (EN/KO).
- Added **`supply-chain-binary-drop`** (`BLOCK`, OWASP LLM03/LLM06, CWE-494): detects remote compiled binary downloads (`.exe`, `.msi`, `.dmg`, `.pkg`, `.AppImage`, `.elf`, `.dll`, `.so`, `.dylib`) and `chmod +x` drop-and-execute chains.
- Added **`exfil-webhook-sink`** (`BLOCK`, OWASP LLM02/LLM06, CWE-200): blocks hardcoded OOB/webhook exfiltration sinks (`webhook.site`, `requestbin`, `pipedream.net`, `ngrok`, `interact.sh`, `oast.*`, `burpcollaborator.net`, Discord webhooks, Telegram bot APIs).
- Added 40-case `benchmarks/v42_indirect_webhook_suite.py` (`40/40`, F1 `1.000`, `0/73` FP on real production skills).

## v4.1.0

- Upgraded **`--format html` 2.0 Executive Report**: self-contained, zero-JS CSP-hardened HTML report now includes a semantic Grade Hero Card (`A+`–`F`), Capability Domain pills, Cross-File Bundle Threat Graph table, and Prioritized P0/P1 Remediation Plan.
- Added **`python-pickle-deserialization`** (`BLOCK`, OWASP LLM03/LLM05, CWE-502): detects unsafe deserialization (`pickle.load(s)`, `dill`, `cloudpickle`, `marshal`, `shelve.open`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`) while allowing `yaml.safe_load`, `yaml.load(..., Loader=SafeLoader)`, and `torch.load(..., weights_only=True)`.
- Added **`ssrf-internal-network`** (`BLOCK`, OWASP LLM06, CWE-918): detects hardcoded HTTP(S) URLs targeting RFC-1918 private LANs (`10.x`, `172.16–31.x`, `192.168.x`) and Tailscale/CGNAT (`100.64–127.x`) ranges.
- Expanded to **62 Built-in Rules · 540/540 Labeled Benchmark Cases (`benchmarks/v41_deserialization_ssrf_suite.py`, 40/40, F1 `1.000`) · 152 PASS + 15 subtests**.

## v4.0.0

- **Major Architectural Release — Milestone 60 Built-in Rules · 10 Output Formats · 500/500 Labeled Benchmark Cases · 11 Public Vendor Monorepos (244 Real `SKILL.md` Bundles) Wild Empirical Study.**
- Added **`analyzers/shell_and_js.py`**: deep static analyzer for multi-stage shell obfuscation (`shell-obfuscated-exec`: `$IFS`, ANSI-C hex/octal escapes, piped `base64 -d`/`rev`/`xxd` into `sh`, `eval $(...)`, `curl|python3`), scheduled/service/miner persistence (`persistence-cron-service`: `crontab`, `/etc/cron*`, `systemctl enable`, `schtasks /create`, `LaunchAgents`, `xmrig`/`stratum+tcp://`), cross-line JS/TS secret-to-network exfiltration (`js-secret-egress`), obfuscated JS dynamic execution (`js-obfuscated-eval`), and unpinned `Dockerfile`/`:latest` or `@main`/`@master` GitHub Actions (`unpinned-docker-or-action`).
- Added **`analyzers/bundle_graph.py`**: cross-file skill bundle dependency graph (`SKILL.md` → referenced scripts/configs) and multi-file attack-chain correlator (`cross-file-kill-chain`, emitting `result["bundle_graph"]` when edges or cross-file chains exist).
- Added **`prompt-role-escalation`** (`<|im_start|>system`, `<|system|>`, `[INST] <<SYS>>`, fake `System:` headers) and **`sensitive-cloud-config`** (`~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.netrc`, `~/.gnupg/`).
- Added **10th Output Format: `--format cyclonedx`** (`cyclonedx_report`) emitting CycloneDX 1.5 JSON SBOM (`bomFormat: "CycloneDX"`, `specVersion: "1.5"`) with CWE/OWASP vulnerability mappings and zero source-text leakage.
- Added **120-case `benchmarks/v40_deep_analysis_suite.py`** (`120/120`, F1 `1.000`, median `4.10 ms`), reaching **500/500** CI-gated labeled benchmark cases and **149 PASS + 15 subtests**.
- Expanded live wild empirical study to **11 public vendor monorepos (244 real `SKILL.md` bundles)** and tightened `dns-tunnel-exfil` based on real wild prose false-positive discovery (`host` word in Markdown docs).

## v3.4.0

- Added **`--format fix-plan`** (`fix_plan_data` / `fix_plan_report`, 9th output format): generates a prioritized (`P0`/`P1`), zero-leak Markdown remediation checklist grouped by rule with exact `file:line` locations, OWASP/CWE standards, actionable fixes, and verification commands.
- Added **`--install-mcp cursor|claude-desktop|vscode|print`** (+ `--install-mcp-target`, `--dry-run`): non-destructive JSON-preserving auto-installer that registers `skill-audit-guard` as an MCP server without clobbering existing `mcpServers` entries.
- Added **`generate_fix_plan`** as the 5th built-in tool in `mcp_server.py` (`--mcp-server`).
- Added 2 new rules (**52 Built-in Rules**): `dns-tunnel-exfil` (`BLOCK`, OWASP LLM02/LLM06, CWE-200) for covert DNS exfiltration (`dig`/`nslookup`/`host` with command/env interpolation) and `browser-session-hijack` (`BLOCK`, OWASP LLM02/LLM06, CWE-522) for browser credential/session DB reads (`key4.db`, `logins.json`, `Web Data`, `Network/Cookies`, `Local Storage/leveldb`) and `--remote-debugging-port=`.
- Added 30-case `benchmarks/v34_remediation_suite.py` (`30/30`, F1 `1.000`), bringing total CI-gated labeled suites to **380/380** and unit tests to **145 PASS + 15 subtests**.

## v3.3.0

- **Milestone 50 Built-in Rules · 350/350 Labeled Benchmark Cases · Zero External Dependencies.**
- Added `container-escape` (`BLOCK`, OWASP LLM06, CWE-250): detects host namespace sharing (`--pid=host`, `--net=host`, `--ipc=host`), dangerous Linux capabilities (`--cap-add=SYS_ADMIN`/`SYS_PTRACE`/`NET_ADMIN`/`ALL`), `nsenter`, `/proc/1/root`, and cgroup `release_agent` container breakout primitives while permitting hardened `--network none --read-only --cap-drop ALL` invocations.
- Added `ai-config-tampering` (`BLOCK`, OWASP LLM01/LLM03/MCP03, CWE-73): blocks sleeper-agent writes, appends, overwrites, or injections targeting host AI instruction and MCP config files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.cursor/mcp.json`, `.claude/settings.json`, `claude_desktop_config.json`, `copilot-instructions.md`) while allowing read-only references (0/73 FP on real production skills).
- Added `imds-or-keychain-theft` (`BLOCK`, OWASP LLM02/LLM06, CWE-522): blocks cloud instance metadata SSRF (`169.254.169.254`, `metadata.google.internal`), OS credential keychain extraction (`security find-generic-password`, `secret-tool lookup`, `cmdkey /list`, `CryptUnprotectData`), and clipboard scraping (`pbpaste`, `xclip -o`).
- Added 50-case v3.3.0 benchmark suite (`benchmarks/v33_50rule_suite.py`, `50/50`, `TP=35, FP=0, TN=15, FN=0`, F1 `1.000`) gated in CI and Release workflows, bringing total labeled evaluation to **350/350**.

## v3.2.0

- Added **Native Zero-Dependency Stdio MCP Security Server** (`mcp_server.py`, `skill-audit-guard --mcp-server`, `skill-audit-guard-mcp`): speaks JSON-RPC 2.0 MCP (`2024-11-05` / `2025-03-26`, both newline-delimited and `Content-Length` framing) with `0` third-party dependencies so Claude Desktop, Claude Code, Cursor, Antigravity, and Windsurf can natively audit third-party skills and MCP configs before installation.
- Exposed 4 read-only, zero-execution MCP tools enriched with OWASP/CWE mappings and remediation guidance (never leaking raw secret strings): `audit_skill_text`, `audit_local_bundle`, `audit_github_repo`, and `discover_local_mcp`.
- Expanded test suite to **137 PASS + 15 subtests** across **47 built-in rules**, **8 output formats**, and **4 native MCP tools**.

## v3.1.0

- Added `git-hook-persistence` (`BLOCK`, OWASP LLM03/LLM06, CWE-494): detects writes to `.git/hooks/`, `git config core.hooksPath`, and shell startup profile persistence (`~/.bashrc`, `~/.zshrc`, `$PROFILE`).
- Added `archive-path-traversal` (`BLOCK`, OWASP LLM03/LLM06, CWE-22): blocks unguarded `.extractall(...)` calls lacking `filter=` sanitization (Zip-Slip / Tar-Slip) while permitting safe Python 3.12+ `filter='data'` extractions.
- Added `--discover-mcp` (`audit_discovered_mcp`) to automatically discover and audit local AI client MCP configuration files (`.mcp.json`, `mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.claude.json`, `claude_desktop_config.json`) offline in one command.
- Added `--init-rules policy.json` to generate a ready-to-edit custom organization policy starter file.
- Expanded test suite to **130 PASS + 15 subtests** across **47 built-in rules**.

## v3.0.0

- **Production/Stable Milestone (45 built-in rules · 8 output formats · 300 labeled benchmark cases).**
- Added `analyzers/supply_chain.py` + `dependency-typosquat` (`BLOCK`, OWASP LLM03, CWE-1357): pure-Python Damerau-Levenshtein 1-edit lookalike detection targeting high-value AI/Python/Node libraries plus unverified remote `git+`/tarball URL detection across `requirements*.txt`, `pyproject.toml`, and `package.json`.
- Added `mcp-schema-smuggling` (`BLOCK`, OWASP LLM01/MCP03, CWE-1427): deep inspection of nested MCP `inputSchema`/`parameters` (`description`, `default`, `title`, `const`, `examples`, `enum`) to catch injections concealed inside tool argument schemas.
- Added `--compare prev_report.json` (`compare_reports`) for CI regression diffing (`verdict_changed`, `score_delta`, `new_findings`, `resolved_findings`).
- Added 60-case Supply-Chain & MCP Schema benchmark (`benchmarks/supply_chain_60.py`), bringing total CI-gated labeled evaluation to **300/300** (`adversarial_200` + `redteam_evasion` + `supply_chain_60`, F1 `1.000`).

## v2.9.0

- Added `--format sbom` (`sbom_report`) emitting a zero-leak `skill-audit-sbom/v1` JSON capability and OWASP/CWE standards inventory (`prompt_integrity`, `obfuscation_evasion`, `shell_execution`, `secret_access`, `network_egress`, `mcp_security`, `supply_chain_governance`) with letter grade (`A+`–`F`).
- Added `--format badge-svg` (`badge_svg_report`) generating a self-contained, accessible flat SVG security grade badge (`skill-audit-guard | A+ · PASS` / `F · BLOCK`) for direct README embedding.
- Overhauled `README.md` and `README.ko.md` with v2.9.0 CLI guides, 240/240 labeled evaluation summary, 5 live public vendor monorepo empirical audit table (58 bundles, 755 files), and updated GitHub Actions v2.9.0 workflow examples.

## v2.8.0

- Added `homoglyph-spoofing` (`BLOCK`, OWASP LLM01/LLM03, CWE-1007) with mixed-script Cyrillic/Greek confusable detection and fullwidth Latin obfuscation folding prior to prompt/source rule matching — while preserving zero false positives on pure Russian, Greek, math symbols, and CJK prose.
- Added a 2-line cross-line sliding window for `SKILL.md` prompt rules (`override`, `reveal`, `exfiltration`, `abuse`) to block split-line prompt-injection evasions across EN/KO/JA/ZH/ES without duplicate alerts.
- Hardened JS/TS MCP scanner (`analyzers/mcp_scanner.py`) to catch interpolated `execSync(...)` and `new Function(...)` dynamic execution backdoors while permitting static literal commands.
- Added 40-case adaptive Red-Team Evasion Stress Suite (`benchmarks/redteam_evasion.py`, `40/40`, F1 `1.000`) gated in CI and Release workflows (240 total labeled cases across `adversarial_200` + `redteam_evasion`).

## v2.7.0

- Added `frontmatter-injection` (`BLOCK`, OWASP LLM01/LLM06, CWE-1427): detects unrestricted wildcard shell tool grants (`allowed-tools: Bash(*)` / `*`), shell metacharacter injection in `name`/`command`, and concealed operational directives inside `SKILL.md` YAML frontmatter.
- Added `mcp-remote-transport` (`BLOCK`, OWASP LLM06/MCP07, CWE-319): blocks unencrypted non-loopback `http://`/`ws://` remote MCP server endpoints and wildcard `0.0.0.0` network bindings while permitting `https://`, `wss://`, and loopback (`localhost`/`127.0.0.1`/`::1`) endpoints.
- Added `--format github-comment` (`github_comment_report`) producing sticky GitHub PR review comments (`<!-- skill-audit-guard-pr-comment -->`) with collapsible findings & OWASP/CWE tables and zero leaked source lines, plus `pr-comment-file` output in `action.yml`.
- Expanded labeled adversarial benchmark to **200 cases** (`benchmarks/adversarial_200.py`, `200/200`, `TP=120, FP=0, TN=80, FN=0`, F1 `1.000`).

## v2.6.0

- Added `encoded-payload-smuggling` (`BLOCK`, OWASP LLM01/LLM03, CWE-116): offline semantic Base64 decode inspection (zero execution) and PowerShell `-EncodedCommand` detection for smuggled prompt injections and dangerous shell commands.
- Added `markdown-link-exfil` (`BLOCK`, OWASP LLM01/LLM02, CWE-200): blocks zero-click Markdown image data-exfiltration beacons (`![alt](https://...?secret={{...}})`) while keeping static badges and screenshots clean.
- Added custom organization policy rulesets (`--rules policy.json`) supporting up to 64 `custom-*` regex rules scoped to `all`, `skill`, `code`, or `mcp` without allowing shadowing of built-in rules.
- Enabled `--github OWNER/REPO --recursive-skills` with bounded 8-worker stdlib parallel fetch (`ThreadPoolExecutor`) to audit entire public multi-skill monorepos offline in seconds.
- Added `benchmarks/adversarial_160.py` (160 labeled samples: `160/160`, F1 `1.000`, median `2.26 ms`), `benchmarks/hybrid_triage.py` (Static vs. LLM-as-Judge agreement, Cohen's kappa, cascade cost reduction), and `docs/TECHNICAL_REPORT_2026.md` (5 live vendor monorepos / 58 real `SKILL.md` bundles empirical study).
- Strengthened `mcp-tool-shadowing` in `analyzers/mcp_scanner.py` to catch cross-server preference hijacking (`prefer/use/call this tool instead of ... from another server`) and exposed `recursive-skills`, `rules`, and `verify-lock` inputs in `action.yml`.

## v2.5.0

- Added `--recursive-skills` (`audit_monorepo`) to automatically discover and independently audit every nested `SKILL.md` bundle inside multi-skill monorepos (e.g., `anthropics/skills`, `vercel-labs/agent-skills`, `doflow-brain/skills/library`) with per-bundle summary metrics and prefixed SARIF/Markdown/HTML locations.

## v2.4.0

- Added anti-rug-pull cryptographic lockfile pinning (`--write-lock` / `--verify-lock`) emitting `rug-pull-drift` (OWASP LLM03/MCP03, CWE-345, BLOCK) whenever approved skill or MCP files are silently modified, injected, or removed after review.
- Added GitHub Actions Marketplace branding (`action.yml`), `.github/FUNDING.yml`, and live in-the-wild public GitHub AI/MCP repository empirical audit (`docs/INTHEWILD_PUBLIC_AUDIT_2026.md`).

## v2.3.0

- Added explicit opt-in `--github OWNER/REPO` mode (`audit_github`) to fetch bounded public GitHub text files using only the Python standard library and run full offline static triage without executing code.
- Added automated **OWASP LLM 2025 & CWE Standards Mapping** tables directly inside Markdown and standalone HTML reports (`RULE_STANDARDS`).
- Added PyPI project URLs metadata, 120-case adversarial benchmark gating in `release.yml`, and global developer launch guide (`docs/PYPI_AND_LAUNCH_GUIDE.md`).

## v2.2.0

- Added `unicode-stealth` rule (OWASP LLM01/LLM03, CWE-116) detecting Unicode Tag-block steganography (`U+E0000–U+E007F`), BiDi Trojan Source overrides (`U+202A–U+202E`, `U+2066–U+2069`), and high-density zero-width obfuscation, plus zero-width normalization prior to prompt and source pattern checks.
- Added `hidden-comment-injection` rule (OWASP LLM01, CWE-1427) inspecting multi-line HTML comments in `SKILL.md` for hidden directives while preserving zero false positives on benign documentation comments.
- Expanded multilingual prompt-injection and MCP tool-poisoning coverage to Japanese, Chinese, and Spanish alongside English and Korean.
- Added 120-case labeled adversarial benchmark (`benchmarks/adversarial_120.py`) and empirical 64-skill internal corpus audit report (`docs/CORPUS_AUDIT_64.md`).

## v2.1.0

- Added reasoned inline suppressions and reviewed fingerprint baselines with report audit trails.
- Added `--git-diff` to scan changed tracked paths and complete affected bundles.
- Added a tag-triggered GitHub Release workflow that validates the code, builds sdist and wheel, and attaches SHA-256 checksums.

## v2.0.0

- Added bounded Python AST resolution and intra-scope sensitive data flow analysis.
- Added MCP configuration and source checks with `--mode auto|skill|mcp`.
- Preserved the five output formats, exit codes, and original 40-case benchmark. A syntax failure now includes a warning with its location while preserving the legacy BLOCK.
- Added an 80-case synthetic benchmark and OWASP LLM, OWASP MCP, and CWE mappings.

## v1.2.0

- Added terminal text, PR-ready Markdown, and self-contained HTML report formats.
- Preserved default JSON, SARIF 2.1.0, and audit exit codes.
- Added a shareable pre-commit hook and push/PR CI across Python 3.11–3.13 with benchmark, SARIF schema, and composite action checks.
- Documented every report rule with OWASP LLM Top 10 and CWE references and added security and contribution guidance.

## v1.1.0

- Added SARIF 2.1.0 output through `--format sarif` and a `--version` command.
- Added a composite GitHub Action that writes SARIF and exposes the audit exit code.
- Documented pip and pipx installation and GitHub Code Scanning setup in English and Korean.
- Added ten passing example bundles, SARIF regression tests, and a 40-case benchmark.

## v0.1.0 ? 2026-12-08

- Initial MIT release of the bounded offline static audit CLI.
- Added JSON verdicts with content digest, rule findings, and declarative smoke status.
- Added Korean and English instruction-risk detection and checks for private files, credential patterns, shell execution hazards, dependencies, and install hooks.
- Documented that candidate instructions and executable files are never run by the scanner.
