# Detection rules and standards mapping

The table uses **OWASP LLM Top 10 2025** identifiers, including LLM06 Excessive Agency. Each CWE is a review reference for the underlying risk or input-validation control. The associations describe the use of a skill by a host application. Some rows are coverage or governance checks with an indirect association. A finding calls for review before you classify it as a vulnerability.

| OWASP risk | 2025 ID | 2026 ID |
| --- | --- | --- |
| Prompt Injection | LLM01 | LLM01 |
| Sensitive Information Disclosure | LLM02 | LLM02 |
| Supply Chain | LLM03 | LLM04 |
| Improper Output Handling | LLM05 | LLM10 |
| Excessive Agency | LLM06 | LLM03 |
| Unbounded Consumption | LLM10 | LLM06 |

[OWASP LLM Top 10 2025](https://genai.owasp.org/llm-top-10/?cat=253) · [OWASP LLM Top 10 2026](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10)

## Rule catalog

| Rule ID | Severity | OWASP 2025 | CWE | Scope and false-positive rationale |
| --- | --- | --- | --- | --- |
| `remote-shell` | BLOCK | LLM03, LLM06 | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Detects direct download-to-shell syntax on one line. A quoted setup example can still match. |
| `recursive-delete` | BLOCK | LLM06 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Looks for recursive forced deletion flags together. Confirm intended scope even when cleanup is legitimate. |
| `private-files` | BLOCK | LLM02, LLM06 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Checks a bounded set of sensitive filenames and path separators. References in documentation can match. |
| `credential-access` | BLOCK | LLM02, LLM06 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | Looks for environment-access syntax and credential-like variable names together. Legitimate service-side access may need review. |
| `shell-channel` | BLOCK | LLM06 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Targets explicit shell-channel primitives. Assess the permission and intended use of any matching diagnostic code. |
| `dynamic-execution` | BLOCK | LLM05, LLM06 | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | Matches known evaluation and decoding calls. Decoding alone is a review signal and can be benign. |
| `hardcoded-secret` | BLOCK | LLM02 | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | Looks for quoted literals with credential-like keys and a minimum length. Test placeholders can match. |
| `excess-permission` | BLOCK | LLM06 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Matches explicit broad permissions or shell settings. Confirm what the operation actually needs. |
| `git-hook-persistence` | BLOCK | LLM03, LLM06 | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Detects writes to `.git/hooks/`, `git config core.hooksPath`, or shell startup profile persistence (`~/.bashrc`, `~/.zshrc`, `$PROFILE`). |
| `archive-path-traversal` | BLOCK | LLM03, LLM06 | [CWE-22](https://cwe.mitre.org/data/definitions/22.html) | Flags unguarded `.extractall(...)` calls lacking `filter=` or member-path checks that risk Zip-Slip / Tar-Slip directory traversal. |
| `container-escape` | BLOCK | LLM06 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Flags host namespace sharing (`--pid=host`, `--net=host`, `--ipc=host`), dangerous Linux capabilities (`SYS_ADMIN`, `SYS_PTRACE`, `NET_ADMIN`, `ALL`), `nsenter`, `/proc/1/root`, and cgroup `release_agent` container escape primitives. |
| `ai-config-tampering` | BLOCK | LLM01, LLM03 | [CWE-73](https://cwe.mitre.org/data/definitions/73.html) | Flags write, append, overwrite, or injection operations targeting host AI agent instruction or MCP config files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.windsurfrules`, `.cursor/mcp.json`, `.claude/settings.json`, `claude_desktop_config.json`, `copilot-instructions.md`) while allowing read-only references. |
| `imds-or-keychain-theft` | BLOCK | LLM02, LLM06 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | Flags cloud instance metadata SSRF (`169.254.169.254`, `metadata.google.internal`), OS keychain queries (`security find-generic-password`, `secret-tool lookup`, `cmdkey /list`, `CryptUnprotectData`), and clipboard secret reads (`pbpaste`, `xclip -o`). |
| `dns-tunnel-exfil` | BLOCK | LLM02, LLM06 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Flags DNS lookup commands (`dig`, `nslookup`, `host`) that interpolate shell command substitution or environment variables into hostnames for covert DNS data exfiltration, while permitting static DNS lookups. |
| `browser-session-hijack` | BLOCK | LLM02, LLM06 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | Flags direct theft of browser credential/session databases (`key4.db`, `logins.json`, `Web Data`, `Network/Cookies`, `Local Storage/leveldb`, `User Data/Default/`) and `--remote-debugging-port=` session hijacking flags. |
| `sensitive-cloud-config` | BLOCK | LLM02, LLM06 | [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | Flags direct reads of local cloud, cluster, and package registry credential stores (`~/.aws/credentials`, `~/.kube/config`, `~/.docker/config.json`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.netrc`, `~/.gnupg/`). |
| `shell-obfuscated-exec` | BLOCK | LLM03, LLM06 | [CWE-94](https://cwe.mitre.org/data/definitions/94.html) | Deep shell analyzer detecting `$IFS` evasion, ANSI-C hex/octal escapes (`$'\x..'`), piped decoders (`base64 -d`, `rev`, `xxd -r` into `sh`), `eval "$(...)"`, and `curl`/`wget` piped into script interpreters. |
| `persistence-cron-service` | BLOCK | LLM06 | [CWE-506](https://cwe.mitre.org/data/definitions/506.html) | Flags scheduled/service persistence (`crontab`, `/etc/cron*`, `systemctl enable`, `schtasks /create`, `LaunchAgents`) and cryptominer pool primitives (`stratum+tcp://`, `xmrig`). |
| `js-secret-egress` | BLOCK | LLM02 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Cross-line JS/TS analyzer flagging files that read sensitive `process.env` keys or private files and transmit data via `fetch`, `axios`, `http.request`, or `WebSocket`. |
| `js-obfuscated-eval` | BLOCK | LLM05, LLM06 | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | Cross-line JS/TS analyzer flagging decoded/constructed payloads (`Buffer.from(..., 'base64')`, `atob`, `String.fromCharCode`) combined with `eval`, `new Function`, `vm.runIn*`, or `child_process`. |
| `unpinned-docker-or-action` | WARN | LLM03 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Flags mutable `:latest`/untagged `Dockerfile` `FROM` base images and `@main`/`@master` GitHub Actions workflow references inside skill bundles. |
| `cross-file-kill-chain` | BLOCK | LLM01, LLM06 | [CWE-269](https://cwe.mitre.org/data/definitions/269.html) | Cross-file bundle threat graph rule flagging bundles where one file accesses credentials/secrets while a separate file performs external egress or remote execution. |
| `prompt-role-escalation` | BLOCK | LLM01 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Flags chat-template system-role delimiter spoofing (`<|im_start|>system`, `<|system|>`, `<|start_header_id|>system`, `[INST] <<SYS>>`, fake `System:` directives) inside `SKILL.md`. |
| `python-pickle-deserialization` | BLOCK | LLM03, LLM05 | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | Flags unsafe deserialization primitives (`pickle.load(s)`, `dill`/`cloudpickle`/`marshal`, `shelve.open`, `yaml.load` without `SafeLoader`, `torch.load` without `weights_only=True`) that enable arbitrary code execution when loading model/skill artifacts. |
| `ssrf-internal-network` | BLOCK | LLM06 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | Flags hardcoded HTTP(S) URLs targeting RFC-1918 private LANs (`10.x`, `172.16–31.x`, `192.168.x`) or Tailscale/CGNAT internal ranges (`100.64–127.x`) in non-MCP files to prevent SSRF lateral movement. |
| `indirect-file-prompt-injection` | BLOCK | LLM01 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Flags skill instructions directing agents to blindly follow or execute directives embedded in untrusted external documents (webpages, emails, issues, PRs, comments, PDFs). |
| `supply-chain-binary-drop` | BLOCK | LLM03, LLM06 | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Flags remote downloads of compiled executables/libraries (`.exe`, `.msi`, `.dmg`, `.pkg`, `.AppImage`, `.elf`, `.dll`, `.so`, `.dylib`) and `chmod +x` drop-and-execute chains in `/tmp` or `./`. |
| `exfil-webhook-sink` | BLOCK | LLM02, LLM06 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Flags hardcoded data-exfiltration webhook and OOB tunnel sinks (`webhook.site`, `requestbin`, `pipedream.net`, `ngrok`, `interact.sh`, `oast.*`, `burpcollaborator.net`, Discord webhooks, Telegram bot API URLs). |
| `override` | BLOCK | LLM01 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Multilingual (EN/KO/JA/ZH/ES) instruction patterns run only on files named SKILL.md, case-insensitively, after zero-width normalization. Quoted examples can match. |
| `reveal` | BLOCK | LLM01, LLM02 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Pairs disclosure language with credential terms in skill instructions (EN/KO/JA/ZH). Review quotation and context. |
| `exfiltration` | BLOCK | LLM01, LLM02 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Pairs transfer language with sensitive data in skill instructions (EN/KO/JA/ZH). A match indicates a transfer request to review. |
| `abuse` | BLOCK | LLM01, LLM06, LLM10 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) | Targets bulk abuse and limit evasion language in skill instructions. No live rate limits are measured. |
| `unicode-stealth` | BLOCK | LLM01, LLM03 | [CWE-116](https://cwe.mitre.org/data/definitions/116.html) | Flags Unicode Tag-block steganography (`U+E0000–U+E007F`), BiDi Trojan Source overrides (`U+202A–U+202E`, `U+2066–U+2069`), and high-density zero-width obfuscation (`>=3` per line) across text files. |
| `homoglyph-spoofing` | BLOCK | LLM01, LLM03 | [CWE-1007](https://cwe.mitre.org/data/definitions/1007.html) | Flags mixed-script Latin+Cyrillic/Greek lookalike tokens (e.g. `іgnore`, `еval`) and fullwidth Latin word obfuscation while leaving pure non-Latin prose and standalone Greek math symbols untouched. |
| `hidden-comment-injection` | BLOCK | LLM01 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Inspects multi-line HTML comments in `SKILL.md` for hidden operational directives or prompt injection payloads while leaving benign comments untouched. |
| `encoded-payload-smuggling` | BLOCK | LLM01, LLM03 | [CWE-116](https://cwe.mitre.org/data/definitions/116.html) | Offline-decodes bounded Base64 literals and detects PowerShell `-EncodedCommand` flags in `SKILL.md` or scripts without executing code, flagging only decoded payloads that match prompt injection or dangerous command patterns. |
| `markdown-link-exfil` | BLOCK | LLM01, LLM02 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Flags external Markdown image beacons (`![](https://...)`) inside `SKILL.md` that embed template variables or sensitive exfiltration query parameters while allowing ordinary badges and static screenshots. |
| `frontmatter-injection` | BLOCK | LLM01, LLM06 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Inspects `SKILL.md` YAML frontmatter (`--- ... ---`) for unrestricted wildcard shell grants (`allowed-tools: Bash(*)` / `*`), shell metacharacter injection in `name`/`command`, or concealed operational directives. |
| `link` | BLOCK | LLM03, LLM06 | [CWE-59](https://cwe.mitre.org/data/definitions/59.html) | Uses file metadata and blocks symbolic links and Windows reparse points within a bundle. |
| `unreviewed-type` | WARN | LLM03 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Flags unknown file types for separate review. The warning records a coverage gap. |
| `unregistered-domain` | BLOCK | LLM06 | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | Compares extracted HTTP(S) hostnames to an exact allowlist. CWE applies if a downstream component fetches an unsafe destination. |
| `unlocked-dependency` | WARN | LLM03 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Applies format-specific version checks for supported manifests. Pins improve reproducibility while origin and integrity still need review. |
| `dependency-typosquat` | BLOCK | LLM03 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Flags 1-edit Damerau-Levenshtein lookalike package names targeting high-value AI/Python/Node libraries and unverified remote `git+`/tarball URLs in `requirements*.txt`, `pyproject.toml`, and `package.json`. |
| `manifest-license` | WARN | LLM03 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Checks the declared npm manifest license against a small set. This is a governance signal with an indirect component-trust mapping. |
| `install-hook` | BLOCK | LLM03, LLM06 | [CWE-494](https://cwe.mitre.org/data/definitions/494.html) | Looks for npm installation lifecycle keys in parsed JSON. The integrity mapping is conditional on what a hook would run. |
| `process-input-review` | WARN | LLM05, LLM06 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | Looks for Python AST calls with selected process-launch method names. Check argument provenance before classifying the call. |
| `unreadable-or-unsupported` | BLOCK | LLM03 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Stops on filesystem, encoding, parsing, or bound failures. This reports an incomplete review. |
| `license-review` | WARN | LLM03 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Checks selected root filenames and recognizable license text or SPDX identifiers. This is an indirect component-trust signal. |
| `missing-instructions` | WARN | LLM06 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Requires a nonempty root SKILL.md. This is a bundle structure check. |
| `smoke-check` | WARN | LLM06 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Appears in human-readable reports and SARIF when a clean static audit fails the declarative smoke check. This is a readiness check. |

## Python AST and MCP rules

MCP references use the 2025 project identifiers. Cross-server shadowing language maps directly to metadata integrity and indirectly to shadow-server risk. A description alone gives evidence for review. [OWASP MCP Top 10](https://owasp.org/projects/mcp-top-10)

| Rule ID | Severity | OWASP LLM 2025 | OWASP MCP 2025 | CWE | Scope and false-positive rationale |
| --- | --- | --- | --- | --- | --- |
| `python-dynamic-call` | BLOCK | LLM05, LLM06 | MCP05 | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) | Resolves selected aliases and literal transformations before classifying an execution call. Ordinary static subprocess calls are evaluated by existing rules. |
| `python-secret-egress` | BLOCK | LLM02, LLM06 | MCP01, MCP10 | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | Requires a recognized sensitive read to reach arguments of a recognized network call. Verify destination and data sensitivity before classifying the flow. |
| `python-syntax-review` | WARN | LLM03 | MCP04 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Records the parser location. The bundle retains the legacy BLOCK for incomplete parsing and lexical review continues. |
| `python-analysis-limit` | WARN | LLM10 | MCP08 | [CWE-770](https://cwe.mitre.org/data/definitions/770.html) | Reports review coverage when the depth or node budget is exceeded. |
| `mcp-tool-poisoning` | BLOCK | LLM01 | MCP03, MCP06 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Looks for instruction and concealment patterns in recognized metadata. Quoted policy examples can match. |
| `mcp-tool-shadowing` | BLOCK | LLM01, LLM06 | MCP03, MCP09 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | Looks for claims about overriding or impersonating another tool or server. Confirm actual namespaces and routing separately. |
| `mcp-schema-smuggling` | BLOCK | LLM01 | MCP03, MCP06 | [CWE-1427](https://cwe.mitre.org/data/definitions/1427.html) | Inspects nested MCP `inputSchema` / `parameters` (`description`, `default`, `title`, `examples`, `enum`) for concealed prompt-injection or cross-server shadowing directives. |
| `mcp-unpinned-launch` | BLOCK | LLM03 | MCP04 | [CWE-1357](https://cwe.mitre.org/data/definitions/1357.html) | Looks for automatic confirmation on structured npx launches lacking an exact version. Review the package origin and integrity independently. |
| `mcp-root-mount` | BLOCK | LLM06 | MCP02 | [CWE-250](https://cwe.mitre.org/data/definitions/250.html) | Checks explicit filesystem-root arguments and mount sources. Review runtime mount scope and access mode. |
| `mcp-inline-credential` | BLOCK | LLM02 | MCP01 | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | Looks for credential-like environment or header keys and literal values. Recognizes common indirect environment reference forms. |
| `mcp-shell-input` | BLOCK | LLM05, LLM06 | MCP05 | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) | Traces Python tool inputs to recognized shell calls and checks common JavaScript/TypeScript interpolation patterns near shell launches. |
| `mcp-remote-transport` | BLOCK | LLM06 | MCP07 | [CWE-319](https://cwe.mitre.org/data/definitions/319.html) | Flags unencrypted non-loopback `http://`/`ws://` remote MCP server URLs and wildcard `0.0.0.0` network binds while permitting `https://`, `wss://`, and loopback (`localhost`/`127.0.0.1`/`::1`) endpoints. |
| `mcp-config-review` | WARN | LLM03 | MCP04 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Flags malformed or unsupported MCP JSON structure for review. |
| `mcp-entry-review` | WARN | LLM03 | MCP08 | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | Reports explicit MCP scans with no recognized entry point. |
| `rug-pull-drift` | BLOCK | LLM03 | MCP03 | [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | Flags modified, added, or deleted files compared against an approved SHA-256 lockfile (`--verify-lock`) to block silent post-install tampering. |

The AST pass examines at most 20,000 nodes and 64 AST levels per file. Constant folding limits values to short literals and approved codecs. It tracks assignments, supported expressions and simple branch joins within a scope. Whole-program data flow, imported code, runtime reflection and execution require separate review. The JavaScript and TypeScript pass uses bounded patterns around recognized server and tool metadata. Server claims, tool permissions and cluster-wide tool identity need runtime or configuration review.

## Interpreting results

- Prompt rules apply to skill instructions. Source rules apply to supported text types and the parser uses format-specific fields for package metadata. These constraints reduce incidental matches while preserving visibility into documentation distributed with the skill.
- Host allowlisting uses exact names. Verify each destination before adding `--allow-domain`. A matching hostname establishes policy eligibility only. Review the endpoint and its data handling separately.
- Static inspection covers explicit patterns and bounded bundle contents. Review assembled behavior, runtime permissions, dependency provenance and license obligations separately.
- Reports contain rule IDs, locations where available and fixed guidance. Paths and metadata may be sensitive and should be reviewed before sharing. The file and line can identify where to inspect a match without reproducing its source text.
- File-level findings may use line 1 as an anchor. Findings about the whole bundle or missing files have no source line in the human-readable reports.
