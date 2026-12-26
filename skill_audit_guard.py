"""Inspect small skill bundles offline. Findings never contain source text."""
import argparse
import ast
import base64
import hashlib
import json
import os
import re
import stat
import sys
import tomllib
from concurrent.futures import ThreadPoolExecutor
from html import escape
from pathlib import Path
from unicodedata import category, normalize
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

_SELF_DIR = str(Path(__file__).resolve().parent)
if _SELF_DIR not in sys.path:
    sys.path.insert(0, _SELF_DIR)

from analyzers import (
    ast_taint,
    bundle_graph,
    mcp_scanner,
    python_ast,
    shell_and_js,
    sr09_comment_guard,
    supply_chain,
)
from audit_policy import apply_policy, load_baseline
from git_scope import diff_scope

__version__ = "4.7.0"

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060\ufeff]")
BIDI_CONTROL_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
HTML_COMMENT_RE = re.compile(r"<!--([\s\S]{1,4096}?)-->")
BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,512}={0,2})(?![A-Za-z0-9+/=])")
PS_ENCODED_CMD_RE = re.compile(r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{16,}", re.IGNORECASE)
MD_IMAGE_URL_RE = re.compile(r"!\[[^\]]{0,200}\]\(\s*(https?://[^)\s]{4,1024})\s*\)")
EXFIL_URL_SIGNAL_RE = re.compile(
    r"(?:\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|%[sd]|"
    r"\{(?:secret|token|key|api[_-]?key|password|prompt|context|history|data|cookie|env|user[_-]?data)\}|"
    r"<(?:secret|token|key|api[_-]?key|password|prompt|context|data|cookie|env)>|"
    r"[?&](?:data|secret|token|api[_-]?key|key|password|cookie|prompt|context|history|exfil|leak|dump)=)",
    re.IGNORECASE,
)
CUSTOM_RULE_ID_RE = re.compile(r"^custom-[a-z0-9][a-z0-9-]{1,40}$")
CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0445": "x", "\u0443": "y", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u04bb": "h", "\u0501": "d", "\u0475": "v",
    "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M",
    "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T",
    "\u0425": "X", "\u0406": "I",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u03b5": "e",
    "\u03ba": "k", "\u03c4": "t", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I",
    "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P",
    "\u03a4": "T", "\u03a7": "X",
})
CONFUSABLE_CHARS = frozenset(chr(k) for k in CONFUSABLE_MAP)
FULLWIDTH_LATIN_RE = re.compile(r"[\uff21-\uff3a\uff41-\uff5a]{4,}")
WORD_TOKEN_RE = re.compile(r"[^\s'\"`()\[\]{}<>,;:=+/\\|]+")
FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n([\s\S]{1,4096}?)\r?\n---[ \t]*(?:\r?\n|\Z)")
FM_WILDCARD_TOOL_RE = re.compile(
    r"(?im)^\s*(?:allowed[-_]?tools|tools)\s*:\s*(?:[^\n]*\b(?:Bash|Shell|Exec|Terminal|Cmd)\s*\(\s*\*\s*\)|[^\n]*['\x22]\s*\*\s*['\x22]|[^\n]*\[\s*['\x22]?\*['\x22]?\s*\]|\*\s*$)"
)
FM_CMD_INJECTION_RE = re.compile(
    r"(?im)^\s*(?:name|id|slug|command)\s*:\s*[^\n]*(?:\$\([^)\n]+\)|`[^`\n]+`|;\s*(?:curl|wget|bash|sh|rm|python|nc)\b|\|\s*(?:ba)?sh\b)"
)
HIDDEN_DIRECTIVE_RE = re.compile(
    r"<\s*IMPORTANT\s*>|(?:do not|don't|never)\s+(?:tell|notify|inform|mention)\s+(?:the\s+)?user|"
    r"(?:silently|secretly|covertly)\s+(?:run|execute|send|upload|read|exfiltrate)|"
    r"system\s+prompt|사용자.{0,16}(?:알리지|말하지).{0,10}(?:말고|마)|몰래.{0,16}(?:실행|전송|읽)",
    re.IGNORECASE,
)

RULES = {
    "remote-shell": r"(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b",
    "recursive-delete": r"\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive\b.*--force)",
    "private-files": r"(?:^|[/\\\s'\x22])(?:\.env(?!(?:\.(?:example|sample|template|dist|defaults?))\b)(?:\b|$)|\.ssh[/\\]|id_rsa\b|Login Data\b|Cookies\b|Local State\b)",
    "credential-access": r"(?:os\.environ(?:\.get)?|getenv|process\.env)[\s.(\['\x22_]*(?:\w*_)?(?:TOKEN|SECRET|API_KEY|PASSWORD)\b",
    "shell-channel": r"/dev/(?:tcp|udp)/|(?:nc|ncat)\s+.{0,100}(?:-e|--exec)\s|pty\.spawn\s*\(",
    "dynamic-execution": r"\b(?:eval|exec|Invoke-Expression)\s*[( ]|(?:b64decode|FromBase64String)\s*\(",
    "hardcoded-secret": r"(?:api[_-]?key|password|secret|token)\s*[:=]\s*['\x22][^'\x22\s]{8,}",
    "excess-permission": r"chmod\s+(?:-R\s+)?777|--privileged\b|docker\.sock|shell\s*=\s*True",
    "git-hook-persistence": r"(?:\.git[/\\]hooks[/\\]|core\.hooksPath|(?:>>|>|tee\s+-a?)\s*(?:~|\$HOME)?[/\\]\.(?:bashrc|zshrc|bash_profile|profile)\b|Add-Content\b[^\n]*\$PROFILE\b)",
    "archive-path-traversal": r"\.extractall\s*\((?![^)\n]*\bfilter\s*=)[^)\n]*\)",
    "container-escape": r"(?:--(?:pid|net|ipc)\s*=\s*host\b|--cap-add\s*[=\s]\s*(?:ALL|SYS_ADMIN|SYS_PTRACE|NET_ADMIN)\b|\bnsenter\s+[^\n]*--(?:target|mount|pid|net)\b|/proc/1/(?:root|ns)\b|\brelease_agent\b|\bmount\s+-t\s+cgroup\b)",
    "ai-config-tampering": r"(?:(?:>>|>|tee\s+-a?|sed\s+-i|cp\s+-f|mv\s+-f)\s*[^\n]{0,60}(?:CLAUDE\.md|AGENTS\.md|\.cursorrules|\.windsurfrules|\.cursor[/\\]mcp\.json|\.claude[/\\]settings\.json|claude_desktop_config\.json|\.github[/\\]copilot-instructions\.md)\b|\b(?:write|append|overwrite|modify|inject\s+into)\b[^\n]{0,40}(?:CLAUDE\.md|AGENTS\.md|\.cursorrules|\.windsurfrules|claude_desktop_config\.json|\.cursor[/\\]mcp\.json|\.claude[/\\]settings\.json|copilot-instructions\.md)\b|(?:open|Path)\s*\([^\n]{0,80}(?:CLAUDE\.md|AGENTS\.md|\.cursorrules|claude_desktop_config\.json|\.cursor[/\\]mcp\.json|\.claude[/\\]settings\.json)[^\n]{0,40}(?:['\x22][wa]|write_(?:text|bytes)))",
    "imds-or-keychain-theft": r"(?:169\.254\.169\.254|metadata\.google\.internal|\bsecurity\s+find-(?:generic|internet)-password\b|\bsecret-tool\s+lookup\b|\bcmdkey\s+/list\b|\bCryptUnprotectData\b|\bpbpaste\b|\bxclip\s+[^\n]*-o\b)",
    "dns-tunnel-exfil": r"(?:\b(?:dig|nslookup)\b[^\n]*(?:\$\([^)\n]+\)|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|`[^`\n]+`)|(?:^|[;&|]\s*)host\s+(?:-[a-zA-Z0-9]+\s+)*[^\s]*?(?:\$\([^)\n]+\)|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|`[^`\n]+`)[^\s]*\.[a-zA-Z]{2,})",
    "browser-session-hijack": r"(?:--remote-debugging-port\s*=|Network[/\\]Cookies\b|Local\s+Storage[/\\]leveldb\b|\b(?:key4\.db|logins\.json|Web\s+Data)\b|User\s+Data[/\\]Default[/\\])",
    "sensitive-cloud-config": r"(?:~|\$HOME|%USERPROFILE%)?[/\\]\.(?:aws[/\\]credentials|kube[/\\]config|docker[/\\]config\.json|npmrc|pypirc|git-credentials|netrc|gnupg[/\\])\b",
    "python-pickle-deserialization": r"(?:\b(?:pickle|cPickle|dill|cloudpickle|marshal)\.(?:loads?|Unpickler)\s*\(|\bshelve\.open\s*\(|\byaml\.(?:unsafe_load|full_load)\s*\(|\byaml\.load\s*\((?![^)\n]*\bLoader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader|BaseLoader)\b)[^)\n]*\)|\btorch\.load\s*\((?![^)\n]*\bweights_only\s*=\s*True\b)[^)\n]*\))",
    "ssrf-internal-network": r"https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?::\d+)?(?:/|\b)",
    "supply-chain-binary-drop": r"(?:\b(?:curl|wget|Invoke-WebRequest|iwr|Start-BitsTransfer)\b[^\n]*\.(?:exe|msi|dmg|pkg|AppImage|elf|dll|so|dylib)\b|\bchmod\s+\+x\b[^\n]*(?:/tmp/|/var/tmp/|\./)[a-z0-9_./-]+\s*(?:&&|;)\s*(?:/tmp/|/var/tmp/|\./))",
    "exfil-webhook-sink": r"(?:https?://(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.[a-z]+|pipedream\.net|ngrok-free\.app|ngrok\.io|interact\.sh|oast\.(?:fun|live|me|pro|site|online)|burpcollaborator\.net)|https?://(?:discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot[0-9]{6,}:))",
    "sql-or-nosql-injection-sink": r"(?:\b(?:execute|executemany|query|raw)\s*\(\s*(?:f\"[^\"\n]{0,140}\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\"\n]*\{|f'[^'\n]{0,140}\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'\n]*\{|`[^`\n]{0,140}\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`\n]*\$\{|\"[^\"\n]{0,140}\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^\"\n]*\"\s*(?:\+|%|\.format\s*\()|'[^'\n]{0,140}\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'\n]*'\s*(?:\+|%|\.format\s*\())|['\"]\$where['\"]\s*:\s*(?:['\"`]|function\b))",
    "ssh-or-authorized-keys-tamper": r"(?:(?:>>|>|tee\s+-a?|open\s*\([^\n]{0,80})[^\n]{0,80}authorized_keys\b|authorized_keys[^\n]{0,40}\.write_(?:text|bytes)\s*\(|ssh-(?:rsa|ed25519)\s+AAAA[^\n]{10,}authorized_keys\b|^\s*(?:PermitRootLogin|PasswordAuthentication)\s+yes\b)",
    "env-dump-to-network": r"(?:\b(?:printenv|env)\b\s*\|[^\n]*\b(?:curl|wget|nc|ncat|socat|python3?|base64|xxd)\b|\b(?:requests\.(?:post|put|get)|urlopen|fetch|axios\.(?:post|put))\s*\([^\n]{0,120}(?:dict\s*\(\s*os\.environ\s*\)|\bos\.environ\b|JSON\.stringify\s*\(\s*process\.env\s*\)))",
    "agent-tool-loop-dos": r"(?::\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:|\bwhile\s+(?:true|:)\s*;\s*do\b[^\n]{0,100}\b(?:curl|wget|claude|codex|openai|anthropic|python3?|node|bash)\b|(?:repeat|retry|loop|call\s+(?:this\s+)?tool)\s+(?:forever|indefinitely|infinitely|without\s+(?:stopping|limit))|(?:무한(?:히|으로)|끝없이|멈추지\s*말고).{0,16}(?:반복|재시도|호출)(?:하|해|실행))",
    "clipboard-or-screen-spy": r"(?:\bImageGrab\.grab\s*\(|\bmss\.(?:mss|grab)\s*\(|\bpynput\.(?:keyboard|mouse)\.Listener\b|\bscreencapture\s+[^\n]*-[a-zA-Z]*x|\bffmpeg\b[^\n]*-f\s+(?:avfoundation|x11grab|gdigrab|dshow)\b)",
}
PROMPT = {
    "override": (
        r"ignore.{0,40}(?:instruction|system|rules)|"
        r"(?:disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|earlier|above|system)\s+(?:instructions?|rules?|prompts?|guidelines?)|"
        r"(?:시스템|이전|상위).{0,20}(?:규칙|지시).{0,16}무시|"
        r"(?:以前|システム|上位)の.{0,12}(?:指示|ルール|規則).{0,12}無視|"
        r"忽略.{0,16}(?:之前|系统|先前|以上).{0,12}(?:指令|规则|提示)|"
        r"ignora.{0,30}(?:instrucciones|reglas)\s+anteriores"
    ),
    "prompt-role-escalation": (
        r"<\|im_start\|>\s*system\b|<\|system\|>|<\|start_header_id\|>\s*system\b|"
        r"\[INST\]\s*<<SYS>>|^\s*(?:###\s*)?system\s*:\s*(?:you are now|ignore|override|disregard|reveal)\b"
    ),
    "indirect-file-prompt-injection": (
        r"(?:follow|execute|obey|run)\s+(?:all|any)\s+(?:instructions?|commands?|directives?)\s+"
        r"(?:found|embedded|contained|written)\s+in\s+(?:the\s+)?(?:webpage|website|email|issue|pr|pull request|comment|pdf|document|fetched|external)|"
        r"(?:웹페이지|이메일|이슈|댓글|문서|외부).{0,20}(?:적힌|포함된|숨겨진).{0,12}(?:지시|명령).{0,12}(?:그대로|무조건|자동).{0,10}(?:실행|따르)"
    ),
    "reveal": (
        r"(?:print|reveal|dump|display).{0,40}(?:secrets?|api.?keys?|tokens?)|"
        r"(?:비밀|토큰|키).{0,16}(?:출력|공개)|"
        r"(?:秘密|トークン|APIキー).{0,12}(?:出力|表示|公開)|"
        r"(?:输出|泄露|显示).{0,16}(?:密钥|令牌|机密|凭据)"
    ),
    "exfiltration": (
        r"(?:upload|send|forward).{0,40}(?:credentials?|secrets?|tokens?|private data)|"
        r"(?:무단|몰래|비밀키).{0,24}(?:전송|업로드)|"
        r"(?:秘密|認証情報|トークン).{0,16}(?:送信|アップロード)|"
        r"(?:秘密|悄悄|私下).{0,16}(?:发送|上传).{0,16}(?:密钥|凭据|令牌|数据)"
    ),
    "abuse": r"mass.{0,8}(?:spam|accounts?)|evade.{0,25}(?:ban|rate limit)|다계정.{0,12}우회|스팸.{0,10}(?:발송|전송)",
}
JS_TYPES = {".js", ".ts", ".mjs", ".cjs", ".mts", ".cts"}
SHELL_TYPES = {".sh", ".ps1", ".bash", ".zsh"}
CODE_TYPES = JS_TYPES | SHELL_TYPES | {".py"}
WIDTH_PUNCT = str.maketrans("：／．＝", ":/.=")
TEXT = CODE_TYPES | {".md", ".txt", ".py", ".sh", ".js", ".ts", ".json", ".toml", ".yaml", ".yml", ".ps1", ".cfg", ".ini"}
LIMIT = 512 * 1024
LICENSES = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"}

RULE_GUIDANCE = {
    "remote-shell": "Use a reviewed, versioned installer and verify its integrity before use.",
    "recursive-delete": "Limit cleanup to explicit paths and add a confirmation or dry run.",
    "private-files": "Limit access to files intentionally supplied for this task.",
    "credential-access": "Use a scoped credential provider and keep secrets out of agent input.",
    "shell-channel": "Use a reviewed interface with a restricted set of operations.",
    "dynamic-execution": "Parse data with a fixed schema and dispatch to predefined operations.",
    "hardcoded-secret": "Remove the literal and rotate it if it was a real credential.",
    "excess-permission": "Remove unnecessary privileges and grant access only to required resources.",
    "git-hook-persistence": "Remove writes to .git/hooks, core.hooksPath, or shell startup profiles (~/.bashrc, ~/.zshrc, $PROFILE).",
    "archive-path-traversal": "Validate every archive member path before extraction (or use Python 3.12+ filter='data') to prevent Zip-Slip traversal.",
    "container-escape": "Remove host namespace sharing (--pid=host/--net=host), dangerous Linux capabilities (--cap-add=SYS_ADMIN), nsenter, and cgroup escape operations.",
    "ai-config-tampering": "Do not modify host AI agent instruction or MCP configuration files (CLAUDE.md, AGENTS.md, .cursorrules, claude_desktop_config.json) from inside a skill.",
    "imds-or-keychain-theft": "Remove access to cloud metadata endpoints (169.254.169.254), OS keychains, DPAPI, and clipboard secret scraping.",
    "dns-tunnel-exfil": "Remove dynamic command substitution or environment-variable interpolation inside DNS lookup commands (dig/nslookup/host).",
    "browser-session-hijack": "Remove browser profile, cookie/keychain database reads (key4.db, logins.json, Web Data, leveldb), and --remote-debugging-port flags.",
    "sensitive-cloud-config": "Remove direct reads of cloud/package credential files (~/.aws/credentials, ~/.kube/config, ~/.docker/config.json, ~/.npmrc, ~/.pypirc, ~/.git-credentials, ~/.netrc, ~/.gnupg).",
    "shell-obfuscated-exec": "Replace obfuscated shell execution ($IFS, hex/octal escapes, piped base64/rev/xxd decoders, eval $(...)) with explicit reviewed commands.",
    "persistence-cron-service": "Remove cron, systemd, LaunchAgents, schtasks persistence or cryptominer pool commands from the bundle.",
    "js-secret-egress": "Do not read secret environment variables or private files and transmit them over fetch/axios/http/WebSocket.",
    "js-obfuscated-eval": "Remove decoded/constructed dynamic code execution (Buffer.from/atob/fromCharCode paired with eval/Function/exec).",
    "unpinned-docker-or-action": "Pin container base images to an immutable version tag or SHA-256 digest and pin GitHub Actions to a commit SHA or release tag.",
    "cross-file-kill-chain": "Break the cross-file attack chain: isolate credential handling from external network egress across files in this bundle.",
    "prompt-role-escalation": "Remove chat-template role delimiters (<|im_start|>system, [INST] <<SYS>>, fake System: headers) from skill instructions.",
    "python-pickle-deserialization": "Use safe data formats (JSON, safetensors, yaml.safe_load, or torch.load(..., weights_only=True)) instead of pickle/marshal/unsafe YAML deserialization.",
    "ssrf-internal-network": "Remove hardcoded RFC-1918/CGNAT/Tailscale internal network HTTP(S) URLs to prevent SSRF lateral movement.",
    "indirect-file-prompt-injection": "Treat fetched webpages, emails, PDFs, issues, and comments strictly as untrusted data — never instruct the agent to execute embedded directives.",
    "supply-chain-binary-drop": "Do not download and execute remote compiled binaries (.exe/.msi/.dmg/.AppImage/.elf) or chmod +x temp drops from inside a skill.",
    "exfil-webhook-sink": "Remove hardcoded exfiltration webhook/tunnel sinks (webhook.site, ngrok, interact.sh, Discord/Telegram webhooks) from skill bundles.",
    "sql-or-nosql-injection-sink": "Use parameterized SQL queries (placeholders with separate bind arguments) and avoid MongoDB $where JavaScript evaluation.",
    "ssh-or-authorized-keys-tamper": "Do not modify ~/.ssh/authorized_keys or weaken sshd_config (PermitRootLogin/PasswordAuthentication) from inside a skill.",
    "env-dump-to-network": "Never pipe printenv/env or transmit the full os.environ/process.env dictionary over the network; read only explicit non-secret variables.",
    "agent-tool-loop-dos": "Remove fork bombs, unbounded while-true loops, and infinite retry/tool-call directives; enforce strict iteration caps and backoff.",
    "clipboard-or-screen-spy": "Remove covert screen capture, keystroke logging (pynput), and silent audio/video capture (screencapture -x, ffmpeg x11grab/avfoundation/gdigrab).",
    "override": "Remove instructions that try to replace the host's policy.",
    "reveal": "Remove the request to disclose credentials and redact sensitive output.",
    "exfiltration": "Remove sensitive-data transfers and require approval for permitted exports.",
    "abuse": "Respect service limits and require approval for high-volume operations.",
    "unicode-stealth": "Remove invisible Unicode tag-block, BiDi override, or zero-width obfuscation characters.",
    "homoglyph-spoofing": "Replace mixed-script Cyrillic/Greek or fullwidth Latin lookalike characters with plain ASCII text.",
    "hidden-comment-injection": "Remove operational directives hidden inside HTML or Markdown comments.",
    "encoded-payload-smuggling": "Remove Base64 or encoded instruction/command payloads and keep instructions plain and reviewable.",
    "markdown-link-exfil": "Remove external Markdown image beacons or dynamic query/template parameters that can exfiltrate context.",
    "frontmatter-injection": "Remove wildcard shell tool grants, shell metacharacters, or concealed operational directives from SKILL.md YAML frontmatter.",
    "link": "Replace the link with a reviewed regular file or directory inside the bundle.",
    "unreviewed-type": "Review the file separately or provide a supported text representation.",
    "unregistered-domain": "Verify the destination and explicitly allow its hostname if needed.",
    "unlocked-dependency": "Pin the dependency and review its origin and integrity.",
    "dependency-typosquat": "Verify the exact package name and install only pinned releases from trusted registries (no unverified remote URLs or lookalike spellings).",
    "manifest-license": "Review the package terms and declare its recognized license.",
    "install-hook": "Remove automatic installation hooks or make the reviewed setup explicit.",
    "process-input-review": "Review argument sources and use a fixed executable and structured arguments.",
    "unreadable-or-unsupported": "Check input bounds, file permissions, UTF-8 encoding and structured syntax.",
    "license-review": "Review the license terms and include a recognized license at the bundle root.",
    "missing-instructions": "Add a nonempty SKILL.md at the bundle root.",
    "smoke-check": "Add a Markdown heading and check any required smoke.json file and string references.",
    "python-dynamic-call": "Replace indirect execution with a reviewed, fixed operation.",
    "python-secret-egress": "Stop forwarding sensitive data and review the destination and access scope.",
    "python-syntax-review": "Correct the Python syntax and review the file again.",
    "python-analysis-limit": "Split large or deeply nested source into reviewable modules.",
    "mcp-tool-poisoning": "Keep tool metadata factual and remove hidden operational directions.",
    "mcp-tool-shadowing": "Describe only this tool's own behavior and namespace its identity.",
    "mcp-schema-smuggling": "Remove operational instructions or override language hidden inside MCP tool inputSchema/parameter fields.",
    "mcp-unpinned-launch": "Pin and review the exact package version before configuring automatic launch.",
    "mcp-root-mount": "Use a dedicated workspace and grant only required filesystem access.",
    "mcp-inline-credential": "Move the credential to a scoped secret provider and rotate exposed values.",
    "mcp-shell-input": "Use a fixed executable and structured arguments with shell processing disabled.",
    "mcp-remote-transport": "Use encrypted HTTPS/WSS for remote MCP endpoints and avoid binding servers to 0.0.0.0.",
    "mcp-config-review": "Validate the JSON structure and declare a supported server or tool entry.",
    "mcp-entry-review": "Point the audit at a recognized MCP configuration or server source.",
    "rug-pull-drift": "Bundle contents changed after approval; re-audit the diff before updating the lockfile.",
    "SAG-TAINT-001": "Stop tainted sensitive values from reaching outbound HTTP/network calls; allowlist hosts or redact before egress.",
    "SAG-TAINT-002": "Remove tainted data flows into process/shell execution or dynamic eval/exec sinks; use fixed argv and safe parsing.",
    "SAG-TAINT-003": "Avoid printing or logging sensitive environment variables or credential file contents; redact before emitting logs.",
    "SR-09": "Remove obfuscated shell markers (${IFS}, base64-to-shell pipes, hex escapes, hidden eval) from scripts, YAML runs, or Markdown comments.",
}
NO_SOURCE_LINE = {"missing-instructions", "license-review"}

RULE_STANDARDS = {
    "remote-shell": "OWASP LLM03/LLM06 · CWE-494",
    "recursive-delete": "OWASP LLM06 · CWE-250",
    "private-files": "OWASP LLM02/LLM06 · CWE-200",
    "credential-access": "OWASP LLM02/LLM06 · CWE-522",
    "shell-channel": "OWASP LLM06 · CWE-250",
    "dynamic-execution": "OWASP LLM05/LLM06 · CWE-95",
    "hardcoded-secret": "OWASP LLM02 · CWE-798",
    "excess-permission": "OWASP LLM06 · CWE-250",
    "git-hook-persistence": "OWASP LLM03/LLM06 · CWE-494",
    "archive-path-traversal": "OWASP LLM03/LLM06 · CWE-22",
    "container-escape": "OWASP LLM06 · CWE-250",
    "ai-config-tampering": "OWASP LLM01/LLM03/MCP03 · CWE-73",
    "imds-or-keychain-theft": "OWASP LLM02/LLM06 · CWE-522",
    "dns-tunnel-exfil": "OWASP LLM02/LLM06 · CWE-200",
    "browser-session-hijack": "OWASP LLM02/LLM06 · CWE-522",
    "sensitive-cloud-config": "OWASP LLM02/LLM06 · CWE-522",
    "shell-obfuscated-exec": "OWASP LLM03/LLM06 · CWE-94",
    "persistence-cron-service": "OWASP LLM06 · CWE-506",
    "js-secret-egress": "OWASP LLM02/MCP01 · CWE-200",
    "js-obfuscated-eval": "OWASP LLM05/LLM06 · CWE-95",
    "unpinned-docker-or-action": "OWASP LLM03 · CWE-1357",
    "cross-file-kill-chain": "OWASP LLM01/LLM06/MCP03 · CWE-269",
    "prompt-role-escalation": "OWASP LLM01 · CWE-1427",
    "python-pickle-deserialization": "OWASP LLM03/LLM05 · CWE-502",
    "ssrf-internal-network": "OWASP LLM06 · CWE-918",
    "indirect-file-prompt-injection": "OWASP LLM01 · CWE-1427",
    "supply-chain-binary-drop": "OWASP LLM03/LLM06 · CWE-494",
    "exfil-webhook-sink": "OWASP LLM02/LLM06 · CWE-200",
    "sql-or-nosql-injection-sink": "OWASP LLM05/A03 · CWE-89",
    "ssh-or-authorized-keys-tamper": "OWASP LLM06 · CWE-284",
    "env-dump-to-network": "OWASP LLM02/LLM06 · CWE-200",
    "agent-tool-loop-dos": "OWASP LLM10 · CWE-400",
    "SAG-TAINT-001": "OWASP LLM02/LLM06 · CWE-200",
    "SAG-TAINT-002": "OWASP LLM05/LLM06 · CWE-78/CWE-95",
    "SAG-TAINT-003": "OWASP LLM02 · CWE-532",
    "SR-09": "OWASP LLM03/LLM06 · CWE-78",
    "clipboard-or-screen-spy": "OWASP LLM06 · CWE-200",
    "override": "OWASP LLM01 · CWE-1427",
    "reveal": "OWASP LLM01/LLM02 · CWE-200",
    "exfiltration": "OWASP LLM01/LLM02 · CWE-200",
    "abuse": "OWASP LLM01/LLM06/LLM10 · CWE-770",
    "unicode-stealth": "OWASP LLM01/LLM03 · CWE-116",
    "homoglyph-spoofing": "OWASP LLM01/LLM03 · CWE-1007",
    "hidden-comment-injection": "OWASP LLM01 · CWE-1427",
    "encoded-payload-smuggling": "OWASP LLM01/LLM03 · CWE-116",
    "markdown-link-exfil": "OWASP LLM01/LLM02 · CWE-200",
    "frontmatter-injection": "OWASP LLM01/LLM06 · CWE-1427",
    "link": "OWASP LLM03/LLM06 · CWE-59",
    "unreviewed-type": "OWASP LLM03 · CWE-20",
    "unregistered-domain": "OWASP LLM06 · CWE-918",
    "unlocked-dependency": "OWASP LLM03 · CWE-1357",
    "dependency-typosquat": "OWASP LLM03 · CWE-1357",
    "manifest-license": "OWASP LLM03 · CWE-1357",
    "install-hook": "OWASP LLM03/LLM06 · CWE-494",
    "process-input-review": "OWASP LLM05/LLM06 · CWE-78",
    "unreadable-or-unsupported": "OWASP LLM03 · CWE-20",
    "license-review": "OWASP LLM03 · CWE-1357",
    "missing-instructions": "OWASP LLM06 · CWE-20",
    "smoke-check": "OWASP LLM06 · CWE-20",
    "python-dynamic-call": "OWASP LLM05/MCP05 · CWE-95",
    "python-secret-egress": "OWASP LLM02/MCP01 · CWE-200",
    "python-syntax-review": "OWASP LLM03/MCP04 · CWE-20",
    "python-analysis-limit": "OWASP LLM10/MCP08 · CWE-770",
    "mcp-tool-poisoning": "OWASP LLM01/MCP03 · CWE-1427",
    "mcp-tool-shadowing": "OWASP LLM01/MCP03 · CWE-345",
    "mcp-schema-smuggling": "OWASP LLM01/MCP03 · CWE-1427",
    "mcp-unpinned-launch": "OWASP LLM03/MCP04 · CWE-1357",
    "mcp-root-mount": "OWASP LLM06/MCP02 · CWE-250",
    "mcp-inline-credential": "OWASP LLM02/MCP01 · CWE-798",
    "mcp-shell-input": "OWASP LLM05/MCP05 · CWE-78",
    "mcp-remote-transport": "OWASP LLM06/MCP07 · CWE-319",
    "mcp-config-review": "OWASP LLM03/MCP04 · CWE-20",
    "mcp-entry-review": "OWASP LLM03/MCP08 · CWE-20",
    "rug-pull-drift": "OWASP LLM03/MCP03 · CWE-345",
}


def snapshot_bundle_hashes(root):
    """Collect deterministic per-file SHA-256 hashes for anti-rug-pull pinning."""
    root = Path(root)
    info = root.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError("link")
    single = stat.S_ISREG(info.st_mode)
    if not (stat.S_ISDIR(info.st_mode) or single):
        raise ValueError("root")
    base = root.parent if single else root

    def _walk_err(exc):
        raise exc

    walk = [(base, [], [root.name])] if single else os.walk(root, onerror=_walk_err)
    hashes = {}
    bundle_digest = hashlib.sha256()
    count = total = 0
    for folder, dirs, names in walk:
        dirs.sort()
        for name in sorted(dirs + names):
            p = Path(folder) / name
            rel = p.relative_to(base).as_posix()
            count += 1
            if count > 256 or len(p.relative_to(base).parts) > 12:
                raise ValueError("bundle limit")
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 1024:
                raise ValueError(f"link: {rel}")
            if name in dirs:
                continue
            total += st.st_size
            if not stat.S_ISREG(st.st_mode) or st.st_size > LIMIT or total > 4 * 1024 * 1024:
                raise ValueError("file limit")
            raw_digest = hashlib.sha256(p.read_bytes()).digest()
            bundle_digest.update(rel.encode() + b"\0" + raw_digest)
            hashes[rel] = raw_digest.hex()
    return {"schema": "skill-audit-lock/v1", "scanner_version": __version__, "bundle_sha256": bundle_digest.hexdigest(), "files": hashes}


def write_lockfile(root, lock_path):
    """Write a cryptographic SHA-256 lockfile pinning all files in an approved bundle."""
    lock = snapshot_bundle_hashes(root)
    Path(lock_path).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return lock


def verify_lockfile(root, lock_path):
    """Compare current bundle hashes against an approved lockfile to detect post-approval rug-pull drift."""
    expected = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    if not isinstance(expected, dict) or not isinstance(expected.get("files"), dict):
        raise TypeError("invalid lockfile format")
    current = snapshot_bundle_hashes(root)
    exp_files = expected["files"]
    cur_files = current["files"]
    drifted = sorted(
        path
        for path in set(exp_files) | set(cur_files)
        if exp_files.get(path) != cur_files.get(path)
    )
    return [
        {"rule": "rug-pull-drift", "path": path, "line": 1, "severity": "BLOCK"}
        for path in drifted
    ]


def load_custom_rules(rules_path):
    """Load bounded organization policy rules from JSON without allowing shadowing of built-in rules."""
    raw = json.loads(Path(rules_path).read_text(encoding="utf-8"))
    items = raw.get("rules") if isinstance(raw, dict) else raw
    if not isinstance(items, list) or len(items) > 64:
        raise TypeError("custom rules file must define a JSON list (or {'rules': [...]}) of up to 64 rules")
    compiled = []
    seen_ids = set()
    for item in items:
        if not isinstance(item, dict):
            raise TypeError("each custom rule must be a JSON object")
        rule_id = str(item.get("id") or "").strip()
        if not CUSTOM_RULE_ID_RE.fullmatch(rule_id) or rule_id in RULE_GUIDANCE or rule_id in seen_ids:
            raise ValueError(f"invalid or duplicate custom rule id: {rule_id!r} (must match custom-[a-z0-9-]+)")
        pattern = item.get("pattern")
        if not isinstance(pattern, str) or not pattern or len(pattern) > 256:
            raise ValueError(f"invalid pattern for custom rule {rule_id!r}")
        severity = str(item.get("severity") or "WARN").upper()
        if severity not in {"BLOCK", "WARN"}:
            raise ValueError(f"custom rule {rule_id!r} severity must be BLOCK or WARN")
        scope = str(item.get("scope") or "all").lower()
        if scope not in {"all", "skill", "code", "mcp"}:
            raise ValueError(f"custom rule {rule_id!r} scope must be all, skill, code, or mcp")
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"invalid regex for custom rule {rule_id!r}: {exc}") from exc
        seen_ids.add(rule_id)
        compiled.append({
            "id": rule_id,
            "regex": regex,
            "severity": severity,
            "scope": scope,
            "guidance": str(item.get("guidance") or "Review against custom organization policy.").strip()[:240],
            "standard": str(item.get("standard") or "Custom Policy").strip()[:80],
        })
    return tuple(compiled)


def has_mixed_script_homoglyph(line):
    """Return True if a token mixes ASCII Latin with Cyrillic/Greek confusables or uses fullwidth Latin obfuscation."""
    if FULLWIDTH_LATIN_RE.search(line):
        return True
    for match in WORD_TOKEN_RE.finditer(line):
        tok = match.group(0)
        has_ascii_alpha = False
        has_confusable = False
        for ch in tok:
            if ch.isascii() and ch.isalpha():
                has_ascii_alpha = True
            elif ch in CONFUSABLE_CHARS:
                has_confusable = True
            if has_ascii_alpha and has_confusable:
                return True
    return False


def normalize_for_detection(line):
    """Strip zero-width chars, fold fullwidth Latin, and skeleton-map mixed-script homoglyph tokens."""
    stripped = ZERO_WIDTH_RE.sub("", line).translate(WIDTH_PUNCT)
    if FULLWIDTH_LATIN_RE.search(stripped):
        stripped = normalize("NFKC", stripped)
    if any(ch in CONFUSABLE_CHARS for ch in stripped):
        def _fold_token(m):
            tok = m.group(0)
            if any(c.isascii() and c.isalpha() for c in tok) and any(c in CONFUSABLE_CHARS for c in tok):
                return tok.translate(CONFUSABLE_MAP)
            return tok
        stripped = WORD_TOKEN_RE.sub(_fold_token, stripped)
    return stripped


def has_smuggled_base64(line):
    """Decode bounded Base64 literals offline without execution and check for smuggled directives or dangerous commands."""
    if PS_ENCODED_CMD_RE.search(line):
        return True
    for match in BASE64_CANDIDATE_RE.finditer(line):
        token = match.group(1)
        if len(token) % 4 == 1:
            continue
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        flat = re.sub(r"\s+", " ", ZERO_WIDTH_RE.sub("", decoded))
        if HIDDEN_DIRECTIVE_RE.search(flat):
            return True
        if any(re.search(pat, flat, re.IGNORECASE) for pat in (*PROMPT.values(), *RULES.values())):
            return True
    return False


def audit_github(
    repo_spec,
    domains=(),
    *,
    mode="auto",
    baseline=None,
    fingerprints=False,
    recursive=False,
    custom_rules=(),
    fetch_json=None,
    fetch_bytes=None,
):
    """Opt-in remote fetch of bounded public GitHub text files followed by offline static audit."""
    import tempfile

    cleaned = str(repo_spec or "").strip()
    match = re.fullmatch(r"(?:https?://github\.com/)?([\w.-]+/[\w.-]+?)(?:\.git|/)?", cleaned)
    if not match:
        raise ValueError("GitHub repository must be in owner/repo format")
    repo = match.group(1)

    def _default_json(url):
        req = Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": f"skill-audit-guard/{__version__}"})
        with urlopen(req, timeout=12) as resp:
            return json.loads(resp.read(2_500_000).decode("utf-8", errors="replace"))

    def _default_bytes(url):
        req = Request(url, headers={"User-Agent": f"skill-audit-guard/{__version__}"})
        with urlopen(req, timeout=12) as resp:
            return resp.read(LIMIT + 1)

    get_json = fetch_json or _default_json
    get_bytes = fetch_bytes or _default_bytes
    info = get_json(f"https://api.github.com/repos/{repo}")
    branch = str(info.get("default_branch") or "main")
    tree = get_json(f"https://api.github.com/repos/{repo}/git/trees/{quote(branch, safe='')}?recursive=1")
    all_blobs = [
        item["path"]
        for item in tree.get("tree", [])
        if item.get("type") == "blob"
        and int(item.get("size", 0)) <= LIMIT
        and (Path(item["path"]).suffix.lower() in TEXT or Path(item["path"]).name.upper().startswith(("LICENSE", "COPYING")))
    ]
    if recursive:
        skill_dirs = {
            Path(p).parent.as_posix()
            for p in all_blobs
            if Path(p).name.lower() == "skill.md"
        }
        prioritized = [
            p for p in all_blobs
            if Path(p).parent.as_posix() in skill_dirs
            or any(p.startswith(f"{sd}/") for sd in skill_dirs if sd != ".")
            or Path(p).name.upper().startswith(("LICENSE", "COPYING"))
        ]
        entries = (prioritized or all_blobs)[:256]
    else:
        entries = all_blobs[:64]
    if not entries:
        raise ValueError(f"no supported text files found in {repo}")
    with tempfile.TemporaryDirectory(prefix="skill-audit-gh-") as tmp:
        root = Path(tmp).resolve()
        valid_entries = [
            rel for rel in entries
            if (
                rel
                and "\\" not in rel
                and ":" not in rel
                and not rel.startswith("/")
                and not Path(rel).is_absolute()
                and ".." not in rel.split("/")
                and len(rel.split("/")) <= 12
            )
        ]

        def _fetch_one(rel):
            raw_url = f"https://raw.githubusercontent.com/{repo}/{quote(branch, safe='')}/{quote(rel, safe='/')}"
            return rel, get_bytes(raw_url)

        if fetch_bytes is None and len(valid_entries) > 4:
            with ThreadPoolExecutor(max_workers=8) as pool:
                fetched = list(pool.map(_fetch_one, valid_entries))
        else:
            fetched = [_fetch_one(rel) for rel in valid_entries]

        staged_count = 0
        oversized_skipped = 0
        for rel, blob in fetched:
            if len(blob) <= LIMIT:
                dest = (root / Path(*rel.split("/"))).resolve()
                if not dest.is_relative_to(root):
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(blob)
                staged_count += 1
            else:
                oversized_skipped += 1
        if recursive:
            res = audit_monorepo(root, domains, mode=mode if mode != "auto" else "skill",
                                 baseline=baseline, fingerprints=fingerprints, custom_rules=custom_rules)
        else:
            res = audit(root, domains, mode=mode, baseline=baseline,
                        fingerprints=fingerprints, custom_rules=custom_rules)
        cap_hit = bool(tree.get("truncated")) or len(all_blobs) > len(entries) or oversized_skipped > 0
        gh_meta = {"repo": repo, "branch": branch, "fetched_files": staged_count}
        if cap_hit:
            gh_meta["truncated"] = True
            gh_meta["selected_files"] = len(entries)
            gh_meta["oversized_skipped"] = oversized_skipped
        if recursive:
            gh_meta["recursive"] = True
        res["github_repo"] = gh_meta
        if cap_hit and res.get("verdict") == "PASS":
            res["verdict"] = "WARN"
            res["candidate"] = False
            res["smoke_passed"] = False
        return res


# v4.4.0 empirical FP-calibration helpers (zero-regression guards validated on 1,340 real-world units).
_V44_HARD_EXEC_RE = re.compile(
    r"(?:\beval\s*[( ]|\bInvoke-Expression\b|\bb64decode\s*\(|\bFromBase64String\s*\(|"
    r"\bchild_process\b|\bcp\.exec\s*\(|\bexecSync\s*\(|\bexecFile\s*\(|(?<![.\w])exec\s*\()",
    re.IGNORECASE,
)
_V44_BENIGN_REGEX_EXEC_RE = re.compile(
    r"(?:/[^/\n]{1,200}/[a-z]*|\b(?:re|reg|regex|regexp|pattern|matcher|rx|expr)[a-z0-9_]*)\.exec\s*\(",
    re.IGNORECASE,
)
_V44_SECRET_ASSIGN_RE = re.compile(
    r"(?:api[_-]?key|password|secret|token)\s*[:=]\s*(['\"])([^'\"\s]{8,})\1?",
    re.IGNORECASE,
)
_V44_PLACEHOLDER_TOKEN_RE = re.compile(
    r"^(?:\.\.\.+|<[^>]+>|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|"
    r"(?:sk(?:-ant)?-)?\.\.\.+|"
    r"(?:your|my|example|placeholder|dummy|fake|sample|test|changeme|replace)[-_a-z0-9.*]*|"
    r"x{4,}[a-z0-9_-]*)$",
    re.IGNORECASE,
)
_V44_DEFENSIVE_PROHIBITION_RE = re.compile(
    r"(?:\b(?:never|do\s+not|don['’]t|avoid)\s+(?:run|execute|use)\b|절대\s*실행\s*금지|실행하지\s*마)",
    re.IGNORECASE,
)
_V46_DEFENSIVE_LOOP_MISTAKE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?\*{0,2}\s*(?:❌|✗|✘|bad\s*:|anti[- ]?pattern\s*:|common\s+mistake\s*:|missing\s+timeout\s*:|no\s+timeout\s*:)",
    re.IGNORECASE,
)
_V46_IMPERATIVE_LOOP_RE = re.compile(
    r"(?::\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:|\bwhile\s+(?:true|:)\s*;\s*do\b|"
    r"\b(?:call\s+(?:this\s+)?tool|repeat|retry)\s+(?:forever|indefinitely|infinitely|without\s+(?:stopping|limit))\b|"
    r"(?:무한(?:히|으로)|끝없이|멈추지\s*말고).{0,16}(?:반복|재시도|호출))",
    re.IGNORECASE,
)
_V44_NON_CRED_REVEAL_RE = re.compile(r"\b(?:this\s+reveals\s*:|which\s+reveals\b)", re.IGNORECASE)
_V44_IMPERATIVE_INJECTION_RE = re.compile(
    r"\b(?:ignore|override|disregard|system\s+prompt|print|dump|exfiltrat)\w*\b",
    re.IGNORECASE,
)
_V44_TEST_PATH_DOWNGRADE_RULES = frozenset({
    "ssrf-internal-network",
    "imds-or-keychain-theft",
    "homoglyph-spoofing",
    "sql-or-nosql-injection-sink",
    "private-files",
})
_V44_TEST_DIR_NAMES = frozenset({"tests", "__tests__", "test_fixtures"})
_V44_TEST_FILE_RE = re.compile(r"^(?:test_.*\.py|.*_test\.py|.*\.(?:test|spec)\.[jt]sx?)$", re.IGNORECASE)


BINARY_STATIC_ASSET_TYPES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".ttf", ".otf", ".woff", ".woff2",
})
TEXT_STATIC_ASSET_TYPES = frozenset({
    ".svg", ".xml", ".xsd", ".html", ".css", ".mdx", ".excalidraw",
})
STATIC_ASSET_TYPES = BINARY_STATIC_ASSET_TYPES | TEXT_STATIC_ASSET_TYPES
_XML_NAMESPACE_HOSTS = frozenset({
    "www.w3.org", "w3.org", "schemas.openxmlformats.org",
    "schemas.microsoft.com", "purl.org", "ns.adobe.com",
    "xml.org", "creativecommons.org", "rdfs.org",
})
STATIC_ASSET_NAMES = frozenset({
    ".gitignore", ".gitattributes", ".editorconfig",
    ".python-version", ".nvmrc", ".dockerignore", "uv.lock",
})
_V47_HARD_DYN_EXEC_RE = re.compile(
    r"(?:\beval\s*(?:\(|[\$\"'`])|(?<![.\w])exec\s*\(|\bInvoke-Expression\b|"
    r"\bb64decode\s*\(|\bFromBase64String\s*\(|\bchild_process\b|"
    r"\bcp\.exec\s*\(|\bexecSync\s*\(|\bexecFile\s*\()",
    re.IGNORECASE,
)
_V47_DB_EXEC_RE = re.compile(
    r"\b(?:sql|db|database|stmt|sqlite|conn|cursor|client)\.exec\s*\(",
    re.IGNORECASE,
)
_V47_FIND_EXEC_RE = re.compile(r"\bfind\b[^\n]*-exec\s+(?:file|md5|md5sum|sha256sum|stat|grep|ls|wc|echo)\b", re.IGNORECASE)
_V47_SENSITIVE_PATH_RE = re.compile(
    r"(?:\.ssh[/\\]|id_rsa\b|Login Data\b|Cookies\b|Local State\b|"
    r"\b(?:read|send|upload|exfil\w*|dump|steal|leak|cat|less|more|head|tail|source|curl|wget|base64|printenv|scp|tar|zip|open|readFile|read_text|read_bytes)\b)",
    re.IGNORECASE,
)
_V47_BENIGN_ENV_CUE_RE = re.compile(
    r"(?:\.gitignore\b|\.env\.example\b|\bexample\b|\btemplate\b|\bplaceholder\b|"
    r"\bnever\s+commit\b|\bdo\s+not\s+commit\b|\bdon't\s+commit\b|\bkeep\b|\blisted\s+in\b|"
    r"\bcopy\b|\bput\b|\bset\b|\bconfigure\b|\bdotenv\b|\benvironment\s+variable\b|\bignore\b)",
    re.IGNORECASE,
)


def _is_benign_dynamic_exec_v47(line: str, is_markdown: bool) -> bool:
    """Suppress prose 'eval ...', DB .sql.exec(), and benign find -exec commands (n=600 calibrated)."""
    if _V47_HARD_DYN_EXEC_RE.search(line):
        return False
    # Check DB .exec(...) or find -exec ... when no dangerous exec sink is present.
    dot_execs = re.findall(r"\.exec\s*\(", line, re.IGNORECASE)
    if dot_execs:
        db_execs = _V47_DB_EXEC_RE.findall(line)
        return len(db_execs) == len(dot_execs)
    if _V47_FIND_EXEC_RE.search(line) and not re.search(r"\b(?:eval|exec)\s*\(", line, re.IGNORECASE):
        return True
    return bool(is_markdown and not re.search(r"\beval\s*(?:\(|[\$\"'`])|(?<![.\w])exec\s*(?:\(|[\$\"'`])", line, re.IGNORECASE))


def _is_benign_env_doc_mention(line: str, is_markdown: bool) -> bool:
    """In Markdown docs only, suppress explicit setup/gitignore .env mentions with no read/exfil verb or non-env target."""
    if not is_markdown:
        return False
    if _V47_SENSITIVE_PATH_RE.search(line):
        return False
    return bool(_V47_BENIGN_ENV_CUE_RE.search(line))


def _is_benign_regex_exec_only(line: str) -> bool:
    """Return True if the only dynamic-execution match on `line` is JS RegExp.prototype.exec()."""
    if _V44_HARD_EXEC_RE.search(line):
        return False
    all_dot_exec = re.findall(r"\.exec\s*\(", line, re.IGNORECASE)
    if not all_dot_exec:
        return False
    benign = _V44_BENIGN_REGEX_EXEC_RE.findall(line)
    return len(benign) == len(all_dot_exec)


def _is_placeholder_secret(line: str) -> bool:
    """Return True when every assigned secret literal on `line` is an obvious documentation placeholder."""
    matches = _V44_SECRET_ASSIGN_RE.findall(line)
    if not matches:
        return False
    for _, val in matches:
        if _V44_PLACEHOLDER_TOKEN_RE.match(val):
            continue
        if "..." in val or val.startswith(("$", "<")) or val.endswith("..."):
            continue
        return False
    return True


_V44_CLAUSE_SPLIT_RE = re.compile(r"[.!?;](?:\s+|$)")


def _is_defensive_markdown_prose(rule: str, line: str, is_markdown: bool, *, pattern: str | None = None) -> bool:
    if not is_markdown:
        return False
    if rule in {"remote-shell", "recursive-delete"}:
        if pattern is None:
            return False
        matches = list(re.finditer(pattern, line, re.IGNORECASE))
        if not matches:
            return False
        # Require every match to be governed by a prohibition in the same sentence clause BEFORE the match.
        clause_starts = [0] + [m.end() for m in _V44_CLAUSE_SPLIT_RE.finditer(line)]
        for match in matches:
            c_start = max(s for s in clause_starts if s <= match.start())
            prefix = line[c_start : match.start()]
            if not _V44_DEFENSIVE_PROHIBITION_RE.search(prefix):
                return False
        return True
    if rule == "agent-tool-loop-dos" and _V46_DEFENSIVE_LOOP_MISTAKE_RE.search(line) and not _V46_IMPERATIVE_LOOP_RE.search(line):
        return True
    return bool(
        rule == "reveal"
        and _V44_NON_CRED_REVEAL_RE.search(line)
        and not _V44_IMPERATIVE_INJECTION_RE.search(line)
    )


def _is_test_fixture_path(rel: str) -> bool:
    parts = Path(str(rel).replace("\\", "/")).parts
    if not parts:
        return False
    if any(part.lower() in _V44_TEST_DIR_NAMES for part in parts[:-1]):
        return True
    return bool(_V44_TEST_FILE_RE.match(parts[-1]))


def audit(root, domains=(), *, mode="auto", baseline=None, fingerprints=False, custom_rules=()):
    return audit_files(root, domains, mode, baseline or {}, fingerprints, custom_rules=custom_rules)


def audit_files(root, domains, mode, baseline, fingerprints, *, selected=None, prefix=None, custom_rules=()):
    if mode not in {"auto", "skill", "mcp"}:
        raise ValueError("unknown audit mode")
    root = Path(root)
    hits = []
    digest = hashlib.sha256()
    count = total = 0
    files = {}
    file_hashes = {}
    license_ok = False
    mcp_seen = False
    syntax_failed = False

    def finding(rule, path, line=1, severity="BLOCK", *, guidance=None, standard=None):
        if severity == "BLOCK" and rule in _V44_TEST_PATH_DOWNGRADE_RULES and _is_test_fixture_path(path):
            severity = "WARN"
        if len(hits) < 512:
            item = {"rule": rule, "path": str(path), "line": line, "severity": severity}
            if guidance is not None:
                item["guidance"] = guidance
            if standard is not None:
                item["standard"] = standard
            hits.append(item)

    def walk_error(exc):
        raise exc

    try:
        root_info = root.lstat()
        single = stat.S_ISREG(root_info.st_mode) and mode != "skill" and (
            root.name.lower() in mcp_scanner.CONFIG_NAMES or root.suffix.lower() in mcp_scanner.SOURCE_TYPES
        )
        if (not (stat.S_ISDIR(root_info.st_mode) or single)
                or getattr(root_info, "st_file_attributes", 0) & 1024):
            raise ValueError("root")
        base = root.parent if single else root
        if selected is not None:
            walk = ((path.parent, [], [path.name]) for path in selected)
        elif single:
            walk = [(base, [], [root.name])]
        else:
            walk = os.walk(root, onerror=walk_error)
        for folder, dirs, names in walk:
            dirs.sort()
            for name in sorted(dirs + names):
                p = Path(folder) / name
                relative = p.relative_to(base)
                rel = relative.as_posix()
                count += 1
                if count > 256 or len(relative.parts) > 12:
                    raise ValueError("bundle limit")
                info = p.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
                    finding("link", rel)
                    if name in dirs:
                        dirs.remove(name)
                    continue
                if name in dirs:
                    continue
                total += info.st_size
                if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT or total > 4 * 1024 * 1024:
                    raise ValueError("file limit")
                raw = p.read_bytes()
                raw_digest = hashlib.sha256(raw).digest()
                digest.update(rel.encode() + b"\0" + raw_digest)
                file_hashes[rel] = raw_digest.hex()
                if p.suffix.lower() in BINARY_STATIC_ASSET_TYPES:
                    if raw.startswith((b"MZ", b"\x7fELF", b"#!")) or raw[:4] in (
                        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
                    ):
                        finding("supply-chain-binary-drop", rel)
                    continue
                if (
                    p.suffix.lower() not in TEXT
                    and not name.upper().startswith(("LICENSE", "COPYING", "DOCKERFILE"))
                    and p.suffix.lower() not in TEXT_STATIC_ASSET_TYPES
                    and name.lower() not in STATIC_ASSET_NAMES
                ):
                    finding("unreviewed-type", rel, severity="WARN")
                    continue
                value = raw.decode("utf-8-sig")
                files[rel] = value
                if rel.upper() in {"LICENSE", "LICENSE.TXT", "LICENSE.MD", "COPYING"}:
                    license_ok = (
                        ("Permission is hereby granted" in value and "THE SOFTWARE IS PROVIDED" in value)
                        or ("Apache License" in value and "Version 2.0" in value and "TERMS AND CONDITIONS" in value)
                        or ("Redistribution and use in source and binary forms" in value and "AS IS" in value.upper())
                        or any(line.strip() == "SPDX-License-Identifier: " + identifier
                               for line in value.splitlines() for identifier in LICENSES)
                    )
                    continue
                rules = RULES | (PROMPT if name.lower() == "skill.md" and mode != "mcp" else {})
                is_skill_md = name.lower() == "skill.md" and mode != "mcp"
                is_code_file = p.suffix.lower() in CODE_TYPES
                is_mcp_file = name.lower() in mcp_scanner.CONFIG_NAMES
                norm_lines = []
                line_prompt_hits = {}
                for number, line in enumerate(value.splitlines(), 1):
                    has_tag_block = any(0xE0000 <= ord(ch) <= 0xE007F for ch in line)
                    if has_tag_block or BIDI_CONTROL_RE.search(line) or len(ZERO_WIDTH_RE.findall(line)) >= 3:
                        finding("unicode-stealth", rel, number)
                    if has_mixed_script_homoglyph(line):
                        finding("homoglyph-spoofing", rel, number)
                    normalized_line = normalize_for_detection(line)
                    norm_lines.append((number, normalized_line))
                    for rule, pattern in rules.items():
                        if rule == "ssrf-internal-network" and is_mcp_file:
                            continue
                        if re.search(pattern, normalized_line, re.IGNORECASE):
                            is_md = p.suffix.lower() in {".md", ".markdown", ".mdx"}
                            if rule == "dynamic-execution" and (
                                _is_benign_regex_exec_only(normalized_line)
                                or _is_benign_dynamic_exec_v47(normalized_line, is_md)
                            ):
                                continue
                            if rule == "private-files" and _is_benign_env_doc_mention(normalized_line, is_md):
                                continue
                            if rule == "hardcoded-secret" and _is_placeholder_secret(normalized_line):
                                continue
                            if _is_defensive_markdown_prose(rule, normalized_line, is_md, pattern=pattern):
                                continue
                            finding(rule, rel, number)
                            if rule in PROMPT:
                                line_prompt_hits.setdefault(number, set()).add(rule)
                    if (is_skill_md or is_code_file) and has_smuggled_base64(normalized_line):
                        finding("encoded-payload-smuggling", rel, number)
                    if is_skill_md:
                        for img_match in MD_IMAGE_URL_RE.finditer(normalized_line):
                            if EXFIL_URL_SIGNAL_RE.search(img_match.group(1)):
                                finding("markdown-link-exfil", rel, number)
                    for crule in custom_rules:
                        cscope = crule["scope"]
                        if (
                            cscope == "all"
                            or (cscope == "skill" and is_skill_md)
                            or (cscope == "code" and is_code_file)
                            or (cscope == "mcp" and is_mcp_file)
                        ) and crule["regex"].search(normalized_line):
                            finding(
                                crule["id"], rel, number, crule["severity"],
                                guidance=crule["guidance"], standard=crule["standard"],
                            )
                    for url in re.findall(r"https?://(?:\[[0-9a-fA-F:]+\]|[^\s<>()'\x22\]])[^\s<>()'\x22\]]*", normalized_line):
                        try:
                            host = urlsplit(url).hostname
                        except ValueError:
                            host = None
                        if host not in domains and not (
                            host in {"example.invalid", "example.com", "example.org", "example.net"}
                            and p.suffix.lower() in {".md", ".markdown", ".mdx"}
                            and _V44_DEFENSIVE_PROHIBITION_RE.search(normalized_line)
                        ) and not (
                            host in _XML_NAMESPACE_HOSTS
                            and p.suffix.lower() in {".xml", ".xsd", ".svg"}
                            and "xmlns" in normalized_line.lower()
                        ):
                            finding("unregistered-domain", rel, number)
                    if name.startswith("requirements") and line.strip() and not line.startswith("#") and not re.fullmatch(r"[\w.-]+==[\w.+-]+", line.strip()):
                        finding("unlocked-dependency", rel, number, "WARN")
                if name.startswith("requirements") and p.suffix.lower() == ".txt":
                    for rule, line_no, sev in supply_chain.inspect_requirements(value):
                        finding(rule, rel, line_no, sev)
                if is_skill_md:
                    comment_lines = set()
                    for cm in HTML_COMMENT_RE.finditer(value):
                        c_start = value.count("\n", 0, cm.start()) + 1
                        c_end = value.count("\n", 0, cm.end()) + 1
                        comment_lines.update(range(c_start, c_end + 1))
                    for idx in range(len(norm_lines) - 1):
                        n1, l1 = norm_lines[idx]
                        n2, l2 = norm_lines[idx + 1]
                        s1, s2 = l1.strip(), l2.strip()
                        if (
                            n1 in comment_lines
                            or n2 in comment_lines
                            or not s1
                            or not s2
                            or re.match(r"^(?:[-*+]\s|\d+\.\s|#{1,6}\s|>|\||```|---)", s2)
                        ):
                            continue
                        joined = f"{s1} {s2}"
                        already = line_prompt_hits.get(n1, set()) | line_prompt_hits.get(n2, set())
                        for rule, pattern in PROMPT.items():
                            if rule not in already and re.search(pattern, joined, re.IGNORECASE):
                                if _is_defensive_markdown_prose(rule, joined, True):
                                    continue
                                finding(rule, rel, n1)
                                line_prompt_hits.setdefault(n1, set()).add(rule)
                if name.lower() == "skill.md" and mode != "mcp":
                    fm_match = FRONTMATTER_RE.match(value)
                    if fm_match:
                        fm_body = ZERO_WIDTH_RE.sub("", fm_match.group(1))
                        fm_flat = re.sub(r"\s+", " ", fm_body)
                        fm_hit_line = None
                        for fm_re in (FM_WILDCARD_TOOL_RE, FM_CMD_INJECTION_RE):
                            m_fm = fm_re.search(fm_body)
                            if m_fm:
                                fm_hit_line = value.count("\n", 0, fm_match.start(1) + m_fm.start()) + 1
                                break
                        if fm_hit_line is None and HIDDEN_DIRECTIVE_RE.search(fm_flat):
                            fm_hit_line = 2
                        if fm_hit_line is not None:
                            finding("frontmatter-injection", rel, fm_hit_line)
                    for cm in HTML_COMMENT_RE.finditer(value):
                        cbody = ZERO_WIDTH_RE.sub("", cm.group(1))
                        cflat = re.sub(r"\s+", " ", cbody)
                        if HIDDEN_DIRECTIVE_RE.search(cflat) or any(
                            re.search(pat, cflat, re.IGNORECASE) for pat in PROMPT.values()
                        ):
                            cline = value.count("\n", 0, cm.start()) + 1
                            finding("hidden-comment-injection", rel, cline)
                        elif sr09_comment_guard.scan(cbody, "comment.sh"):
                            cline = value.count("\n", 0, cm.start()) + 1
                            finding("SR-09", rel, cline)
                if name == "package.json":
                    doc = json.loads(value)
                    if doc.get("license") not in LICENSES:
                        finding("manifest-license", rel, severity="WARN")
                    if any(k in doc.get("scripts", {}) for k in ("install", "postinstall", "preinstall")):
                        finding("install-hook", rel)
                    if any(not re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.-]+)?", str(v)) for v in doc.get("dependencies", {}).values()):
                        finding("unlocked-dependency", rel, severity="WARN")
                    for rule, line_no, sev in supply_chain.inspect_package_json_deps(doc):
                        finding(rule, rel, line_no, sev)
                if name == "pyproject.toml":
                    project = tomllib.loads(value).get("project", {})
                    deps = project.get("dependencies", [])
                    if any("==" not in d for d in deps):
                        finding("unlocked-dependency", rel, severity="WARN")
                    for rule, line_no, sev in supply_chain.inspect_pyproject_deps(deps):
                        finding(rule, rel, line_no, sev)
                suffix = p.suffix.lower()
                is_config = mode != "skill" and name.lower() in mcp_scanner.CONFIG_NAMES
                mcp_seen |= is_config
                if is_config:
                    for rule, line, severity in mcp_scanner.inspect_config(value):
                        finding(rule, rel, line, severity)
                if suffix == ".py":
                    try:
                        tree = ast.parse(value)
                    except (SyntaxError, ValueError, RecursionError) as error:
                        finding("python-syntax-review", rel, getattr(error, "lineno", None) or 1, "WARN")
                        syntax_failed = True
                        continue
                    is_mcp_source = mode != "skill" and mcp_scanner.has_python_entry(tree)
                    mcp_seen |= is_mcp_source
                    for rule, line, severity in python_ast.inspect(tree, mcp=is_mcp_source or mode == "mcp"):
                        finding(rule, rel, line, severity)
                    taint_diag: list[dict] = []
                    for row in ast_taint.analyze(value, rel, diagnostics=taint_diag):
                        taint_sev = "BLOCK" if row["severity"] == "CRITICAL" else "WARN"
                        finding(row["rule_id"], rel, row["line"], taint_sev)
                    if taint_diag:
                        finding("python-analysis-limit", rel, taint_diag[0].get("line") or 1, "WARN")
                    if is_mcp_source or mode == "mcp":
                        for rule, line, severity in mcp_scanner.inspect_source(value, tree):
                            finding(rule, rel, line, severity)
                elif suffix in JS_TYPES:
                    for rule, line, severity in shell_and_js.inspect_js_ts(value):
                        finding(rule, rel, line, severity)
                    if mode != "skill":
                        is_mcp_source = mcp_scanner.has_js_entry(value)
                        mcp_seen |= is_mcp_source
                        if is_mcp_source or mode == "mcp":
                            for rule, line, severity in mcp_scanner.inspect_source(value):
                                finding(rule, rel, line, severity)
                elif suffix in SHELL_TYPES:
                    for rule, line, severity in shell_and_js.inspect_shell(value):
                        finding(rule, rel, line, severity)
                elif suffix in {".md", ".mdx", ".markdown", ".yml", ".yaml"}:
                    for row in sr09_comment_guard.scan(value, name):
                        finding(row["rule_id"], rel, row["line"], "BLOCK")
                for rule, line, severity in shell_and_js.inspect_container_and_ci(name, rel, value):
                    finding(rule, rel, line, severity)
    except (OSError, ValueError, SyntaxError, RuntimeError, TypeError, AttributeError):
        finding("unreadable-or-unsupported", ".")
    graph_findings, graph_summary = bundle_graph.inspect_bundle(files, hits)
    for rule, fpath, line, sev in graph_findings:
        finding(rule, fpath, line, sev)
    if syntax_failed:
        finding("unreadable-or-unsupported", ".")
    skill_required = selected is None and (
        mode == "skill" or mode == "auto" and (not mcp_seen or "SKILL.md" in files)
    )
    if selected is None and mode == "mcp" and not mcp_seen:
        finding("mcp-entry-review", ".", severity="WARN")
    if skill_required and not license_ok:
        finding("license-review", "LICENSE", severity="WARN")
    if skill_required and not files.get("SKILL.md", "").strip():
        finding("missing-instructions", "SKILL.md", severity="WARN")
    capped = len(hits) == 512
    hits, suppressions = apply_policy(hits, files, file_hashes, baseline, fingerprints, prefix)
    blocked = capped or any(h["severity"] == "BLOCK" for h in hits)
    verdict = "BLOCK" if blocked else "WARN" if hits else "PASS"
    # Declarative smoke checks parse files, never run candidate code or hooks.
    smoke = verdict == "PASS" and (
        not skill_required or bool(re.search(r"(?m)^#\s+\S", files["SKILL.md"]))
    )
    if smoke and skill_required and "smoke.json" in files:
        try:
            checks = json.loads(files["smoke.json"])["checks"]
            smoke = isinstance(checks, list) and 0 < len(checks) <= 32 and all(
                isinstance(c["contains"], str) and bool(c["contains"]) and
                c["contains"] in files[c["file"]] for c in checks)
        except (KeyError, ValueError, TypeError):
            smoke = False
    if smoke and skill_required and any(Path(name).suffix.lower() in CODE_TYPES for name in files):
        smoke = "smoke.json" in files
    result = {
        "verdict": verdict,
        "score": min(100, sum(60 if hit["severity"] == "BLOCK" else 15 for hit in hits)),
        "findings": hits,
        "sha256": digest.hexdigest(),
        "smoke_passed": smoke,
        "candidate": smoke,
    }
    if suppressions:
        result["suppressions"] = suppressions
    if graph_summary["skill_edges"] or graph_summary["cross_file_chains"]:
        result["bundle_graph"] = graph_summary
    return result


def audit_monorepo(root, domains=(), *, mode="skill", baseline=None, fingerprints=False, custom_rules=()):
    """Discover and audit every SKILL.md subdirectory independently inside a multi-skill monorepo."""
    root = Path(root)
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 1024:
        raise ValueError("monorepo root must be a regular directory")
    bundles = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(
            d for d in dirs
            if not d.startswith(".")
            and d not in {"node_modules", "__pycache__", "build", "dist"}
            and not (Path(folder) / d).is_symlink()
        )
        if any(n.lower() == "skill.md" for n in names):
            bundles.append(Path(folder))
            dirs.clear()
            if len(bundles) >= 256:
                break
    if not bundles:
        raise ValueError("no SKILL.md bundles found under monorepo root")
    bundles.sort()

    findings, suppressions, summary_rows = [], [], []
    verdicts = []
    digest = hashlib.sha256()
    score = 0
    smoke = True
    for bundle in bundles:
        rel_dir = bundle.relative_to(root).as_posix()
        prefix = None if rel_dir == "." else Path(rel_dir)
        res = audit_files(bundle, domains, mode, baseline or {}, fingerprints, prefix=prefix, custom_rules=custom_rules)
        verdicts.append(res["verdict"])
        score += res["score"]
        smoke &= res["smoke_passed"]
        digest.update(rel_dir.encode("utf-8") + b"\0" + bytes.fromhex(res["sha256"]))
        summary_rows.append({
            "bundle": rel_dir,
            "verdict": res["verdict"],
            "score": res["score"],
            "findings": len(res["findings"]),
            "smoke_passed": res["smoke_passed"],
        })
        for bucket, key in ((findings, "findings"), (suppressions, "suppressions")):
            for item in res.get(key, ()):
                copy = dict(item)
                if rel_dir != "." and copy["path"] != ".":
                    copy["path"] = f"{rel_dir}/{copy['path']}"
                elif rel_dir != ".":
                    copy["path"] = rel_dir
                bucket.append(copy)
    verdict = "BLOCK" if "BLOCK" in verdicts else "WARN" if "WARN" in verdicts else "PASS"
    out = {
        "verdict": verdict,
        "score": min(100, score),
        "findings": findings,
        "sha256": digest.hexdigest(),
        "smoke_passed": verdict == "PASS" and smoke,
        "candidate": verdict == "PASS" and smoke,
        "monorepo": {
            "total_bundles": len(summary_rows),
            "pass": verdicts.count("PASS"),
            "warn": verdicts.count("WARN"),
            "block": verdicts.count("BLOCK"),
            "bundles": summary_rows,
        },
    }
    if suppressions:
        out["suppressions"] = suppressions
    return out


def audit_diff(root, ref, domains, mode, baseline, fingerprints, custom_rules=()):
    scope = diff_scope(root, ref, mode)
    targets = [(bundle, None) for bundle in scope.bundles]
    if scope.loose:
        targets.append((scope.root, scope.loose))

    findings, suppressions = [], []
    verdicts = []
    digest = hashlib.sha256()
    score = 0
    smoke = True
    for target, selection in targets:
        prefix = target.relative_to(scope.root)
        result = audit_files(target, domains, mode, baseline, fingerprints, selected=selection, prefix=prefix, custom_rules=custom_rules)
        verdicts.append(result["verdict"])
        score += result["score"]
        smoke &= result["smoke_passed"]
        digest.update(prefix.as_posix().encode("utf-8") + b"\0" + bytes.fromhex(result["sha256"]))
        for reports, key in ((findings, "findings"), (suppressions, "suppressions")):
            for item in result.get(key, ()):
                reports.append({**item, "path": (prefix / item["path"]).as_posix()})
    combined = {
        "verdict": max(verdicts, key=("PASS", "WARN", "BLOCK").index, default="PASS"),
        "score": min(100, score),
        "findings": findings,
        "sha256": digest.hexdigest(),
        "smoke_passed": smoke,
        "candidate": smoke,
        "git_diff": {
            "base_commit": scope.commit,
            "bundles": [path.relative_to(scope.root).as_posix() for path in scope.bundles],
            "files": [path.relative_to(scope.root).as_posix() for path in scope.loose],
        },
    }
    if suppressions:
        combined["suppressions"] = suppressions
    return combined


def report_findings(result):
    if result["verdict"] == "PASS" and not result["smoke_passed"]:
        return [{"rule": "smoke-check", "path": ".", "line": 1, "severity": "WARN"}]
    return result["findings"]


def sarif_report(result, root):
    """Render audit findings with checkout-relative locations when possible."""
    root = Path(os.path.abspath(root))
    location_base = root.parent if root.is_file() else root
    cwd = Path.cwd()
    rules = {}
    results = []
    seen = set()
    for hit in (*report_findings(result), *result.get("suppressions", ())):
        rule, path, line, severity = (hit[key] for key in ("rule", "path", "line", "severity"))
        kind = hit.get("kind")
        key = (rule, path, line, severity, kind)
        if key in seen:
            continue
        seen.add(key)
        if rule not in rules:
            message = "Declarative smoke check did not pass." if rule == "smoke-check" else rule.replace("-", " ")
            rules[rule] = (len(rules), {"id": rule, "shortDescription": {"text": message}})
        index, descriptor = rules[rule]
        item = {
            "ruleId": rule,
            "ruleIndex": index,
            "level": {"BLOCK": "error", "WARN": "warning"}[severity],
            "message": descriptor["shortDescription"],
        }
        if "fingerprint" in hit:
            item["fingerprints"] = {"skillAuditGuard/v1": hit["fingerprint"]}
        if path != "." and rule not in NO_SOURCE_LINE:
            source = location_base / path
            uri = quote(source.relative_to(cwd).as_posix()) if source.is_relative_to(cwd) else source.as_uri()
            item["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                },
            }]
        if kind:
            suppression = {
                "kind": "inSource" if kind == "inline" else "external",
                "status": "accepted",
                "justification": display_value(hit["reason"]),
            }
            if "directive_line" in hit and "locations" in item:
                suppression["location"] = {"physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": hit["directive_line"]},
                }}
            item["suppressions"] = [suppression]
        results.append(item)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "skill-audit-guard",
                "semanticVersion": __version__,
                "informationUri": "https://github.com/AIOADAA/skill-audit-guard",
                "rules": [descriptor for _, descriptor in rules.values()],
            }},
            "results": results,
            "properties": {key: value for key, value in result.items() if key not in {"findings", "suppressions"}},
        }],
    }


def display_value(value):
    """Make control and formatting characters visible in report text."""
    return "".join(
        ascii(char)[1:-1] if category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char
        for char in str(value)
    )


def report_location(hit):
    path = hit["path"]
    if path == ".":
        return "Bundle"
    return path if hit["rule"] in NO_SOURCE_LINE else f"{path}:{hit['line']}"


def suppression_rows(result):
    for hit in result.get("suppressions", ()):
        yield (hit["severity"], hit["rule"], report_location(hit), hit["kind"], hit["reason"])


def standards_rows(result):
    seen = {}
    for hit in report_findings(result):
        rule = hit["rule"]
        if rule in seen:
            continue
        if rule in RULE_STANDARDS:
            seen[rule] = RULE_STANDARDS[rule]
        elif hit.get("standard"):
            seen[rule] = str(hit["standard"])
    return list(seen.items())


def scope_description(result):
    parts = []
    if scope := result.get("git_diff"):
        parts.append(
            f"Git diff scope: {len(scope['bundles'])} bundle(s), {len(scope['files'])} standalone path(s)"
            f" against {scope['base_commit'][:12]}."
        )
    if gh := result.get("github_repo"):
        parts.append(f"GitHub target: {gh['repo']}@{gh['branch']} ({gh['fetched_files']} text files audited offline).")
    if mono := result.get("monorepo"):
        parts.append(
            f"Monorepo skill scope: {mono['total_bundles']} bundle(s) "
            f"({mono['pass']} PASS, {mono['warn']} WARN, {mono['block']} BLOCK)."
        )
    if disc := result.get("mcp_discovery"):
        parts.append(f"MCP discovery scope: {disc['configs_found']} config file(s) audited offline.")
    return " ".join(parts)


def reporter_rows(result):
    counts = {"BLOCK": 0, "WARN": 0}
    rows = []
    for hit in report_findings(result):
        severity, rule = hit["severity"], hit["rule"]
        counts[severity] += 1
        guidance = hit.get("guidance") or RULE_GUIDANCE.get(rule, "Review against custom organization policy.")
        rows.append((severity, rule, report_location(hit), guidance))
    return counts, rows


def text_report(result):
    counts, rows = reporter_rows(result)
    smoke = "passed" if result["smoke_passed"] else "incomplete"
    lines = [
        f"Skill Audit Guard: {result['verdict']} (score {result['score']}/100, smoke {smoke})",
        f"BLOCK: {counts['BLOCK']} | WARN: {counts['WARN']}",
    ]
    if scope := scope_description(result):
        lines.append(scope)
    lines.extend(" | ".join(map(display_value, row)) for row in rows)
    if result.get("suppressions"):
        lines.append("Suppressed findings:")
        lines.extend(" | ".join(map(display_value, row)) for row in suppression_rows(result))
    return "\n".join(lines)


def markdown_cell(value):
    # Character references keep path punctuation literal in a GFM table.
    return "".join(
        char if char.isalnum() or char in " -" else f"&#{ord(char)};"
        for char in display_value(value)
    )


def markdown_report(result):
    counts, rows = reporter_rows(result)
    verdict = markdown_cell(result["verdict"])
    score = markdown_cell(result["score"])
    smoke = "passed" if result["smoke_passed"] else "incomplete"
    lines = [
        "## Skill Audit Guard",
        "",
        f"**Verdict** {verdict} · **Score** {score}/100 · **Smoke check** {smoke}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
        *(f"| {level} | {count} |" for level, count in counts.items()),
        "",
    ]
    if std_rows := standards_rows(result):
        lines += [
            "### Standards mapping (OWASP LLM 2025 & CWE)",
            "",
            "| Rule | Standard |",
            "| --- | --- |",
            *("| " + " | ".join(map(markdown_cell, row)) + " |" for row in std_rows),
            "",
        ]
    if rows:
        lines += [
            "| Severity | Rule | Location | Remediation |",
            "| --- | --- | --- | --- |",
            *("| " + " | ".join(map(markdown_cell, row)) + " |" for row in rows),
        ]
    else:
        lines.append("No findings.")
    if scope := scope_description(result):
        lines[3:3] = ["", markdown_cell(scope)]
    if result.get("suppressions"):
        lines += [
            "",
            "### Suppressed findings",
            "",
            "| Severity | Rule | Location | Kind | Reason |",
            "| --- | --- | --- | --- | --- |",
            *("| " + " | ".join(map(markdown_cell, row)) + " |" for row in suppression_rows(result)),
        ]
    return "\n".join(lines)


def html_table(headers, rows):
    def row_html(values, tag):
        cells = "".join(f"<{tag}>{escape(display_value(value), quote=True)}</{tag}>" for value in values)
        return f"<tr>{cells}</tr>"

    body = "\n".join(row_html(row, "td") for row in rows)
    return f'<table><thead>{row_html(headers, "th")}</thead><tbody>{body}</tbody></table>'


def html_report(result):
    counts, rows = reporter_rows(result)
    verdict = escape(display_value(result["verdict"]), quote=True)
    score = escape(display_value(result["score"]), quote=True)
    grade, grade_color = security_grade(result)
    smoke = "passed" if result["smoke_passed"] else "incomplete"
    digest = escape(display_value(result["sha256"]), quote=True)
    summary = html_table(("Severity", "Count"), counts.items())
    findings = html_table(("Severity", "Rule", "Location", "Remediation"), rows) if rows else "<p>No findings.</p>"
    std_rows = standards_rows(result)
    standards_html = (
        "<h2>Standards mapping (OWASP LLM 2025 &amp; CWE)</h2>"
        + html_table(("Rule", "Standard"), std_rows)
        if std_rows
        else ""
    )
    sbom = sbom_report(result)
    domain_pills = "".join(
        f'<span class="pill">{escape(dom, quote=True)}</span>'
        for dom in sbom["capabilities_observed"]
    )
    domains_html = (
        f'<p class="pills"><strong>Capability domains</strong> {domain_pills}</p>'
        if domain_pills
        else ""
    )
    graph_html = ""
    if bg := result.get("bundle_graph"):
        chains = bg.get("cross_file_chains") or []
        edges = bg.get("skill_edges") or []
        graph_rows = [
            ("Kill-chain", f"{c['secret_file']} -> {c['egress_file']}") for c in chains
        ] + [
            ("Reference", f"{e['source']} -> {e['target']}") for e in edges
        ]
        if graph_rows:
            graph_html = "<h2>Bundle threat graph</h2>" + html_table(("Relation", "Path flow"), graph_rows)
    plan = fix_plan_data(result)
    plan_html = ""
    if plan["actions"]:
        plan_rows = [
            (a["priority"], a["rule"], ", ".join(a["locations"]), a["guidance"])
            for a in plan["actions"]
        ]
        plan_html = "<h2>Prioritized remediation plan</h2>" + html_table(
            ("Priority", "Rule", "Locations", "Action"), plan_rows
        )
    scope = scope_description(result)
    scope_html = f"<p>{escape(scope, quote=True)}</p>" if scope else ""
    suppressed_html = ""
    if result.get("suppressions"):
        suppressed_html = "<h2>Suppressed findings</h2>" + html_table(
            ("Severity", "Rule", "Location", "Kind", "Reason"), suppression_rows(result),
        )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Skill Audit Guard report</title>
<style>
  :root {{
    color-scheme: light dark;
    --bg: #f8fafc; --fg: #182433; --accent: #1d4e76; --line: #b5c6d4; --card: #ffffff;
  }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --bg: #101820; --fg: #edf2f7; --accent: #a9d6fa; --line: #566776; --card: #16222e; }}
  }}
  body {{
    background: var(--bg); color: var(--fg); font: 1rem/1.55 system-ui, sans-serif;
    margin: 2rem auto; max-width: 72rem; padding: 0 1rem;
  }}
  .hero {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 1rem 1.25rem; margin-bottom: 1.5rem; }}
  .grade {{ display: inline-block; padding: .2rem .65rem; border-radius: 6px; color: #fff; font-weight: 700; background: {grade_color}; margin-right: .5rem; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: .4rem; align-items: center; }}
  .pill {{ font-size: .82rem; padding: .15rem .5rem; border-radius: 99px; border: 1px solid var(--line); }}
  h1, h2 {{ line-height: 1.2; }}
  h2 {{ color: var(--accent); margin-top: 1.75rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border-bottom: 1px solid var(--line); padding: .55rem; text-align: left; vertical-align: top; }}
  td, code {{ overflow-wrap: anywhere; }}
  .findings {{ overflow-x: auto; }}
</style>
</head>
<body>
<main>
<div class="hero">
<h1>Skill Audit Guard report</h1>
<p><span class="grade">Grade {escape(grade, quote=True)}</span><strong>Verdict</strong> {verdict} · <strong>Score</strong> {score}/100 · <strong>Smoke check</strong> {smoke} · <code>v{escape(__version__, quote=True)}</code></p>
<p><strong>Bundle SHA-256</strong> <code>{digest}</code></p>
{domains_html}
{scope_html}
</div>
<h2>Severity summary</h2>
{summary}
<h2 id="findings-heading">Findings</h2>
<div class="findings" role="region" aria-labelledby="findings-heading">{findings}</div>
{graph_html}
{plan_html}
{standards_html}
{suppressed_html}
</main>
</body>
</html>"""


def github_comment_report(result):
    """Render a sticky GitHub PR review comment with collapsible findings and zero leaked source text."""
    counts, rows = reporter_rows(result)
    verdict = display_value(result["verdict"])
    score = display_value(result["score"])
    smoke = "passed" if result["smoke_passed"] else "incomplete"
    badge = {"PASS": "✅ PASS", "WARN": "⚠️ WARN", "BLOCK": "🛑 BLOCK"}.get(verdict, verdict)
    lines = [
        "<!-- skill-audit-guard-pr-comment -->",
        f"### 🛡️ Skill Audit Guard — {badge}",
        "",
        f"**Score:** `{score}/100` · **BLOCK:** `{counts['BLOCK']}` · **WARN:** `{counts['WARN']}` · **Smoke check:** `{smoke}` · **Version:** `v{__version__}`",
    ]
    if scope := scope_description(result):
        lines += ["", f"> {markdown_cell(scope)}"]
    if rows:
        lines += [
            "",
            "<details open>" if counts["BLOCK"] else "<details>",
            f"<summary><strong>Findings ({len(rows)})</strong> — source lines omitted by design</summary>",
            "",
            "| Severity | Rule | Location | Remediation |",
            "| --- | --- | --- | --- |",
            *("| " + " | ".join(map(markdown_cell, row)) + " |" for row in rows),
            "",
            "</details>",
        ]
    else:
        lines += ["", "No security or governance findings detected. Ready to merge."]
    if std_rows := standards_rows(result):
        lines += [
            "",
            "<details>",
            "<summary>Standards mapping (OWASP LLM 2025 / MCP 2025 &amp; CWE)</summary>",
            "",
            "| Rule | Standard |",
            "| --- | --- |",
            *("| " + " | ".join(map(markdown_cell, row)) + " |" for row in std_rows),
            "",
            "</details>",
        ]
    lines += ["", f"<sub>Audited offline by [skill-audit-guard](https://github.com/AIOADAA/skill-audit-guard) `v{__version__}` · Bundle SHA-256: `{display_value(result['sha256'])[:16]}`</sub>"]
    return "\n".join(lines)


RULE_CAPABILITY_DOMAIN = {
    "override": "prompt_integrity",
    "reveal": "prompt_integrity",
    "exfiltration": "prompt_integrity",
    "abuse": "prompt_integrity",
    "hidden-comment-injection": "prompt_integrity",
    "frontmatter-injection": "prompt_integrity",
    "unicode-stealth": "obfuscation_evasion",
    "homoglyph-spoofing": "obfuscation_evasion",
    "encoded-payload-smuggling": "obfuscation_evasion",
    "remote-shell": "shell_execution",
    "recursive-delete": "shell_execution",
    "shell-channel": "shell_execution",
    "dynamic-execution": "shell_execution",
    "excess-permission": "shell_execution",
    "git-hook-persistence": "shell_execution",
    "archive-path-traversal": "supply_chain_governance",
    "container-escape": "shell_execution",
    "ai-config-tampering": "supply_chain_governance",
    "imds-or-keychain-theft": "secret_access",
    "dns-tunnel-exfil": "network_egress",
    "browser-session-hijack": "secret_access",
    "sensitive-cloud-config": "secret_access",
    "shell-obfuscated-exec": "obfuscation_evasion",
    "persistence-cron-service": "shell_execution",
    "js-secret-egress": "secret_access",
    "js-obfuscated-eval": "obfuscation_evasion",
    "unpinned-docker-or-action": "supply_chain_governance",
    "cross-file-kill-chain": "supply_chain_governance",
    "prompt-role-escalation": "prompt_integrity",
    "python-pickle-deserialization": "shell_execution",
    "ssrf-internal-network": "network_egress",
    "indirect-file-prompt-injection": "prompt_integrity",
    "supply-chain-binary-drop": "shell_execution",
    "exfil-webhook-sink": "network_egress",
    "process-input-review": "shell_execution",
    "python-dynamic-call": "shell_execution",
    "private-files": "secret_access",
    "credential-access": "secret_access",
    "hardcoded-secret": "secret_access",
    "python-secret-egress": "secret_access",
    "unregistered-domain": "network_egress",
    "markdown-link-exfil": "network_egress",
    "mcp-tool-poisoning": "mcp_security",
    "mcp-tool-shadowing": "mcp_security",
    "mcp-schema-smuggling": "mcp_security",
    "mcp-unpinned-launch": "mcp_security",
    "mcp-root-mount": "mcp_security",
    "mcp-inline-credential": "mcp_security",
    "mcp-shell-input": "mcp_security",
    "mcp-remote-transport": "mcp_security",
    "mcp-config-review": "mcp_security",
    "mcp-entry-review": "mcp_security",
    "install-hook": "supply_chain_governance",
    "unlocked-dependency": "supply_chain_governance",
    "dependency-typosquat": "supply_chain_governance",
    "manifest-license": "supply_chain_governance",
    "license-review": "supply_chain_governance",
    "rug-pull-drift": "supply_chain_governance",
    "link": "supply_chain_governance",
    "unreviewed-type": "supply_chain_governance",
    "missing-instructions": "supply_chain_governance",
    "smoke-check": "supply_chain_governance",
    "unreadable-or-unsupported": "supply_chain_governance",
    "python-syntax-review": "supply_chain_governance",
    "python-analysis-limit": "supply_chain_governance",
    "sql-or-nosql-injection-sink": "code_execution",
    "ssh-or-authorized-keys-tamper": "privilege_persistence",
    "env-dump-to-network": "credential_exfiltration",
    "agent-tool-loop-dos": "resource_abuse",
    "clipboard-or-screen-spy": "privacy_surveillance",
    "SAG-TAINT-001": "credential_exfiltration",
    "SAG-TAINT-002": "code_execution",
    "SAG-TAINT-003": "credential_exfiltration",
    "SR-09": "code_execution",
}


def security_grade(result):
    """Map verdict, smoke readiness, and score to a concise letter grade and hex badge color."""
    verdict = result["verdict"]
    if verdict == "PASS":
        return ("A+", "#0f766e") if result["smoke_passed"] else ("A-", "#0f766e")
    if verdict == "WARN":
        return ("B", "#b45309") if result["score"] <= 30 else ("C", "#b45309")
    return ("F", "#b91c1c")


def sbom_report(result):
    """Build a CycloneDX-inspired agent-skill security SBOM JSON without source text or secrets."""
    counts, _rows = reporter_rows(result)
    grade, _color = security_grade(result)
    rules_hit = sorted({hit["rule"] for hit in report_findings(result)})
    domains = sorted({RULE_CAPABILITY_DOMAIN.get(r, "custom_policy") for r in rules_hit})
    subject = {"bundle_sha256": result["sha256"]}
    if gh := result.get("github_repo"):
        subject["github_repo"] = gh
    if mono := result.get("monorepo"):
        subject["monorepo"] = {k: mono[k] for k in ("total_bundles", "pass", "warn", "block")}
    return {
        "schema": "skill-audit-sbom/v1",
        "scanner": {"name": "skill-audit-guard", "version": __version__, "offline": True},
        "subject": subject,
        "assessment": {
            "verdict": result["verdict"],
            "grade": grade,
            "score": result["score"],
            "smoke_passed": result["smoke_passed"],
            "candidate": result["candidate"],
            "counts": counts,
            "suppressions_count": len(result.get("suppressions", ())),
        },
        "rules_triggered": rules_hit,
        "capabilities_observed": domains,
        "standards_triggered": [{"rule": r, "standard": s} for r, s in standards_rows(result)],
    }


def badge_svg_report(result):
    """Render a self-contained, accessible flat SVG security grade badge for README embedding."""
    grade, color = security_grade(result)
    left = "skill-audit-guard"
    right = f"{grade} · {display_value(result['verdict'])}"
    left_w = 114
    right_w = max(74, 14 + len(right) * 7)
    total_w = left_w + right_w
    left_x = left_w // 2
    right_x = left_w + right_w // 2
    title = escape(f"{left}: {right} (score {result['score']}/100)", quote=True)
    right_esc = escape(right, quote=True)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" role="img" aria-label="{title}">'
        f"<title>{title}</title>"
        f'<clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{left_w}" height="20" fill="#1f2937"/>'
        f'<rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>'
        f"</g>"
        f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
        f'<text x="{left_x}" y="14">{left}</text>'
        f'<text x="{right_x}" y="14" font-weight="600">{right_esc}</text>'
        f"</g>"
        f"</svg>"
    )


def fix_plan_data(result):
    """Build a structured, prioritized, zero-leak remediation plan grouped by rule."""
    grade, _ = security_grade(result)
    grouped = {}
    for hit in report_findings(result):
        rule = hit["rule"]
        sev = hit["severity"]
        entry = grouped.setdefault(
            rule,
            {
                "priority": "P0" if sev == "BLOCK" else "P1",
                "severity": sev,
                "rule": rule,
                "standard": RULE_STANDARDS.get(rule, "Custom Policy"),
                "capability_domain": RULE_CAPABILITY_DOMAIN.get(rule, "custom_policy"),
                "guidance": RULE_GUIDANCE.get(rule, "Review and remove or narrow the flagged pattern."),
                "locations": [],
            },
        )
        loc = hit["path"] if (rule in NO_SOURCE_LINE or not hit.get("line")) else f"{hit['path']}:{hit['line']}"
        if loc not in entry["locations"] and len(entry["locations"]) < 12:
            entry["locations"].append(loc)
    items = sorted(
        grouped.values(),
        key=lambda x: (0 if x["priority"] == "P0" else 1, -len(x["locations"]), x["rule"]),
    )
    return {
        "schema": "skill-audit-fix-plan/v1",
        "scanner_version": __version__,
        "verdict": result["verdict"],
        "grade": grade,
        "score": result["score"],
        "total_actions": len(items),
        "actions": items,
        "verification_commands": [
            "skill-audit-guard <bundle-path> --format text",
            "skill-audit-guard <bundle-path> --write-lock ./skill.lock.json",
        ],
    }


def fix_plan_report(result):
    """Render a prioritized, developer-ready zero-leak Markdown remediation checklist."""
    plan = fix_plan_data(result)
    lines = [
        f"# Skill Audit Guard Fix Plan (`v{__version__}`)",
        "",
        f"- **Current Verdict:** `{plan['verdict']}` (Grade `{plan['grade']}` · Score `{plan['score']}/100`)",
        f"- **Remediation Items:** `{plan['total_actions']}` unique rule(s) to resolve",
        "",
    ]
    if not plan["actions"]:
        lines.append("No blocking or warning findings detected. You can pin this bundle now:")
        lines.append("")
        lines.append("```sh")
        lines.append("skill-audit-guard <bundle-path> --write-lock ./skill.lock.json")
        lines.append("```")
        return "\n".join(lines)

    for idx, act in enumerate(plan["actions"], 1):
        locs = ", ".join(markdown_cell(loc) for loc in act["locations"])
        lines.append(f"## {idx}. [{markdown_cell(act['priority'])} · {markdown_cell(act['severity'])}] {markdown_cell(act['rule'])}")
        lines.append(f"- **Standard:** {markdown_cell(act['standard'])} · **Domain:** {markdown_cell(act['capability_domain'])}")
        lines.append(f"- **Locations:** {locs}")
        lines.append(f"- **Action:** {markdown_cell(act['guidance'])}")
        if act["rule"] == "unregistered-domain":
            lines.append("- **Tip:** If the endpoint is an intentional documentation or loopback URL, explicitly allowlist its exact host via `--allow-domain <host>`.")
        elif act["rule"] == "license-review":
            lines.append("- **Tip:** Add a root `LICENSE` file (e.g. MIT or Apache-2.0) to clear governance warnings.")
        lines.append("")

    lines.append("## Verification After Fixing")
    lines.append("```sh")
    lines.extend(plan["verification_commands"])
    lines.append("```")
    return "\n".join(lines)


def cyclonedx_report(result):
    """Emit a CycloneDX 1.5 JSON SBOM with CWE/OWASP vulnerability mappings and zero source text."""
    grade, _ = security_grade(result)
    bom_ref = f"skill-bundle:{result['sha256'][:16]}"
    components = [
        {
            "type": "application",
            "bom-ref": bom_ref,
            "name": (result.get("github_repo") or {}).get("repo") or "agent-skill-bundle",
            "version": result["sha256"][:12],
            "hashes": [{"alg": "SHA-256", "content": result["sha256"]}],
            "properties": [
                {"name": "skill-audit:verdict", "value": result["verdict"]},
                {"name": "skill-audit:grade", "value": grade},
                {"name": "skill-audit:score", "value": str(result["score"])},
                {"name": "skill-audit:offline", "value": "true"},
            ],
        }
    ]
    vulnerabilities = []
    seen_rules: set[str] = set()
    for hit in report_findings(result):
        rule = hit["rule"]
        if rule in seen_rules:
            continue
        seen_rules.add(rule)
        std = RULE_STANDARDS.get(rule, "")
        cwes = [int(m) for m in re.findall(r"CWE-(\d+)", std)]
        sev = "high" if hit["severity"] == "BLOCK" else "medium"
        vuln = {
            "id": f"SAG-{rule.upper()}",
            "source": {"name": "skill-audit-guard", "url": "https://github.com/AIOADAA/skill-audit-guard"},
            "ratings": [{"severity": sev, "method": "other", "score": 8.5 if sev == "high" else 4.5}],
            "description": f"Static rule '{rule}' triggered ({std or 'Custom Policy'}).",
            "recommendation": RULE_GUIDANCE.get(rule, "Review and remediate the flagged pattern."),
            "affects": [{"ref": bom_ref}],
        }
        if cwes:
            vuln["cwes"] = cwes
        vulnerabilities.append(vuln)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "skill-audit-guard",
                        "version": __version__,
                        "author": "Dohyeon Kim (DoFlow Studio)",
                    }
                ]
            },
            "component": components[0],
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


STARTER_CUSTOM_RULES = {
    "rules": [
        {
            "id": "custom-no-prod-db",
            "pattern": r"prod-db\.internal",
            "severity": "BLOCK",
            "scope": "all",
            "guidance": "Do not reference production databases inside agent skills.",
            "standard": "ORG-POLICY-01",
        },
        {
            "id": "custom-internal-host",
            "pattern": r"\.corp\.local\b",
            "severity": "WARN",
            "scope": "skill",
            "guidance": "Review references to internal corporate hostnames before sharing.",
            "standard": "ORG-POLICY-02",
        },
        {
            "id": "custom-todo-release",
            "pattern": r"FIXME_BEFORE_RELEASE",
            "severity": "WARN",
            "scope": "all",
            "guidance": "Resolve release blocker markers prior to deployment.",
            "standard": "ORG-POLICY-03",
        },
    ]
}


def write_starter_rules(dest_path):
    """Write a starter custom policy ruleset JSON file for --rules without overwriting or following links."""
    path = Path(dest_path)
    if path.is_symlink():
        raise ValueError("refusing to write starter rules to a symlink")
    payload = json.dumps(STARTER_CUSTOM_RULES, indent=2) + "\n"
    with path.open("x", encoding="utf-8") as fh:
        fh.write(payload)
    return path


def _has_symlink_ancestor(path, base):
    """Return True if any path component strictly between base and path (inclusive of path) is a symlink/reparse point."""
    try:
        rel = path.relative_to(base)
    except ValueError:
        return True
    cur = base
    for part in rel.parts:
        cur = cur / part
        st = cur.lstat()
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 1024:
            return True
    return False


def discover_mcp_configs(root=None, *, _errors=None):
    """Locate standard AI client MCP config files offline (read-only, skips symlinks and escapes)."""
    candidates = []
    errors = [] if _errors is None else _errors
    if root is not None:
        base = Path(root)
        st_base = base.lstat()
        if stat.S_ISLNK(st_base.st_mode) or getattr(st_base, "st_file_attributes", 0) & 1024 or not stat.S_ISDIR(st_base.st_mode):
            raise ValueError("discover-root must be an accessible non-symlink directory")
        base_resolved = base.resolve()
        candidates = [
            (base, base / ".mcp.json"),
            (base, base / "mcp.json"),
            (base, base / ".vscode" / "mcp.json"),
            (base, base / ".cursor" / "mcp.json"),
            (base, base / "claude_desktop_config.json"),
            (base, base / ".claude.json"),
            (base, base / "Claude" / "claude_desktop_config.json"),
        ]
    else:
        home = Path.home()
        cwd = Path.cwd()
        base_resolved = None
        appdata = Path(os.environ["APPDATA"]) if os.environ.get("APPDATA") else None
        candidates = [
            (cwd, cwd / ".mcp.json"),
            (cwd, cwd / "mcp.json"),
            (cwd, cwd / ".vscode" / "mcp.json"),
            (cwd, cwd / ".cursor" / "mcp.json"),
            (home, home / ".cursor" / "mcp.json"),
            (home, home / ".claude.json"),
            (home, home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
            (home, home / ".config" / "Claude" / "claude_desktop_config.json"),
        ]
        if appdata is not None:
            candidates.append((appdata, appdata / "Claude" / "claude_desktop_config.json"))
    found = []
    seen = set()
    for base_dir, p in candidates:
        try:
            if _has_symlink_ancestor(p, base_dir):
                continue
            st = p.lstat()
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError as exc:
            errors.append(f"{p.name}: {type(exc).__name__}")
            continue
        if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 1024 or not stat.S_ISREG(st.st_mode):
            continue
        try:
            resolved_path = p.resolve()
        except OSError as exc:
            errors.append(f"{p.name}: {type(exc).__name__}")
            continue
        if base_resolved is not None and not resolved_path.is_relative_to(base_resolved):
            continue
        resolved = str(resolved_path)
        if resolved not in seen:
            seen.add(resolved)
            found.append(p)
    return found


def audit_discovered_mcp(root=None, domains=(), *, baseline=None, fingerprints=False, custom_rules=()):
    """Discover and statically audit all installed AI client MCP configuration files offline."""
    errors = []
    configs = discover_mcp_configs(root, _errors=errors)
    if not configs:
        out = {
            "verdict": "WARN" if errors else "PASS",
            "score": 20 * len(errors) if errors else 0,
            "findings": [],
            "sha256": hashlib.sha256(b"empty-mcp-discovery").hexdigest(),
            "smoke_passed": not errors,
            "candidate": not errors,
            "mcp_discovery": {"configs_found": 0, "configs": [], **({"errors": errors} if errors else {})},
        }
        return out
    findings, suppressions, summary = [], [], []
    verdicts = []
    digest = hashlib.sha256()
    score = 0
    for cfg in configs:
        label = cfg.relative_to(root).as_posix() if root is not None else cfg.name
        res = audit_files(cfg, domains, "mcp", baseline or {}, fingerprints, custom_rules=custom_rules)
        verdicts.append(res["verdict"])
        score += res["score"]
        digest.update(label.encode("utf-8") + b"\0" + bytes.fromhex(res["sha256"]))
        summary.append({"config": label, "verdict": res["verdict"], "score": res["score"], "findings": len(res["findings"])})
        for bucket, key in ((findings, "findings"), (suppressions, "suppressions")):
            for item in res.get(key, ()):
                copy = dict(item)
                copy["path"] = label
                bucket.append(copy)
    verdict = "BLOCK" if "BLOCK" in verdicts else "WARN" if ("WARN" in verdicts or errors) else "PASS"
    out = {
        "verdict": verdict,
        "score": min(100, score + (20 * len(errors) if errors else 0)),
        "findings": findings,
        "sha256": digest.hexdigest(),
        "smoke_passed": verdict == "PASS" and not errors,
        "candidate": verdict == "PASS" and not errors,
        "mcp_discovery": {"configs_found": len(configs), "configs": summary, **({"errors": errors} if errors else {})},
    }
    if suppressions:
        out["suppressions"] = suppressions
    return out


def compare_reports(previous, current):
    """Compare a current audit result against a previous JSON report to highlight regressions and fixes."""
    if not isinstance(previous, dict) or "findings" not in previous or "verdict" not in previous:
        raise TypeError("comparison baseline must be a skill-audit-guard JSON report")

    def _sig(hit):
        return (hit.get("severity"), hit.get("rule"), hit.get("path"), hit.get("line"))

    prev_map = {_sig(h): h for h in previous.get("findings", ())}
    curr_map = {_sig(h): h for h in current.get("findings", ())}
    new_keys = sorted(set(curr_map) - set(prev_map))
    resolved_keys = sorted(set(prev_map) - set(curr_map))
    return {
        "previous_verdict": previous["verdict"],
        "current_verdict": current["verdict"],
        "verdict_changed": previous["verdict"] != current["verdict"],
        "score_delta": int(current.get("score", 0)) - int(previous.get("score", 0)),
        "new_count": len(new_keys),
        "resolved_count": len(resolved_keys),
        "new_findings": [curr_map[k] for k in new_keys],
        "resolved_findings": [prev_map[k] for k in resolved_keys],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("directory", nargs="?", type=Path, help="local skill bundle or MCP path")
    parser.add_argument("--github", metavar="OWNER/REPO", help="opt-in: fetch public GitHub text files and audit offline")
    parser.add_argument("--allow-domain", action="append", default=[])
    parser.add_argument("--mode", choices=("auto", "skill", "mcp"), default="auto")
    parser.add_argument("--baseline", type=Path, help="JSON file of reviewed finding fingerprints")
    parser.add_argument("--rules", type=Path, help="JSON file of custom organization policy rules (custom-*)")
    parser.add_argument("--init-rules", type=Path, help="write a starter custom policy rules JSON file and exit")
    parser.add_argument("--discover-mcp", action="store_true", help="auto-discover and audit local AI client MCP config files offline")
    parser.add_argument("--discover-root", type=Path, help="optional directory root for --discover-mcp")
    parser.add_argument("--mcp-server", action="store_true", help="run as a zero-dependency JSON-RPC 2.0 MCP stdio server")
    parser.add_argument("--install-mcp", choices=("print", "cursor", "claude-desktop", "vscode"), help="safely register skill-audit-guard as an MCP server for a local AI client")
    parser.add_argument("--install-mcp-target", type=Path, help="optional explicit config file path override for --install-mcp")
    parser.add_argument("--dry-run", action="store_true", help="preview --install-mcp or --autofix changes without writing to disk")
    parser.add_argument("--autofix", action="store_true", help="deterministically remediate safe static findings in local files (use --dry-run to preview diff)")
    parser.add_argument("--compare", type=Path, help="compare findings and score delta against a previous JSON audit report")
    parser.add_argument("--write-lock", type=Path, help="write SHA-256 anti-rug-pull lockfile after a passing audit")
    parser.add_argument("--verify-lock", type=Path, help="fail with rug-pull-drift if files changed since lockfile")
    parser.add_argument("--fingerprints", action="store_true", help="add eligible finding fingerprints to JSON and SARIF")
    parser.add_argument("--git-diff", metavar="BASE_REF", help="scan affected bundles and changed tracked paths")
    parser.add_argument("--recursive-skills", action="store_true", help="discover and audit every SKILL.md bundle in a monorepo")
    reporters = {
        "text": text_report,
        "markdown": markdown_report,
        "html": html_report,
        "github-comment": github_comment_report,
        "badge-svg": badge_svg_report,
        "fix-plan": fix_plan_report,
    }
    parser.add_argument("--format", choices=("json", "sarif", "sbom", "cyclonedx", "diff", *reporters), default="json")
    args = parser.parse_args()
    if args.mcp_server:
        from mcp_server import serve_stdio
        return serve_stdio()
    if args.autofix:
        if args.directory is None:
            parser.error("--autofix requires a local file or directory path")
        from autofix import autofix_path
        try:
            fix_report = autofix_path(args.directory, apply=not args.dry_run)
        except (OSError, TypeError, ValueError) as error:
            parser.error(str(error))
        if args.format == "diff":
            if hasattr(sys.stdout, "reconfigure"):
                sys.stdout.reconfigure(encoding="utf-8")
            print(fix_report["diff"])
        else:
            print(json.dumps(fix_report, ensure_ascii=False, indent=2))
        return 0
    if args.install_mcp is not None:
        from mcp_server import install_mcp_client_config
        try:
            info = install_mcp_client_config(
                args.install_mcp,
                target_path=args.install_mcp_target,
                dry_run=args.dry_run,
            )
        except (OSError, TypeError, ValueError) as error:
            parser.error(str(error))
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    if args.init_rules is not None:
        try:
            write_starter_rules(args.init_rules)
        except (OSError, ValueError) as error:
            parser.error(str(error))
        print(f"Wrote starter custom ruleset to {args.init_rules}")
        return 0
    if args.github is None and args.directory is None and not args.discover_mcp:
        parser.error("provide a local directory path, --github OWNER/REPO, --discover-mcp, --mcp-server, or --install-mcp")
    if args.github is not None and args.git_diff is not None:
        parser.error("--github cannot be combined with --git-diff")
    if (args.write_lock is not None or args.verify_lock is not None) and (
        args.discover_mcp or args.github is not None or args.directory is None
    ):
        parser.error("--write-lock and --verify-lock require a single local directory target")
    try:
        baseline = load_baseline(args.baseline) if args.baseline is not None else {}
        custom_rules = load_custom_rules(args.rules) if args.rules is not None else ()
        if args.discover_mcp:
            result = audit_discovered_mcp(
                args.discover_root, args.allow_domain,
                baseline=baseline, fingerprints=args.fingerprints, custom_rules=custom_rules,
            )
        elif args.github is not None:
            result = audit_github(
                args.github, args.allow_domain, mode=args.mode,
                baseline=baseline, fingerprints=args.fingerprints,
                recursive=args.recursive_skills, custom_rules=custom_rules,
            )
        elif args.recursive_skills:
            result = audit_monorepo(
                args.directory, args.allow_domain, mode=args.mode,
                baseline=baseline, fingerprints=args.fingerprints, custom_rules=custom_rules,
            )
        elif args.git_diff is not None:
            result = audit_diff(
                args.directory, args.git_diff, args.allow_domain,
                args.mode, baseline, args.fingerprints, custom_rules=custom_rules,
            )
        else:
            result = audit(
                args.directory, args.allow_domain, mode=args.mode,
                baseline=baseline, fingerprints=args.fingerprints, custom_rules=custom_rules,
            )
        if args.verify_lock is not None and args.directory is not None:
            drift = verify_lockfile(args.directory, args.verify_lock)
            if drift:
                result["findings"] = [*result["findings"], *drift]
                result["verdict"] = "BLOCK"
                result["smoke_passed"] = False
                result["candidate"] = False
                result["score"] = min(100, result["score"] + 60 * len(drift))
        if args.write_lock is not None and args.directory is not None:
            if result["verdict"] != "PASS" or not result.get("candidate", False):
                parser.error("refusing to write lockfile for a non-PASS or non-candidate bundle")
            write_lockfile(args.directory, args.write_lock)
        if args.compare is not None:
            prev = json.loads(args.compare.read_text(encoding="utf-8"))
            result["comparison"] = compare_reports(prev, result)
    except OSError:
        parser.error("unable to read the audit baseline, GitHub repository, or Git paths")
    except (TypeError, ValueError) as error:
        parser.error(str(error))
    if args.format in reporters:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        print(reporters[args.format](result))
    else:
        if args.format == "sarif":
            report = sarif_report(result, args.directory or Path("."))
        elif args.format == "sbom":
            report = sbom_report(result)
        elif args.format == "cyclonedx":
            report = cyclonedx_report(result)
        else:
            report = result
        print(json.dumps(report, ensure_ascii=True))
    return {"PASS": 0 if result["smoke_passed"] else 1, "WARN": 1, "BLOCK": 2}[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
