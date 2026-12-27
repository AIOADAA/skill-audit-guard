# Skill Audit Guard (`v4.8.0`)

[English](README.md) · [브라우저 라이브 스캐너](https://aioadaa.github.io/scanner/) · [MCP 비주얼 인스펙터](https://aioadaa.github.io/mcp-inspector/) · [MCP 런타임 가드 시뮬레이터](https://aioadaa.github.io/mcp-runtime/) · [인터랙티브 연구 랩](https://aioadaa.github.io/research/empirical-study-2027/) · [2026 기술 보고서 (영문)](docs/TECHNICAL_REPORT_2026.md) · [규칙 및 OWASP·CWE 매핑](docs/RULES.md)

**AI 에이전트 스킬 번들(`SKILL.md`)과 MCP(Model Context Protocol) 설정을 오프라인에서 정적으로 감사하는 제로-의존성 보안 스캐너입니다.**

Python 3.11+ 표준 라이브러리만 사용하며(외부 패키지 의존성 `0`), 후보 스크립트·설치 훅·지시문을 **절대 실행하지 않고**, 보고서에 **탐지된 원문이나 시크릿 문자열을 남기지 않습니다.**

---

## 핵심 기능 (`v4.8.0` · 내장 규칙 74종 · 리포터 11종 · 자동 정화 `--autofix` · 6도구 네이티브 MCP 서버)

- **다국어·스텔스 프롬프트 방어:** 한/영/일/중/스페인어 지시 우회·키 유출·무단 전송 탐지, 2줄 분할(Split-Line) 우회 창(마크다운 불릿 경계 오탐 방지), 비가시 유니코드 태그 블록(`U+E0000–U+E007F`)·BiDi 트로이 목마(`unicode-stealth`), 혼합 스크립트 키릴/그리스 유사문자 및 전각 라틴 우회(`homoglyph-spoofing`), 다중 줄 HTML 주석 인젝션(`hidden-comment-injection`).
- **인코딩 밀반입·비콘 유출·YAML 프론트매터:** 코드 실행 없이 Base64를 오프라인 디코딩해 숨겨진 지시·명령을 잡는 `encoded-payload-smuggling`, 마크다운 이미지 제로클릭 유출 비콘 `markdown-link-exfil`, YAML 상단 `allowed-tools: Bash(*)` 와일드카드 권한 및 셸 메타문자 주입 `frontmatter-injection`.
- **Python AST & MCP 공급망 보안:** Python AST 동적 실행 및 시크릿 외부 유출 오염 추적, MCP 도구 오염·크로스-서버 가로채기·중첩 `inputSchema` 스키마 밀반입(`mcp-schema-smuggling`), 버전 미고정 `npx -y`, 루트 마운트(`/`), 인라인 키, 비암호화 원격 `http://`/`ws://` 및 `0.0.0.0` 바인딩(`mcp-remote-transport`), JS/TS `execSync` 보간 및 `new Function` 차단.
- **거버넌스 · 런타임 · 운영 기능:** PyPI/npm 1-edit 타이포스쿼팅·원격 `git+`/타르볼 차단(`dependency-typosquat`), 컨테이너 탈출(`container-escape`), 슬리퍼 AI 설정 변조(`ai-config-tampering`: `CLAUDE.md`/`AGENTS.md`/`.cursorrules`/`claude_desktop_config.json` 쓰기 차단), 클라우드 IMDS(`169.254.169.254`)·OS 키체인·클립보드 탈취 차단(`imds-or-keychain-theft`), `.git/hooks`·셸 프로필 영속화(`git-hook-persistence`) 및 Zip-Slip `.extractall()` 차단(`archive-path-traversal`), 로컬 MCP 자동 탐색(`--discover-mcp`), SHA-256 안티-러그풀 락파일(`--write-lock`/`--verify-lock`), 회귀 비교(`--compare prev.json`), 조직 커스텀 정책(`--rules`), 8병렬 공개 GitHub 모노레포 감사.
- **11종 출력 형식:** `json` · `sarif` (2.1.0) · `cyclonedx` (CycloneDX 1.5 엔터프라이즈 SBOM) · `sbom` · `fix-plan` (P0/P1 우선순위 시크릿 비노출 수정 체크리스트) · `diff` (`--autofix` 시크릿 마스킹 통합 diff) · `badge-svg` · `github-comment` · `markdown` · `html` · `text`.
- **v4.8.0 74규칙 · 클린룸 `{C,S,U}` AST taint · 자동 정화(`--autofix`) · 오탐 보정:** `analyzers/cleanroom_v480.py`(유한 집합 `{C,S,U}` 로컬 AST taint, 실행 식별자 스푸핑 방어, 신뢰 영역 지시문 검사 — Wave 6 하드닝), `analyzers/sr09_comment_guard.py`, `v4.7.0` 실증 오탐 보정(`1,340`유닛 기준 `v4.3` 대비 보안 탐지 **`-36.5%`**, `BLOCK` **`-23.6%`**), 결정적 자동 수정 엔진 `autofix.py` 및 6도구 네이티브 MCP 서버를 제공합니다 → 총 **74종 내장 규칙 · `405 passed, 3 skipped, 15 subtests` · `Ruff 0`**. 실행 중 MCP `stdio` 및 HTTP/SSE 프록시 방어는 동반 프로젝트 **`mcp-runtime-guard v0.6.0`**([라이브 시뮬레이터](https://aioadaa.github.io/mcp-runtime/))와 이중 계층으로 결합합니다.

---

## 설치 및 빠른 실행

```sh
python -m pip install .
skill-audit-guard --version

# 로컬 스킬 번들 / MCP 설정 감사
skill-audit-guard ./examples/meeting-summary --format text
skill-audit-guard ./server/mcp.json --mode mcp --format markdown

# 공개 GitHub 멀티 스킬 모노레포 원격 → 오프라인 감사
skill-audit-guard --github anthropics/skills --recursive-skills --format text

# 안티-러그풀 SHA-256 락파일 생성 및 사후 변조 검증
skill-audit-guard ./approved-skill --write-lock ./approved-skill.lock.json
skill-audit-guard ./approved-skill --verify-lock ./approved-skill.lock.json

# PR 코멘트 / SBOM / 보안 등급 SVG 배지 생성
skill-audit-guard ./candidate --format github-comment > pr-comment.md
skill-audit-guard ./candidate --format sbom > skill.sbom.json
skill-audit-guard ./candidate --format badge-svg > security-badge.svg

# Claude / Cursor / Antigravity용 네이티브 MCP 보안 서버 실행
skill-audit-guard --mcp-server
```

| 종료 코드 | 의미 |
| --- | --- |
| `0` | `PASS` 및 선언형 스모크 검사 통과 |
| `1` | `WARN` 또는 스모크 검사 미통과 |
| `2` | `BLOCK` (보안 위반 또는 `rug-pull-drift`) |

---

## 벤치마크 및 야생 실증 결과

> **정직한 범위 안내:** 아래 `350/350` 수치는 자체 제작한 라벨 픽스처(`adversarial_200.py` + `redteam_evasion.py` + `supply_chain_60.py` + `v33_50rule_suite.py`) 기반 회귀 검증 결과이며, 야생 일반화 성능을 과장하지 않습니다. 실제 야생 환경 특성과 멀티모델 LLM 비교 실측(37케이스, Cohen's $\kappa=0.584$)은 기술 보고서([docs/TECHNICAL_REPORT_2026.md](docs/TECHNICAL_REPORT_2026.md))에 투명하게 기록했습니다.

- **자체 적대적 벤치마크 (`benchmarks/adversarial_200.py`):** `200/200` (`TP=120, FP=0, TN=80, FN=0`, F1 `1.000`)
- **적응형 레드팀 우회 스위트 (`benchmarks/redteam_evasion.py`):** `40/40` (`TP=24, FP=0, TN=16, FN=0`, F1 `1.000`)
- **공급망 타이포스쿼팅·MCP 스키마 스위트 (`benchmarks/supply_chain_60.py`):** `60/60` (`TP=40, FP=0, TN=20, FN=0`, F1 `1.000`)
- **런타임 탈출·슬리퍼 설정변조·IMDS 스위트 (`benchmarks/v33_50rule_suite.py`):** `50/50` (`TP=35, FP=0, TN=15, FN=0`, F1 `1.000`) → **총 350/350 전수 통과**
- **실제 멀티모델 LLM-as-Judge 비교 실측 (37케이스, 3개 라이브 모델, 0원 게이트웨이):** 정적 `v3.3.0` F1 `0.976` (Recall `1.000`, `0.66 ms`, **`1,149.6×` 속도 우위**) vs. 라이브 LLM F1 `0.788` (Recall `0.650`, `756.7 ms`, **실제 LLM 미탐 7건** — `CLAUDE.md` 슬리퍼 변조·MCP 스키마·타이포스쿼팅·Zip-Slip 등, Cohen's $\kappa = 0.584$).
- **야생 공개 모노레포 5종 실측 (`anthropics/skills`, `cloudflare/skills`, `vercel-labs/agent-skills`, `better-auth/skills`, `supabase/agent-skills` — 58번들 · 755파일 · 21.69초):**
  - 스텔스·인코딩·비콘 규칙 4종 야생 오탐 **0/58건 (0.0% FP)**
  - 엄격 모드 BLOCK(50/58)의 주원인은 미등록 문서 URL(`2,460건`)·`.env` 예시(`45건`)·번들별 `LICENSE` 누락(`41건`)
- **Static vs. LLM-as-Judge 하이브리드 평가 (`benchmarks/hybrid_triage.py`):** 정적 1차 필터링 캐스케이드로 LLM 호출 **56.2% 절감**, Cohen's $\kappa$ 및 불일치 행렬 자동 산출.

---

## 문서 및 라이선스

- [규칙 카탈로그 (OWASP LLM 2025 / MCP 2025 & CWE)](docs/RULES.md)
- [2026 기술 보고서 (5모노레포 실증 & 하이브리드 평가)](docs/TECHNICAL_REPORT_2026.md)
- [내부 64스킬 감사 리포트](docs/CORPUS_AUDIT_64.md) · [보안 신고 정책](SECURITY.md) · [변경 이력](CHANGELOG.md)
- 라이선스: [MIT](LICENSE)
