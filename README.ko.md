# Skill Audit Guard

[English](README.md)

Skill Audit Guard는 에이전트 스킬 번들을 오프라인에서 정적으로 검사합니다. Python 표준 라이브러리로 크기가 제한된 UTF-8 텍스트와 구조화 파일을 읽습니다. 후보의 스크립트, 패키지 설치 훅, 지시문을 실행하지 않으며 보고서에 탐지된 원문을 싣지 않습니다.

## 설치

Python 3.11 이상이 필요합니다. 이 저장소를 체크아웃한 디렉터리에서 아래 두 방법 중 하나로 설치합니다.

```sh
python -m pip install .
pipx install .
```

설치한 실행 파일은 `skill-audit-guard --version`으로 확인합니다. 체크아웃에서 `python skill_audit_guard.py`로 직접 실행할 수도 있습니다.

## CLI와 보고서

```sh
skill-audit-guard ./examples/meeting-summary
skill-audit-guard ./candidate --format text
skill-audit-guard ./candidate --format markdown > audit.md
skill-audit-guard ./candidate --format html > audit.html
skill-audit-guard ./candidate --allow-domain docs.python.org --format sarif > audit.sarif
skill-audit-guard ./server/mcp.json --mode mcp --format markdown
```

| 종료 코드 | 의미 |
| --- | --- |
| `0` | PASS 및 선언형 스모크 검사 통과 |
| `1` | WARN 또는 스모크 검사 미통과 |
| `2` | BLOCK |

기본 JSON 형식은 `verdict`, `score`, `findings`, `sha256`, `smoke_passed`, `candidate` 필드를 제공합니다. SARIF 2.1.0에서 차단 항목은 `error`, 경고는 `warning`으로 기록합니다. 현재 작업 디렉터리 아래의 번들은 상대 경로를 사용하며, 그 밖의 번들은 파일 URI를 사용합니다.

`text`는 터미널에서 확인하고, Markdown의 심각도·수정 가이드 표는 PR 코멘트에 붙여 넣을 수 있습니다. HTML은 외부 리소스 없이 브라우저에서 파일 하나를 열어 볼 수 있습니다. 정적 검사에서 PASS가 나왔지만 스모크 검사에서 미통과하면 사람이 읽는 형식과 SARIF에 `smoke-check` 경고가 기록됩니다. 보고서는 검사 대상 디렉터리 밖에 저장하세요.

한영 지시 우회, 비공개 파일과 인증 정보 접근, 셸 채널, 동적 평가, 하드코딩된 인증 정보 패턴, 과도한 권한, 미등록 호스트, 설치 훅, 버전 미고정 의존성을 검사합니다. Python 구문도 파싱합니다. 최대 항목 수는 256개, 개별 파일은 512 KiB, 전체 크기는 4 MiB, 경로 깊이는 12단계입니다. 통과하려면 인식 가능한 오픈소스 라이선스와 제목이 있는 `SKILL.md`가 필요합니다. 소스 파일이 있으면 `smoke.json`에 선언형 문자열 검사를 정의해야 합니다. PASS는 도구가 수행한 정적 검사 결과입니다. 실제 사용 전에는 보고서와 번들을 검토하세요.

[OWASP·CWE 규칙 매핑](docs/RULES.md), [보안 신고 정책](SECURITY.md), [기여 안내](CONTRIBUTING.md)를 참고하세요.

## 검토된 예외와 베이스라인

Python과 일반 텍스트·Markdown에서는 탐지 줄 끝에 `# skill-audit-ignore[RULE_ID] reason: <사유>`를 붙일 수 있습니다. 단독 주석은 바로 다음 줄에 적용합니다. 셸, TOML, YAML처럼 `#` 주석을 사용하는 설정과 스크립트는 단독 주석을 지원합니다. 규칙 ID가 정확하고 사유가 비어 있지 않아야 합니다. 예외 변경은 코드와 함께 검토하고 사유에 인증 정보를 넣지 마세요.

예외 항목은 JSON, SARIF, 사람이 읽는 보고서에 사유·출처와 함께 남습니다. 활성 탐지 점수와 판정에서는 제외하며, 검사 미완료나 구문 오류, 번들 준비 상태에 대한 판정은 계속 적용합니다.

```sh
skill-audit-guard ./candidate --format json --fingerprints > audit.json
skill-audit-guard ./candidate --baseline ./approved-baseline.json
```

검토한 항목만 베이스라인의 `findings` 배열에 옮깁니다. 각 항목에는 64자 `fingerprint`가 필요하며 `reason`은 선택 항목입니다. 상대 경로, 규칙, 줄, 심각도, 파일 내용이 지문에 반영되므로 베이스라인 생성과 적용에 같은 검사 루트를 사용하세요. 텍스트의 줄바꿈은 정규화하며 파일 내용이 바뀌면 기존 승인이 다시 검토 대상이 됩니다. 베이스라인은 검사 대상 번들 밖에 두고 PR 검사 시 신뢰할 수 있는 리비전에서 가져오세요.

## Git 변경 범위 검사

```sh
base=$(git merge-base origin/main HEAD)
skill-audit-guard . --git-diff "$base" --baseline /path/to/approved-baseline.json
```

기준 커밋과 현재 작업 트리의 추적 파일을 비교합니다. CI에서 기준 커밋을 로컬에 준비하세요. 변경 파일이 속한 스킬·MCP 번들은 문맥을 유지할 수 있도록 통째로 검사하며, 나머지는 변경된 파일만 검사합니다. Git 미추적 파일은 비교 범위에서 제외합니다. 번들 표식 파일이 삭제돼도 디렉터리가 남아 있으면 재검사합니다. PASS는 보고된 변경 범위에 적용됩니다.

## Python AST와 MCP 검사

기본값인 `--mode auto`는 지원하는 MCP 파일을 감지하고 루트에 `SKILL.md`가 있으면 스킬 번들 검사도 적용합니다. `--mode skill`은 기존 스킬 번들 요건을 적용합니다. `--mode mcp`는 디렉터리 또는 지원하는 MCP 설정·서버 파일 하나를 검사하며 스킬 라이선스나 스모크 매니페스트를 요구하지 않습니다. MCP 단독 검사에서 PASS는 지원하는 진입점에 정적 탐지가 없었다는 의미입니다.

Python 검사는 범위가 정해진 리터럴 변환과 별칭을 해석하고, 같은 스코프에서 민감한 값이 알려진 네트워크 호출로 전달되는 흐름을 추적합니다. 문법 오류에는 파일과 줄을 포함한 경고를 추가하고 기존 BLOCK 판정은 유지하면서 나머지 검사를 이어갑니다. MCP 검사는 지원하는 JSON과 Python·TypeScript·JavaScript의 도구 설명, 실행 설정, 셸 인자 전달을 점검합니다.

## pre-commit

`v2.1.0` 참조가 게시되면 [훅 설정 예제](README.md#pre-commit)를 `.pre-commit-config.yaml`에 추가합니다. 번들마다 훅을 하나씩 선언하고 `args`에는 번들 경로를, `files`에는 실행 조건으로 사용할 경로 필터를 지정합니다.

`pre-commit install`로 등록하고 `pre-commit run skill-audit-guard --all-files`로 바로 검사할 수 있습니다. 필터에 맞는 변경이 있으면 번들 전체를 검사하며 WARN과 BLOCK은 훅을 실패 처리합니다. 삭제만 있는 커밋까지 매번 검사하려면 훅 설정에 `always_run: true`를 추가합니다.

## GitHub Actions

복합 액션을 호출하기 전에 저장소를 체크아웃하고 Python 3.11 이상을 준비합니다. `directory`는 체크아웃 루트 기준 검사 대상 경로입니다. 선택 입력 `allow-domains`에는 허용할 호스트명을 한 줄에 하나씩 적습니다. 액션은 `sarif-file`과 `exit-code`를 출력한 뒤 감사 종료 코드를 반환합니다. Code Scanning을 사용할 수 있는 저장소에서는 보고서를 업로드할 수 있습니다. 파일 위치가 없는 결과는 SARIF 파일에서 확인할 수 있고, GitHub 파일 경고에는 위치가 있는 결과가 표시됩니다. [GitHub SARIF 지원 범위](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)

[워크플로 예제](README.md#github-actions)는 이 저장소의 로컬 액션을 사용합니다. 배포 후 다른 저장소에서 사용하려면 `v2.1.0` 참조가 게시된 뒤 `uses: AIOADAA/skill-audit-guard@v2.1.0`으로 바꿉니다.

## 개발과 벤치마크

```sh
python -m pip install ".[test]"
python -m ruff check
python -m pytest
python -m benchmarks.run
python -m benchmarks.adversarial_80
```

[예제](examples/)에는 통과하는 번들 10종이 있습니다. 벤치마크는 각 원본과 스모크 검사 미통과, 라이선스 누락, 미등록 도메인에 해당하는 변형을 검사합니다. 총 40건의 예상 판정 일치 여부와 감사 시간의 중앙값 및 최댓값을 출력합니다.

80건 벤치마크는 기존 40건에 무해한 호출을 대역으로 사용하는 AST 분석 시뮬레이션 20건, MCP 메타데이터 시뮬레이션 10건, 정상 다중 파일 MCP 10건을 더합니다. BLOCK을 양성으로 정의해 Precision, Recall, F1과 검사 시간 중앙값을 출력합니다. 이 수치는 라벨이 지정된 합성 픽스처에 대한 결과입니다.

[CI 워크플로](.github/workflows/ci.yml)는 push와 PR마다 Python 3.11–3.13에서 Ruff, pytest, 두 벤치마크, pre-commit 명세 검사, 공식 SARIF 스키마 검증을 실행합니다. 지시문 예제와 소스가 포함된 예제로 복합 액션도 검증합니다.

[릴리스 워크플로](.github/workflows/release.yml)는 패키지 버전과 일치하는 `vMAJOR.MINOR.PATCH` 태그가 푸시되면 Ruff, pytest, 80건 벤치마크를 실행합니다. 검증 후 sdist, wheel, `SHA256SUMS`를 GitHub Release에 첨부합니다. 로컬에서는 `build`를 설치하고 `python -m build`로 같은 형식의 패키지를 생성할 수 있습니다.

## 라이선스

[MIT](LICENSE)
