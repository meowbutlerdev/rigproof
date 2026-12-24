<div align="center">

  <h1>RigProof</h1>

  <p>AI 코딩 에이전트의 보상 해킹(reward hacking) 없이 테스트가 끝까지 실행되었음을 암호학적으로 증명하는 언어 중립 스펙 및 위변조 탐지 테스트 러너 생태계입니다.</p>

  <p>
    <a href="https://pypi.org/project/pytest-rigproof/"><img src="https://img.shields.io/pypi/v/pytest-rigproof?style=flat" alt="PyPI" /></a>
    <a href="https://www.npmjs.com/package/@rigproof/vitest"><img src="https://img.shields.io/npm/v/%40rigproof%2Fvitest?style=flat&label=%40rigproof%2Fvitest" alt="npm @rigproof/vitest" /></a>
    <a href="https://www.npmjs.com/package/@rigproof/jest"><img src="https://img.shields.io/npm/v/%40rigproof%2Fjest?style=flat&label=%40rigproof%2Fjest" alt="npm @rigproof/jest" /></a>
    <a href="https://crates.io/crates/cargo-rigproof"><img src="https://img.shields.io/crates/v/cargo-rigproof?style=flat" alt="crates.io" /></a>
    <br />
    <a href="https://github.com/meowbutlerdev/rigproof/actions"><img src="https://img.shields.io/github/actions/workflow/status/meowbutlerdev/rigproof/ci.yml?style=flat" alt="Build Status" /></a>
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/LICENSE"><img src="https://img.shields.io/github/license/meowbutlerdev/rigproof?style=flat" alt="License" /></a>
  </p>

  <p>
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/README.ko.md#빠른-시작">빠른 시작</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/README.ko.md#패키지-및-로드맵">패키지</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof/issues">이슈</a> ·
    <a href="https://github.com/meowbutlerdev/rigproof/releases">변경 이력</a>
  </p>

  <p>
    <a href="https://github.com/meowbutlerdev/rigproof/blob/main/README.md">English</a> ·
    <strong>한국어</strong>
  </p>

</div>

RigProof는 기존 테스트 러너(`pytest`, `Vitest`, `Jest`, `cargo test`, `Swift Testing` / `XCTest`, `go test`)를 대체하지 않고 감싸서 동작합니다. 테스트 파일, 스냅샷, 픽스처, 러너 설정을 읽기 전용 계약(contract)으로 봉인하고 실행 전후의 런타임 무결성을 검증하며, 해시 체인 감사 로그를 기록합니다. 실패 시에는 크기 제한이 있는 3요소 진단(`contract`, `diff`, `recovery_action`)을 출력해 코딩 에이전트가 테스트를 우회하는 대신 실제 구현 코드를 고치도록 유도합니다.

## 정적 `git diff` 검사만으로는 부족한 이유

정적 `git diff` 검사는 실행이 끝난 뒤 Git에 남아 있는 변경 사항만 사후에 확인하므로, 자율 코딩 에이전트 루프 도중 발생하는 일시적·런타임 보상 해킹을 놓치기 쉽습니다. **RigProof**는 봉인된 테스트 계약이 위변조 없이 끝까지 실행되었음을 **런타임 시점에 암호학적으로 검증**합니다.

- **실행 중 변조 후 원복**: 구현 코드가 테스트 실행 중에 스냅샷이나 픽스처를 덮어쓴 뒤, `git status`나 `git diff`를 확인하기 전에 원래대로 되돌려 놓는 우회
- **조기 정상 종료(Premature green exit)**: 어서션이나 teardown 훅이 끝나기 전에 `os._exit(0)` 또는 `process.exit(0)`을 호출해 통과 종료 코드를 위조하는 우회
- **동적 스킵 및 선택 제외**: 런타임에 `pytest.skip()`을 호출하거나, 에이전트가 `--snapshot-update`, `--deselect`, `-k`, `PYTEST_ADDOPTS`, `-p no:rigproof_guard` 등을 넘겨 실패하는 테스트를 조용히 건너뛰는 우회
- **미추적 훅 주입(Untracked hook injection)**: 추적 중인 테스트 파일은 건드리지 않은 채 임시 `conftest.py`, `sitecustomize.py`, `usercustomize.py`, `*.pth` 파일을 추가해 테스트 수집 과정을 가로채는 우회
- **무제한 재시도 루프 은폐**: 위변조 방지 실행 로그가 없으면 리뷰어는 최종 통과 커밋만 보게 되며, 그 앞에 있었던 위변조 시도·재봉인 시도·부분 실행 이력은 확인할 수 없음

RigProof는 엄격한 종료 코드 계약(`0` 통과, `1` 계약 실패, `2` 사용법 오류, `10` `TAMPER_DETECTED`), 실행당 32바이트 암호화 Nonce 완료 영수증, 실행 후 SHA-256 재검증, 그리고 `.rigproof/events/*.jsonl`의 충돌 없는 SHA-256 해시 체인 감사 로그로 런타임 무결성을 강제합니다.

## 패키지 및 로드맵

| 언어 / 생태계 | 패키지 | 상태 | 위치 |
| :--- | :--- | :--- | :--- |
| **스펙** | RigProof Spec v1 | 안정화 (`v1`) | [`spec/v1.md`](https://github.com/meowbutlerdev/rigproof/blob/main/spec/v1.md) |
| **에이전트 스킬** | 크로스 프로젝트 에이전트 스킬 | 안정화 (`v0.1.0`) | [`skills/rigproof/SKILL.md`](https://github.com/meowbutlerdev/rigproof/blob/main/skills/rigproof/SKILL.md) |
| **Python (`pytest`)** | `pytest-rigproof` | **사용 가능 (`v0.1.0`)** | [`packages/pytest-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/pytest-rigproof) |
| **TypeScript / JS (`Vitest`)** | `@rigproof/vitest` | **사용 가능 (`v0.1.0`)** | [`packages/vitest`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/vitest) |
| **TypeScript / JS (`Jest`)** | `@rigproof/jest` | **사용 가능 (`v0.1.0`)** | [`packages/jest`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/jest) |
| **Rust (`cargo test`)** | `cargo-rigproof` | **사용 가능 (`v0.1.0`)** | [`packages/cargo-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/cargo-rigproof) |
| **Swift (`Swift Testing` / `XCTest`)** | `RigProof` (SwiftPM) | **사용 가능 (`v0.1.0`)** | [`packages/swift-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/swift-rigproof) |
| **Go (`go test`)** | `go-rigproof` | **사용 가능 (`v0.1.0`)** | [`packages/go-rigproof`](https://github.com/meowbutlerdev/rigproof/tree/main/packages/go-rigproof) |

## 빠른 시작

### Python (`pytest`)

```bash
# 설치
pip install pytest-rigproof
# 또는 uv 사용 시
uv add --dev pytest-rigproof

# 1. .rigproof/ 디렉터리 초기화
rigproof init

# 2. 로컬 에이전트 워크플로우 (비밀 키 없이 봉인 후 매니페스트 읽기 전용 잠금)
rigproof seal --strict-ast
chmod 444 .rigproof/manifest.json

# 3. 빠른 무결성 검사 (테스트 미실행)
rigproof verify

# 4. 봉인된 테스트 실행 (에이전트용 JSON 출력)
RIGPROOF_AGENT_MODE=1 rigproof run --json

# 5. 실패한 단일 nodeid 빠른 디버깅 (partial_run=true, 인증 통과로 인정되지 않음)
rigproof run --focus tests/test_calc.py::test_tax --json

# 6. PR 리뷰용 감사 요약 확인
rigproof audit --last 20
```

전체 Python 문서와 설정 옵션은 [`packages/pytest-rigproof/README.md`](https://github.com/meowbutlerdev/rigproof/blob/main/packages/pytest-rigproof/README.md)에서 확인할 수 있습니다.

## 로컬 에이전트 vs. CI 키 관리

실행 환경에 맞는 봉인 모드를 선택하세요.

- **로컬 코딩 에이전트 세션 (기본 권장)**: `RIGPROOF_SECRET_KEY` **없이** 봉인한 뒤 즉시 `chmod 444 .rigproof/manifest.json`으로 매니페스트를 읽기 전용으로 잠급니다. 에이전트가 비밀 키 없이도 `rigproof run --json`을 바로 실행할 수 있으면서 테스트·스냅샷 수정, 미추적 훅 주입, 조기 종료, 재봉인 시도는 모두 차단됩니다(`exit 10`).
- **CI / 고보안 파이프라인 (HMAC-SHA256)**: 신뢰할 수 있는 환경에서 `RIGPROOF_SECRET_KEY`(또는 `--key-file`)로 봉인하고 CI에서 동일한 키로 검증합니다. HMAC-SHA256은 대칭키 방식이므로 서명된 매니페스트에 대해 `rigproof verify`나 `rigproof run`을 실행하려면 같은 키가 필요합니다(키가 없으면 `TAMPER_HMAC_KEY_REQUIRED` 발생). 따라서 CI 서명 키는 신뢰할 수 없는 로컬 에이전트 셸에 넘기지 않는 것이 안전합니다.

## GUI 코딩 에이전트 대응 보안 강화

GUI 기반 코딩 에이전트(Cursor, Windsurf, Antigravity, IDE 서브 에이전트 등)는 사용자의 대화형 터미널에서 설정한 `export RIGPROOF_AGENT_MODE=1`을 상속받지 않는 격리된 서브셸을 띄우는 경우가 많습니다. 다음 3단계로 봉인을 보호하세요.

1. **로컬 읽기 전용 매니페스트 잠금**: 봉인 직후 아래 명령어를 실행합니다.
   ```bash
   chmod 444 .rigproof/manifest.json
   ```
   `rigproof seal`은 읽기 전용 매니페스트 덮어쓰기를 거부하고(`TAMPER_RESEAL_FORBIDDEN`, 종료 코드 `10`), 차단된 시도를 `.rigproof/events/*.jsonl`에 기록합니다.
2. **CI HMAC-SHA256 서명**: 신뢰된 환경에서 `RIGPROOF_SECRET_KEY`(또는 `--key-file`)로 봉인하고 CI에서 같은 키로 검증합니다. 에이전트가 로컬에서 키 없이 재봉인하더라도 CI가 즉시 거부합니다(`TAMPER_HMAC_INVALID` / `TAMPER_HMAC_MISSING`).
3. **PR 감사 리뷰**: `rigproof audit --last 20`을 실행해 `VERDICT: SAFE TO MERGE`(`Chain: OK`, `Tamper attempts: 0`, 최종 실행 `Certified: YES`)인지 확인합니다.

## 라이선스

[MIT License](https://github.com/meowbutlerdev/rigproof/blob/main/LICENSE)를 따릅니다.

기여 가이드, 커뮤니티 행동 강령, 보안 정책은 [CONTRIBUTING.md](https://github.com/meowbutlerdev/rigproof/blob/main/CONTRIBUTING.md), [CODE_OF_CONDUCT.md](https://github.com/meowbutlerdev/rigproof/blob/main/CODE_OF_CONDUCT.md), [SECURITY.md](https://github.com/meowbutlerdev/rigproof/blob/main/SECURITY.md)를 참고해 주세요.
