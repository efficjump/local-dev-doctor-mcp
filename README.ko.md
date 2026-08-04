[English](README.md) | **한국어**

# Local Dev Doctor MCP

[![CI](https://github.com/efficjump/local-dev-doctor-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/efficjump/local-dev-doctor-mcp/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Local Dev Doctor는 처음 보는 개발 체크아웃을 근거 기반 진단으로 바꿉니다. 프로젝트가 어떤 방식으로 실행되도록 구성됐는지 찾고, 안전한 사전 조건을 검사한 뒤, 사용자가 승인한 정확한 점검 명령만 실행합니다.

패키지를 설치하거나 설정을 수정하거나 서비스를 자동으로 시작하지 않으며, 환경 변수 값도 저장하지 않습니다.

## 동작 방식

```mermaid
flowchart LR
    A[프로젝트 프로필 탐색] --> B[안전한 사전 검사]
    B --> C[정확한 점검 계획]
    C --> D{명시적 승인}
    D -->|승인| E[제한된 점검 실행]
    D -->|거절| F[실행 없이 중단]
    E --> G[근거 제한 분석]
    G --> H[민감 정보를 가린 실행 안내서]
```

프로필은 패키지 관리자 파일, 선언된 스크립트, 서비스 정의, 환경 변수 이름, 필요한 실행 파일, 루프백 포트처럼 프로젝트 자체에서 얻은 정보로 구성합니다. 프레임워크별 명령표를 서버에 고정해 두지 않습니다.

## 주요 특징

- 프로젝트 매니페스트와 서비스 정의를 동적으로 탐색합니다.
- 실행 파일, 환경 변수 이름, 루프백 포트를 값 노출 없이 사전 검사합니다.
- 짧게 유지되는 일회용 승인 토큰과 정확한 argv 계획을 사용합니다.
- 장시간 실행과 작업 공간 변경 가능성을 별도 승인 단계로 구분합니다.
- 시간·출력 제한, 민감 정보 제거, 프로세스 그룹 정리를 적용합니다.
- 결정론적 발견 결과와 근거 ID로 제한된 선택적 호스트 모델 가설을 제공합니다.
- Markdown·JSON 실행 안내서를 진단 대상 프로젝트 밖에 기록합니다.
- `stdio`와 상태 비저장 Streamable HTTP 전송을 지원합니다.

## 설치

[uv](https://docs.astral.sh/uv/)로 공개 저장소에서 바로 설치합니다.

```bash
uv tool install "git+https://github.com/efficjump/local-dev-doctor-mcp.git"
```

소스에서 개발하려면 다음 명령을 사용합니다.

```bash
git clone https://github.com/efficjump/local-dev-doctor-mcp.git
cd local-dev-doctor-mcp
uv sync --all-extras
```

## MCP 클라이언트 설정

설치한 뒤 `stdio` 방식 MCP 서버를 지원하는 클라이언트에 다음처럼 등록합니다.

```json
{
  "mcpServers": {
    "local-dev-doctor": {
      "command": "local-dev-doctor-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "LOCAL_DEV_DOCTOR_ALLOWED_ROOTS": "/path/to/allowed/projects"
      }
    }
  }
}
```

`LOCAL_DEV_DOCTOR_ALLOWED_ROOTS`는 필수입니다. 여러 루트를 지정할 때는 플랫폼의 경로 구분자를 사용하세요.

## 진단 흐름

| 단계 | 도구 | 목적 |
| --- | --- | --- |
| 세션 | `start_diagnosis`, `list_diagnoses`, `get_diagnosis` | 범위가 정해진 진단 상태 생성·조회 |
| 탐색 | `discover_profile` | 명령, 사전 조건, 서비스, 변수 이름, 포트 도출 |
| 사전 검사 | `run_preflight` | 프로젝트 명령을 실행하지 않고 안전한 로컬 상태 확인 |
| 승인 | `prepare_probe` | 정확한 argv, 위험 표시, 제한 시간, 일회용 토큰 반환 |
| 실행 | `execute_probe` | 승인된 후보만 제한된 조건에서 실행 |
| 분석 | `analyze_failures` | 알려진 근거 ID를 인용하는 발견 결과 생성 |
| 보고 | `build_runbook_report` | 민감 정보를 가린 재현 가능한 실행 안내서 작성 |

서버는 관련 프로젝트 입력의 지문을 기록합니다. 탐색 후 입력이 바뀌면 오래된 계획을 거부하므로 프로필을 새로 만들어야 합니다.

## 안전 모델

프로젝트에 접근하기 전에 허용 루트 경계를 해석합니다. 사전 검사는 환경 변수 값을 읽지 않으며 상태에는 변수 이름만 저장합니다. 준비된 점검은 수정하거나 재사용할 수 없습니다. 토큰은 해시로 저장되고 만료되며 첫 실행 시 소비됩니다. 실행 출력은 저장 전에 크기를 제한하고 민감 정보를 가립니다.

위협 모델과 공개 절차는 [보안 정책](SECURITY.md), 신뢰 경계는 [아키텍처 안내](docs/architecture.md)를 참고하세요.

## Streamable HTTP

신뢰할 수 있는 역방향 프록시가 인증과 전송 보안을 제공하지 않는다면 루프백에만 바인딩하세요.

```bash
local-dev-doctor-mcp --transport streamable-http --host 127.0.0.1 --port 8769
```

## 개발

```bash
uv sync --all-extras
uv run ruff format --check .
uv run ruff check .
uv run mypy
uv run pytest --cov --cov-report=term-missing
uv build
```

기여하려면 변경을 열기 전에 [CONTRIBUTING.md](CONTRIBUTING.md)를 읽어 주세요.

## 라이선스

[MIT](LICENSE)
