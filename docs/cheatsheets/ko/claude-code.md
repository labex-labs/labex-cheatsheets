---
reference: commands
title: "Claude Code 치트 시트 · CLI 옵션과 슬래시 명령어 | LabEx"
description: "Claude Code의 계획, 권한, CLAUDE.md, 세션 복원, 컨텍스트 관리, JSON 출력 명령을 확인하세요."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Claude Code 치트 시트

> [LabEx 실습 · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Claude Code의 계획, 권한, CLAUDE.md, 세션 복원, 컨텍스트 관리, JSON 출력 명령을 확인하세요.

## Claude Code CLI

### 터미널

<!-- quick: claude --help -->

2.1.311에서 옵션을 확인했습니다. 터미널에서는 `claude --help`, 세션에서는 `/help`로 지원 명령을 확인하세요.

| 명령어 | 작업 |
| --- | --- |
| `claude --version` | 버전 |
| `claude --help` | CLI 옵션 |
| `claude` | 대화형 세션 |
| `claude "Explain README.md"` | 질문으로 시작 |

### 셸에서 재개

<!-- quick: claude --continue -->

| 명령어 | 작업 |
| --- | --- |
| `claude --continue` | 현재 폴더의 최근 세션 |
| `claude --resume` | 세션 선택 |
| `claude --resume docs-fix` | 이름으로 재개 |

## 슬래시 명령어

### 세션 관리

<!-- quick: /help -->

| 명령어 | 작업 |
| --- | --- |
| `/help` | 사용 가능 명령 |
| `/rename docs-fix` | 세션 이름 지정 |
| `/branch` | 대화 분기 |
| `/resume` | 대화 재개 |
| `/exit` | 종료 |

### 모델과 상태

| 명령어 | 작업 |
| --- | --- |
| `/model` | 모델 선택 |
| `/status` | 계정 및 연결 |
| `/usage` | 사용량과 한도 |
| `/doctor` | 설치 진단 |

:::quiz claude-code-resume
이름 없이 여기에서 최근 대화를 이어가려면?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## 프로젝트 지침과 권한

### CLAUDE.md

<!-- quick: /init -->

| 명령어 | 작업 |
| --- | --- |
| `/init` | 지침 초기화 |
| `/memory` | 메모리 파일 확인 |
| `/permissions` | 도구 권한 관리 |

### 계획과 검토

<!-- quick: claude --permission-mode plan -->

| 명령어 | 작업 |
| --- | --- |
| `claude --permission-mode plan` | 터미널 · 계획 모드 시작 |
| `/plan` | 세션 · 계획 |
| `/diff` | 세션 · 변경 확인 |

:::quiz claude-code-rules
도구 권한 규칙을 확인하는 명령은?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## 컨텍스트와 출력

### 대화 컨텍스트

<!-- quick: /context -->

| 명령어 | 작업 |
| --- | --- |
| `/context` | 사용량 확인 |
| `/compact Keep test failures` | 중점 지정 요약 |
| `/clear` | 새 대화 |

### 비대화형 CLI

<!-- quick: claude -p "Explain git status" -->

신뢰할 수 있는 폴더에서만 사용하세요. 작업 공간 신뢰 확인을 건너뜁니다.

| 명령어 | 작업 |
| --- | --- |
| `claude -p "Explain git status"` | 출력 후 종료 |
| `claude -p "Explain JSON" --output-format json` | JSON 응답 형식 |
| `claude -p "Explain JSON" --no-session-persistence` | 세션 로컬 저장 생략 |

:::quiz claude-code-compact
대화를 요약해 컨텍스트 공간을 확보하려면?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact`는 요약하고 `/clear`는 새 대화를 시작합니다.
:::

## 관련 링크

[Claude Code 참조](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Git 명령어 치트 시트](./git.md)
- [Markdown 치트 시트](./markdown.md)
- [Neovim 치트 시트](./neovim.md)
- [jq 치트 시트](./jq.md)
