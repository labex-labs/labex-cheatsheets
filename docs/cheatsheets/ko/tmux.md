---
reference: keys
title: "tmux 치트시트 | 자주 쓰는 단축키와 명령어 | LabEx"
description: "tmux 화면 분할, 창 전환, 세션 재접속 방법을 확인하세요. Ctrl+b를 눌렀다가 두 키를 모두 놓은 뒤 다음 키를 누릅니다. 인쇄용 PDF도 제공합니다."
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# tmux 치트시트

> [LabEx에서 tmux 실습하기](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> SSH 연결이 끊겨도 원격 작업을 계속 실행할 수 있습니다.

## tmux 단축키

### 접두 키 사용법

tmux에서 `Ctrl+b`를 누르고 두 키를 모두 놓은 뒤 `%`를 누르면 화면이 좌우로 나뉩니다. 다른 단축키도 같은 순서로 누르세요. `tmux`로 시작하는 명령어는 셸에서 실행합니다.

| 단축키 | 동작 |
| --- | --- |
| `Ctrl+b %` | 좌우로 분할 |
| `Ctrl+b "` | 위아래로 분할 |
| `Ctrl+b Arrow` | 화살표 방향의 패널로 이동 |
| `Ctrl+b z` | 현재 패널 확대 또는 원래 배치로 복원 |
| `Ctrl+b c` | 새 창 만들기 |
| `Ctrl+b w` | 목록에서 창 선택 |
| `Ctrl+b d` | 프로그램을 실행한 채 세션에서 분리 |
| `Ctrl+b s` | 세션 전환 |
| `Ctrl+b [` | 복사 모드로 들어가 스크롤 |
| `Ctrl+b ]` | 최근 tmux 버퍼 붙여넣기 |
| `Ctrl+b :` | tmux 명령 프롬프트 열기 |
| `Ctrl+b ?` | 단축키 목록 보기 |

## 세션 관리

### 이름을 지정해 세션 만들기

<!-- quick[새 세션]: tmux new -s work -->

| 명령어 | 작업 |
| --- | --- |
| `tmux new -s work` | tmux 밖에서 실행하세요. work를 프로젝트 이름으로 바꿔도 됩니다. 각 세션에는 창이 있고 각 창에는 하나 이상의 패널이 있습니다. |

### 세션 분리와 목록 확인

<!-- quick[세션 목록]: tmux ls -->

| 명령어 | 작업 |
| --- | --- |
| `tmux ls` | Ctrl+b를 누른 뒤 d를 누르세요. 같은 호스트에서 같은 계정으로 세션 목록을 확인합니다. |

### SSH 연결이 끊긴 뒤 다시 접속하기

<!-- quick[세션 재접속]: tmux attach -t work -->

| 명령어 | 작업 |
| --- | --- |
| `tmux attach -t work` | SSH로 다시 로그인한 뒤 원격 셸에서 실행합니다. 호스트를 재부팅하면 세션이 종료됩니다. |

### 명령 하나로 생성 또는 접속

| 명령어 | 작업 |
| --- | --- |
| `tmux new -As work` | -A를 쓰면 work가 있을 때 접속하고 없을 때 새로 만듭니다. tmux 안에서는 Ctrl+b를 누른 뒤 s로 전환합니다. |

### 세션 이름 변경과 종료

`Ctrl+b`를 누른 뒤 `$`로 이름을 변경합니다. `tmux kill-session -t work`는 세션과 다른 세션에서 공유하지 않는 창을 닫으므로 먼저 작업을 저장하세요.

## 창 관리

### 창 전환, 이름 변경 및 닫기

창은 탭처럼 사용합니다. 상태 표시줄의 `*`가 현재 창을 나타냅니다.

| 단축키 | 동작 |
| --- | --- |
| `Ctrl+b n` | 다음 창 |
| `Ctrl+b p` | 이전 창 |
| `Ctrl+b l` | 직전에 사용한 창 |
| `Ctrl+b 0–9` | 번호로 창 선택 |
| `Ctrl+b ,` | 창 이름 변경 |
| `Ctrl+b &` | 확인 후 창과 모든 패널 닫기 |

## 화면 분할과 패널 크기 조절

### 좌우 또는 상하 분할

패널에서 `-h`로 오른쪽에 새 셸을 연 뒤 `-v`로 오른쪽을 위아래로 나눕니다.

```bash
tmux split-window -h
tmux split-window -v
```

### 패널 이동, 크기 조절 및 닫기

`Ctrl+b`를 누른 뒤 `:`를 누르고 `resize-pane -R 5`를 입력한 다음 Enter를 누르면 경계선이 오른쪽으로 다섯 칸 이동합니다.

| 단축키 | 동작 |
| --- | --- |
| `Ctrl+b o` | 다음 패널로 이동 |
| `Ctrl+b q` | 패널 번호를 표시한 뒤 숫자로 이동 |
| `Ctrl+b Ctrl+Arrow` | 한 행 또는 한 열씩 조절 |
| `Ctrl+b Space` | 레이아웃 전환 |
| `Ctrl+b !` | 패널을 새 창으로 이동 |
| `Ctrl+b x` | 확인 후 패널 닫기 |

## 스크롤, 검색, 복사 및 붙여넣기

### 복사 모드에서 이전 출력 보기

| 명령어 | 작업 |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Ctrl+b를 누른 뒤 [를 누르세요. 화살표 키나 Page Up, Page Down으로 스크롤하고 q로 종료합니다. 아래 명령어로 현재 키 설정을 확인하세요. |

### Emacs 또는 vi 키로 복사하기

복사 모드에서는 접두 키 없이 선택을 시작하고 커서를 옮긴 뒤 복사합니다. `Ctrl+b`를 누른 뒤 `]`로 tmux 버퍼에서 붙여넣습니다. 시스템 클립보드 연동 여부는 터미널과 설정에 따라 달라집니다.

| 동작 | Emacs | vi |
| --- | --- | --- |
| 뒤로 검색 | `Ctrl+r` | `?` |
| 선택 시작 | `Ctrl+Space` | `Space` |
| 복사 후 종료 | `Alt+w` | `Enter` |

## 설정과 문제 해결

### 마우스와 vi 키 활성화

`~/.tmux.conf`에 다음 두 줄을 추가하면 마우스로 스크롤하거나 패널을 선택하고 복사 모드에서 vi 키를 사용할 수 있습니다.

```text
set -g mouse on
setw -g mode-keys vi
```

### ~/.tmux.conf 다시 불러오기

| 명령어 | 작업 |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | 저장한 뒤 패널에서 실행하면 tmux를 재시작하지 않고 설정을 적용할 수 있습니다. |

### Ctrl+b가 작동하지 않는 이유는 무엇인가요?

접두 키와 단축키 설정을 확인하세요. 첫 명령어가 `C-a`를 출력하면 `Ctrl+a`를 사용하세요.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
SSH로 접속한 tmux 패널에서 빌드 중입니다. 빌드를 멈추지 않고 연결을 끊으려면 어떤 단축키를 쓰나요?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

`Ctrl+b`를 누른 뒤 `d`로 분리합니다. 같은 호스트에 다시 접속한 뒤 `tmux ls`로 세션을 찾고 이름이 `work`라면 `tmux attach -t work`로 돌아갑니다.
:::

## 관련 링크

[tmux 매뉴얼](https://man.openbsd.org/tmux.1)

- [Ubuntu 명령어 치트 시트](./linux.md)
- [Bash 명령어 치트 시트](./shell.md)
- [Vim 명령어 치트 시트](./vim.md)
- [Neovim 치트 시트](./neovim.md)
