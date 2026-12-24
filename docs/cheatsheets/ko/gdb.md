---
reference: commands
title: "GDB 치트 시트 · 중단점과 호출 스택 | LabEx"
description: "GDB로 C 프로그램을 디버깅하며 중단점과 감시점을 설정하고 함수 진입, 변수 확인, 호출 스택 조회를 익힙니다."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# GDB 치트 시트

> [LabEx 실습 · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> GDB로 C 프로그램을 디버깅하며 중단점과 감시점을 설정하고 함수 진입, 변수 확인, 호출 스택 조회를 익힙니다.

## 컴파일과 시작

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

예제를 `main.c`로 저장합니다. 두 명령은 셸에서, 이후 명령은 `(gdb)`에서 실행합니다.

| 명령어 | 작업 |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | 디버그 정보, 최적화 끄기 |
| `gdb ./demo` | 실행 파일 불러오기 |

```c
#include <stdio.h>
int twice(int x) {
    int result = x * 2;
    return result;
}
int main(void) {
    int n = 3;
    printf("%d\n", twice(n));
    return 0;
}
```

## 중단점

### 함수 안에서 정지

<!-- quick: break twice -->

| 명령어 | 작업 |
| --- | --- |
| `break twice` | 함수 진입 |
| `run` | 프로그램 시작 |
| `break main.c:8` | 파일과 줄 |
| `break twice if x == 3` | 조건부 중단점 |

### 번호로 관리

<!-- quick: info breakpoints -->

| 명령어 | 작업 |
| --- | --- |
| `info breakpoints` | 번호 목록 |
| `disable 1` | 1번 비활성화 |
| `enable 1` | 1번 활성화 |
| `delete 1` | 1번 삭제 |

:::quiz gdb-break
중단점 번호를 나열하려면?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## 단계별 실행

### 실행 제어

<!-- quick: next -->

| 명령어 | 작업 |
| --- | --- |
| `next` | 호출 건너뛰기 (n) |
| `step` | 호출 진입 (s) |
| `finish` | 반환까지 실행 |
| `continue` | 계속 (c) |

:::quiz gdb-step
8행에서 별도 중단점 없이 twice에 진입하려면?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step`은 디버그 정보가 있는 함수로 들어갑니다.
:::

## 변수와 감시점

### twice 확인

<!-- quick: print x -->

| 명령어 | 작업 |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | 인수 |
| `info locals` | 지역 변수 |

### 변경 추적

<!-- quick: watch result -->

twice 안에서 result 대입 전에 설정하세요. 강조된 줄은 보통 다음에 실행할 줄입니다.

| 명령어 | 작업 |
| --- | --- |
| `watch result` | 값 변경 시 정지 |
| `display x` | 범위 안에서 정지할 때마다 표시 |
| `info display` | 표시 번호 |

## 스택 프레임

### 호출 스택

<!-- quick: bt -->

| 명령어 | 작업 |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | 소스 줄 |
| `quit` | GDB 종료 |

```text
break twice
run
next
print result
bt
up
print n
continue
```

:::quiz gdb-result
3행 실행 후 `print result`의 값은?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## 관련 링크

[GDB 참조](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [C 프로그래밍 치트 시트](./c-programming.md)
- [C++ 치트 시트](./cpp.md)
- [Rust 치트 시트](./rust.md)
- [Neovim 치트 시트](./neovim.md)
