---
reference: commands
title: "GDB Cheat Sheet: Breakpoints, Stepping & Backtraces | LabEx"
description: "Debug a small C program with GDB commands. Set breakpoints and watchpoints, step into functions, inspect variables and read a backtrace."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# GDB Cheat Sheet

> [LabEx lab · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Debug a small C program with GDB commands. Set breakpoints and watchpoints, step into functions, inspect variables and read a backtrace.

## Compile and start

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Save the example as `main.c`. Run these two commands in a shell, then use the `(gdb)` prompt.

| Command | Task |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Debug info, no optimization |
| `gdb ./demo` | Load executable |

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

## Breakpoints

### Stop in a function

<!-- quick: break twice -->

| Command | Task |
| --- | --- |
| `break twice` | Function entry |
| `run` | Start program |
| `break main.c:8` | File and line |
| `break twice if x == 3` | Conditional breakpoint |

### Manage by number

<!-- quick: info breakpoints -->

| Command | Task |
| --- | --- |
| `info breakpoints` | List IDs |
| `disable 1` | Pause #1 |
| `enable 1` | Restore #1 |
| `delete 1` | Remove #1 |

:::quiz gdb-break
Which command lists breakpoint numbers?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Step through code

### Execution control

<!-- quick: next -->

| Command | Task |
| --- | --- |
| `next` | Step over calls (n) |
| `step` | Step into calls (s) |
| `finish` | Run until return |
| `continue` | Resume (c) |

:::quiz gdb-step
At line 8, how do you step into twice without a breakpoint there?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` follows the call into source code with debug information.
:::

## Variables and watchpoints

### Inspect twice

<!-- quick: print x -->

| Command | Task |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Arguments |
| `info locals` | Local variables |

### Track changes

<!-- quick: watch result -->

Set the watchpoint inside twice, before assigning result. At a source stop, the highlighted line normally runs next.

| Command | Task |
| --- | --- |
| `watch result` | Stop on value change |
| `display x` | Show at each stop in scope |
| `info display` | Display IDs |

## Stack frames

### Backtrace

<!-- quick: bt -->

| Command | Task |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Source lines |
| `quit` | Exit GDB |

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
After line 3, what does `print result` show?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Relevant Links

[GDB reference](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [C Programming Cheat Sheet](./c-programming.md)
- [C++ Cheat Sheet](./cpp.md)
- [Rust Cheat Sheet](./rust.md)
- [Neovim Cheat Sheet](./neovim.md)
