---
reference: commands
title: "GDB 速查表：断点、单步与调用栈 | LabEx"
description: "用 GDB 调试一个 C 小程序，设置断点和观察点，单步进入函数、查看变量并阅读调用栈。"
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# GDB 速查表

> [LabEx 实验 · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> 用 GDB 调试一个 C 小程序，设置断点和观察点，单步进入函数、查看变量并阅读调用栈。

## 编译与启动

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

将示例保存为 `main.c`。先在终端执行这两条命令，之后在 `(gdb)` 提示符下操作。

| 命令 | 操作 |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | 调试信息，关闭优化 |
| `gdb ./demo` | 载入可执行文件 |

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

## 断点

### 在函数中暂停

<!-- quick: break twice -->

| 命令 | 操作 |
| --- | --- |
| `break twice` | 函数入口 |
| `run` | 运行程序 |
| `break main.c:8` | 文件和行号 |
| `break twice if x == 3` | 条件断点 |

### 按编号管理

<!-- quick: info breakpoints -->

| 命令 | 操作 |
| --- | --- |
| `info breakpoints` | 列出编号 |
| `disable 1` | 禁用 1 号 |
| `enable 1` | 启用 1 号 |
| `delete 1` | 删除 1 号 |

:::quiz gdb-break
如何列出断点编号？

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## 单步执行

### 执行控制

<!-- quick: next -->

| 命令 | 操作 |
| --- | --- |
| `next` | 单步跳过调用 (n) |
| `step` | 单步进入调用 (s) |
| `finish` | 运行至函数返回 |
| `continue` | 继续 (c) |

:::quiz gdb-step
在第 8 行如何单步进入没有断点的 twice？

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` 会进入有调试信息的函数源码。
:::

## 变量与观察点

### 检查 twice

<!-- quick: print x -->

| 命令 | 操作 |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | 实参 |
| `info locals` | 局部变量 |

### 跟踪变化

<!-- quick: watch result -->

在 twice 函数内、给 result 赋值前设置观察点。暂停时高亮行通常是下一条要执行的代码。

| 命令 | 操作 |
| --- | --- |
| `watch result` | 值变化时暂停 |
| `display x` | 作用域内每次暂停时显示 |
| `info display` | 显示项编号 |

## 栈帧

### 调用栈

<!-- quick: bt -->

| 命令 | 操作 |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | 源码行 |
| `quit` | 退出 GDB |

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
执行第 3 行后 `print result` 的值是？

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## 相关链接

[GDB 参考资料](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [C 编程速查表](./c-programming.md)
- [C++ 速查表](./cpp.md)
- [Rust 速查表](./rust.md)
- [Neovim 速查表](./neovim.md)
