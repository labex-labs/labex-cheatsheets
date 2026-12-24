---
reference: commands
title: "GDB チートシート：ブレークポイントとスタック | LabEx"
description: "GDB で C プログラムをデバッグ。ブレークポイントとウォッチポイントを設定し、関数、変数、スタックを調べます。"
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# GDB チートシート

> [LabEx 演習 · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> GDB で C プログラムをデバッグ。ブレークポイントとウォッチポイントを設定し、関数、変数、スタックを調べます。

## コンパイルと起動

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

例を `main.c` に保存し、次の 2 行はシェルで、以降は `(gdb)` で実行します。

| コマンド | 操作 |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | デバッグ情報あり、最適化なし |
| `gdb ./demo` | 実行ファイルを読み込む |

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

## ブレークポイント

### 関数内で停止

<!-- quick: break twice -->

| コマンド | 操作 |
| --- | --- |
| `break twice` | 関数の入口 |
| `run` | プログラム実行 |
| `break main.c:8` | ファイルと行 |
| `break twice if x == 3` | 条件付き停止 |

### 番号で管理

<!-- quick: info breakpoints -->

| コマンド | 操作 |
| --- | --- |
| `info breakpoints` | 番号一覧 |
| `disable 1` | 1 番を無効化 |
| `enable 1` | 1 番を有効化 |
| `delete 1` | 1 番を削除 |

:::quiz gdb-break
ブレークポイントの番号を一覧するには？

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## ステップ実行

### 実行制御

<!-- quick: next -->

| コマンド | 操作 |
| --- | --- |
| `next` | ステップオーバー (n) |
| `step` | ステップイン (s) |
| `finish` | 関数を抜けるまで実行 |
| `continue` | 再開 (c) |

:::quiz gdb-step
8 行目からブレークポイントなしで twice に入るには？

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` はデバッグ情報がある関数に入ります。
:::

## 変数とウォッチポイント

### twice を調べる

<!-- quick: print x -->

| コマンド | 操作 |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | 引数 |
| `info locals` | ローカル変数 |

### 変更を追跡

<!-- quick: watch result -->

twice 内で result への代入前に設定します。停止時の強調行は通常、次に実行する行です。

| コマンド | 操作 |
| --- | --- |
| `watch result` | 値の変化で停止 |
| `display x` | スコープ内の停止時に表示 |
| `info display` | 表示番号 |

## スタックフレーム

### バックトレース

<!-- quick: bt -->

| コマンド | 操作 |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | ソース行 |
| `quit` | GDB を終了 |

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
3 行目の実行後に `print result` が示す値は？

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## 関連リンク

[GDB リファレンス](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [C 言語チートシート](./c-programming.md)
- [C++ チートシート](./cpp.md)
- [Rust チートシート](./rust.md)
- [Neovim チートシート](./neovim.md)
