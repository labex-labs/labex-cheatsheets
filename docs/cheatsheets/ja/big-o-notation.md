---
reference: syntax
title: "オーダー記法チートシート：時間・空間計算量 | LabEx"
description: "ループ、配列、ハッシュ表、探索、ソートの時間・空間計算量を比較し、最悪時や入力倍増時の変化を調べます。"
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# オーダー記法チートシート

> [LabEx チャレンジ · 二分探索](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> ループ、配列、ハッシュ表、探索、ソートの時間・空間計算量を比較し、最悪時や入力倍増時の変化を調べます。

## 増加率

### O, Omega, Theta

<!-- quick: O(g(n)) -->

大 O は漸近的な上界です。対象のケースは別に指定します。入力サイズ n に対して定数時間の操作を数えます。

| 操作 | 結果 |
| --- | --- |
| 上界 | `O(g(n))` |
| 下界 | `Omega(g(n))` |
| 上下界が一致 | `Theta(g(n))` |

### f(n) -> f(2n)

| f(n) | n = 8 | n = 16 |
| --- | --- | --- |
| 1 | 1 | 1 |
| log2 n | 3 | 4 |
| n | 8 | 16 |
| n log2 n | 24 | 64 |
| n^2 | 64 | 256 |
| 2^n | 256 | 65536 |
| n! | 40320 | 20922789888000 |

:::quiz big-o-notation-growth
`(2n)^2 / n^2` = ? (n > 0)

- [ ] `2`
- [x] `4`
- [ ] `8`
- [ ] `16`

`(2n)^2 = 4n^2`.
:::

## ループの計算量

### Python · n, m > 0

| 操作 | 結果 |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| 二重ループ、n 回ずつ | `O(n^2)` |
| 二重ループ、n 回と m 回 | `O(n * m)` |
| 順に n 回と m 回 | `O(n + m)` |
| n, n // 2, n // 4, ... | `O(log n)` |

```python
# O(n + m)
for i in range(n):
    pass
for j in range(m):
    pass

# O(n * m)
for i in range(n):
    for j in range(m):
        pass
```

### 上界の簡約

| 操作 | 結果 |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
n 要素を続けて 2 回走査するとき最も厳しい上界は？

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## データ構造

### 動的配列

<!-- quick: O(1) -->

| 操作 | 結果 |
| --- | --- |
| 添字で参照 | `O(1)` |
| 末尾追加、償却（倍増時） | `O(1)` |
| 再確保を伴う追加 | `O(n)` |
| 先頭挿入 | `O(n)` |

### 探索

| 操作 | 結果 |
| --- | --- |
| ハッシュ表、期待値(1) | `O(1)` |
| チェイン法で全キー衝突 | `O(n)` |
| 連結リスト、最悪 | `O(n)` |
| AVL 木、最悪 | `O(log n)` |

(1) 一様なハッシュ、有界な負荷率、定数時間のキー操作を仮定。

## 探索とソート

### 最悪時間 / 補助空間

<!-- quick: O(log n) / O(1) -->

補助空間には呼び出しスタックを含めます。比較と添字アクセスは定数時間とします。

| 操作 | 結果 |
| --- | --- |
| 線形探索 | `O(n) / O(1)` |
| 整列済み配列で反復二分探索 | `O(log n) / O(1)` |
| 挿入ソート | `O(n^2) / O(1)` |
| 配列マージソート | `O(n log n) / O(n)` |
| 反復ヒープソート | `O(n log n) / O(1)` |
| 偏った分割の再帰クイックソート | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
定数時間で n を 1 まで半減するとき最も厳しい時間上界は？

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## 関連リンク

[Big O Notation リファレンス](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Python チートシート](./python.md)
- [Java チートシート](./java.md)
- [Rust チートシート](./rust.md)
