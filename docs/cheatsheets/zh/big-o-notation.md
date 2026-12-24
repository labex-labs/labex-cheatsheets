---
reference: syntax
title: "大 O 表示法速查表：时间与空间复杂度 | LabEx"
description: "比较循环、数组、哈希表、查找和排序的时间与空间复杂度，查看最坏情况及输入翻倍后的增长趋势。"
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# 大 O 表示法速查表

> [LabEx 挑战 · 二分查找](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> 比较循环、数组、哈希表、查找和排序的时间与空间复杂度，查看最坏情况及输入翻倍后的增长趋势。

## 大 O 增长率

### O, Omega, Theta

<!-- quick: O(g(n)) -->

大 O 表示渐近上界。需要另行说明最好、平均或最坏情况。n 为输入规模，按常数成本操作计数。

| 操作 | 结果 |
| --- | --- |
| 上界 | `O(g(n))` |
| 下界 | `Omega(g(n))` |
| 紧确界 | `Theta(g(n))` |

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

## 循环复杂度

### Python · n, m > 0

| 操作 | 结果 |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| 嵌套循环，n 乘 n 次 | `O(n^2)` |
| 嵌套循环，n 乘 m 次 | `O(n * m)` |
| 顺序循环，先 n 次再 m 次 | `O(n + m)` |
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

### 化简上界

| 操作 | 结果 |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
依次扫描 n 项两遍，最紧的上界是？

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## 数据结构

### 动态数组

<!-- quick: O(1) -->

| 操作 | 结果 |
| --- | --- |
| 按下标读取 | `O(1)` |
| 尾部追加，均摊（倍增扩容） | `O(1)` |
| 重新分配并复制后追加 | `O(n)` |
| 头部插入 | `O(n)` |

### 查找

| 操作 | 结果 |
| --- | --- |
| 哈希表，期望(1) | `O(1)` |
| 链式哈希，所有键冲突 | `O(n)` |
| 链表，最坏 | `O(n)` |
| AVL 树，最坏 | `O(log n)` |

(1) 假定均匀散列、负载因子有界、键操作耗时恒定。

## 查找和排序

### 最坏时间 / 辅助空间

<!-- quick: O(log n) / O(1) -->

辅助空间包含调用栈。假设比较和数组访问均为常数时间。

| 操作 | 结果 |
| --- | --- |
| 线性查找 | `O(n) / O(1)` |
| 有序数组迭代二分查找 | `O(log n) / O(1)` |
| 插入排序 | `O(n^2) / O(1)` |
| 数组归并排序 | `O(n log n) / O(n)` |
| 迭代堆排序 | `O(n log n) / O(1)` |
| 递归快排，极端不均衡 | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
每步耗时恒定，n 每次减半直到 1，最紧的时间上界是？

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## 相关链接

[Big O Notation 参考资料](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Python 速查表](./python.md)
- [Java 速查表](./java.md)
- [Rust 速查表](./rust.md)
