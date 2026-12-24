---
reference: syntax
title: "Big O Notation Cheat Sheet: Time & Space Complexity | LabEx"
description: "Compare Big O time and space complexity for loops, arrays, hash tables, searching and sorting. Check worst-case bounds and see how work grows as n doubles."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# Big O Notation Cheat Sheet

> [LabEx challenge · Binary search](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> Compare Big O time and space complexity for loops, arrays, hash tables, searching and sorting. Check worst-case bounds and see how work grows as n doubles.

## Big O growth rates

### O, Omega, Theta

<!-- quick: O(g(n)) -->

Big O is an asymptotic upper bound. State the case separately. Let n be the input size and count constant-cost operations.

| Task | Result |
| --- | --- |
| Upper bound | `O(g(n))` |
| Lower bound | `Omega(g(n))` |
| Tight bound | `Theta(g(n))` |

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

## Loop complexity

### Python · n, m > 0

| Task | Result |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| Nested loops, n by n | `O(n^2)` |
| Nested loops, n by m | `O(n * m)` |
| Consecutive loops, n then m | `O(n + m)` |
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

### Simplify bounds

| Task | Result |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
Tightest bound for two consecutive scans of n items?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## Data structures

### Dynamic array

<!-- quick: O(1) -->

| Task | Result |
| --- | --- |
| Read by index | `O(1)` |
| Append, amortized (doubling) | `O(1)` |
| Append with reallocation | `O(n)` |
| Insert at front | `O(n)` |

### Lookup

| Task | Result |
| --- | --- |
| Hash table, expected(1) | `O(1)` |
| Chained hash, all keys collide | `O(n)` |
| Linked list, worst | `O(n)` |
| AVL tree, worst | `O(log n)` |

(1) Uniform hashing, bounded load factor and constant-time key operations.

## Search and sort

### Worst time / extra space

<!-- quick: O(log n) / O(1) -->

Count auxiliary storage including the call stack. Assume constant-time comparisons and array access.

| Task | Result |
| --- | --- |
| Linear search | `O(n) / O(1)` |
| Iterative binary search, sorted array | `O(log n) / O(1)` |
| Insertion sort | `O(n^2) / O(1)` |
| Array merge sort | `O(n log n) / O(n)` |
| Iterative heapsort | `O(n log n) / O(1)` |
| Recursive quicksort, skewed splits | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
Tightest time bound if each constant-time step halves n until 1?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## Relevant Links

[Big O Notation reference](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Python Cheat Sheet](./python.md)
- [Java Cheat Sheet](./java.md)
- [Rust Cheat Sheet](./rust.md)
