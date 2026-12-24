---
reference: syntax
title: "빅오 표기법 치트 시트 · 시간과 공간 복잡도 | LabEx"
description: "반복문, 배열, 해시 테이블, 검색, 정렬의 시간과 공간 복잡도를 비교하고 최악의 경우와 n이 두 배가 될 때의 변화를 살펴보세요."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# 빅오 표기법 치트 시트

> [LabEx 도전 · 이진 탐색](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> 반복문, 배열, 해시 테이블, 검색, 정렬의 시간과 공간 복잡도를 비교하고 최악의 경우와 n이 두 배가 될 때의 변화를 살펴보세요.

## 증가율

### O, Omega, Theta

<!-- quick: O(g(n)) -->

빅오는 점근적 상한입니다. 어떤 경우인지 따로 명시합니다. 입력 크기 n에서 비용이 일정한 연산을 셉니다.

| 작업 | 결과 |
| --- | --- |
| 상한 | `O(g(n))` |
| 하한 | `Omega(g(n))` |
| 긴밀한 경계 | `Theta(g(n))` |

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

## 반복문 복잡도

### Python · n, m > 0

| 작업 | 결과 |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| 중첩 반복문 n회씩 | `O(n^2)` |
| 중첩 반복문 n회와 m회 | `O(n * m)` |
| 순차 반복문 n회 후 m회 | `O(n + m)` |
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

### 상한 단순화

| 작업 | 결과 |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
n개 항목을 연속 두 번 순회할 때 가장 긴밀한 상한은?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## 자료 구조

### 동적 배열

<!-- quick: O(1) -->

| 작업 | 결과 |
| --- | --- |
| 인덱스로 읽기 | `O(1)` |
| 끝에 추가, 분할 상환 (두 배 확장) | `O(1)` |
| 재할당 후 추가 | `O(n)` |
| 맨 앞에 삽입 | `O(n)` |

### 조회

| 작업 | 결과 |
| --- | --- |
| 해시 테이블, 기댓값(1) | `O(1)` |
| 체이닝, 모든 키 충돌 | `O(n)` |
| 연결 리스트, 최악 | `O(n)` |
| AVL 트리, 최악 | `O(log n)` |

(1) 균일 해싱, 제한된 부하율, 상수 시간 키 연산을 가정합니다.

## 검색과 정렬

### 최악 시간 / 보조 공간

<!-- quick: O(log n) / O(1) -->

보조 공간에는 호출 스택이 포함됩니다. 비교와 인덱스 접근은 상수 시간으로 가정합니다.

| 작업 | 결과 |
| --- | --- |
| 선형 검색 | `O(n) / O(1)` |
| 정렬된 배열, 반복 이진 검색 | `O(log n) / O(1)` |
| 삽입 정렬 | `O(n^2) / O(1)` |
| 배열 병합 정렬 | `O(n log n) / O(n)` |
| 반복 힙 정렬 | `O(n log n) / O(1)` |
| 재귀 퀵 정렬, 편향 분할 | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
상수 시간마다 n을 1까지 반으로 줄일 때 가장 긴밀한 상한은?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## 관련 링크

[Big O Notation 참조](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Python 치트 시트](./python.md)
- [Java 치트 시트](./java.md)
- [Rust 치트 시트](./rust.md)
