---
reference: syntax
title: "Rust 치트 시트 · 문법, 소유권, Cargo | LabEx"
description: "Rust 소유권, 대여, 슬라이스, 패턴 매칭, 오류 처리 문법과 Cargo로 실행하는 Result 예제를 확인하세요."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Rust 치트 시트

> [LabEx 실습 · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Rust 소유권, 대여, 슬라이스, 패턴 매칭, 오류 처리 문법과 Cargo로 실행하는 Result 예제를 확인하세요.

## Cargo 명령어

### 프로젝트 작업

<!-- quick: cargo check -->

| 작업 | 구문 |
| --- | --- |
| 실행 프로젝트 생성 | `cargo new demo` |
| 프로젝트로 이동 | `cd demo` |
| 최종 바이너리 없이 검사 | `cargo check` |
| 빌드 후 실행 | `cargo run` |
| 테스트 실행 | `cargo test` |
| 릴리스 빌드 | `cargo build --release` |

## Rust 문법

### 바인딩과 타입

<!-- quick: let mut n = 3; -->

| 작업 | 구문 |
| --- | --- |
| 불변 | `let n: i32 = 3;` |
| 가변 | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### 표현식

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| 작업 | 구문 |
| --- | --- |
| double(3) = 6 | `fn double(n: i32) -> i32 { n * 2 }` |
| n = 3 -> 1 | `let sign = if n < 0 { -1 } else { 1 };` |
| 012 | `for i in 0..3 { print!("{i}"); }` |
| 0123 | `for i in 0..=3 { print!("{i}"); }` |

:::quiz rust-range
`for i in 0..3 { print!("{i}"); }` -> ?

- [ ] `0123`
- [ ] `123`
- [x] `012`
- [ ] `01`

`0..3` = `0, 1, 2`. `0..=3` = `0, 1, 2, 3`.
:::

## 소유권과 대여

### Move vs Clone

<!-- quick: let t = s.clone(); -->

각 행은 `let mut s = String::from("abc");`에서 시작합니다. 이동 후 기존 바인딩은 사용할 수 없습니다.

| 작업 | 구문 |
| --- | --- |
| 이동 | `let t = s;` |
| 독립 복사본 | `let t = s.clone();` |
| 공유 대여 | `let t = &s;` |
| 독점 대여 | `let t = &mut s;` |

### 슬라이스

<!-- quick: &"abc"[..2] -->

바이트 위치는 UTF-8 문자 경계에 맞춰야 합니다.

| 작업 | 구문 |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
String 변수 s를 이동하는 코드는?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String`은 `Copy`를 구현하지 않습니다.
:::

## 벡터와 패턴

### Vec와 Option

<!-- quick: v.get(0) -->

| 작업 | 구문 |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## 오류 처리

### Result와 ?

<!-- quick: "42".parse::<u16>() -->

`src/main.rs`에서 `?`는 성공 값을 꺼내거나 호환되는 오류를 즉시 반환합니다.

| 작업 | 구문 |
| --- | --- |
| Ok(42) | `"42".parse::<u16>()` |
| true | `"x".parse::<u16>().is_err()` |
| Some(42) | `"42".parse::<u16>().ok()` |

```rust
fn main() -> Result<(), std::num::ParseIntError> {
    let port = "8080".parse::<u16>()?;
    println!("{port}");
    Ok(())
}
```

:::quiz rust-vec
`vec![2, 4].get(1)` = ?

- [ ] `0`
- [ ] `Some(4)`
- [ ] `None`
- [x] `Some(&4)`

`v.get(1)` -> `Option<&i32>` -> `Some(&4)`.
:::

## 관련 링크

[Rust 참조](https://doc.rust-lang.org/book/)

- [C++ 치트 시트](./cpp.md)
- [GDB 치트 시트](./gdb.md)
- [빅오 표기법 치트 시트](./big-o-notation.md)
