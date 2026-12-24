---
reference: syntax
title: "Rust Cheat Sheet: Syntax, Ownership & Cargo | LabEx"
description: "Look up Rust syntax for ownership, borrowing, slices, pattern matching and error handling. Try a complete Result example and run Cargo checks."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Rust Cheat Sheet

> [LabEx lab · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Look up Rust syntax for ownership, borrowing, slices, pattern matching and error handling. Try a complete Result example and run Cargo checks.

## Cargo commands

### Project workflow

<!-- quick: cargo check -->

| Task | Syntax |
| --- | --- |
| Create binary project | `cargo new demo` |
| Enter project | `cd demo` |
| Check without final binary | `cargo check` |
| Build and run | `cargo run` |
| Run tests | `cargo test` |
| Release build | `cargo build --release` |

## Rust syntax

### Bindings and types

<!-- quick: let mut n = 3; -->

| Task | Syntax |
| --- | --- |
| Immutable | `let n: i32 = 3;` |
| Mutable | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Expressions

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Task | Syntax |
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

## Ownership and borrowing

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Each row starts with a fresh `let mut s = String::from("abc");`. A move makes the old binding unavailable.

| Task | Syntax |
| --- | --- |
| Move | `let t = s;` |
| Independent copy | `let t = s.clone();` |
| Shared borrow | `let t = &s;` |
| Exclusive borrow | `let t = &mut s;` |

### Slices

<!-- quick: &"abc"[..2] -->

String ranges use byte offsets at UTF-8 character boundaries.

| Task | Syntax |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
Which moves a String named s?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` does not implement `Copy`.
:::

## Vectors and patterns

### Vec and Option

<!-- quick: v.get(0) -->

| Task | Syntax |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Error handling

### Result and ?

<!-- quick: "42".parse::<u16>() -->

In `src/main.rs`, `?` extracts the success value or returns early with a compatible error.

| Task | Syntax |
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

## Relevant Links

[Rust reference](https://doc.rust-lang.org/book/)

- [C++ Cheat Sheet](./cpp.md)
- [GDB Cheat Sheet](./gdb.md)
- [Big O Notation Cheat Sheet](./big-o-notation.md)
