---
reference: syntax
title: "Rust Spickzettel – Syntax, Ownership und Cargo | LabEx"
description: "Rust-Syntax für Ownership, Ausleihen, Slices, Muster und Fehler nachschlagen. Ein Result-Beispiel mit Cargo testen."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Rust Spickzettel

> [LabEx-Übung · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Rust-Syntax für Ownership, Ausleihen, Slices, Muster und Fehler nachschlagen. Ein Result-Beispiel mit Cargo testen.

## Cargo-Befehle

### Projektablauf

<!-- quick: cargo check -->

| Aktion | Syntax |
| --- | --- |
| Binärprojekt anlegen | `cargo new demo` |
| Ins Projekt wechseln | `cd demo` |
| Prüfen ohne fertiges Programm | `cargo check` |
| Bauen und ausführen | `cargo run` |
| Tests ausführen | `cargo test` |
| Release-Build | `cargo build --release` |

## Rust-Syntax

### Bindungen und Typen

<!-- quick: let mut n = 3; -->

| Aktion | Syntax |
| --- | --- |
| Unveränderlich | `let n: i32 = 3;` |
| Veränderlich | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Ausdrücke

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Aktion | Syntax |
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

## Ownership und Ausleihen

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Pro Zeile gilt neu `let mut s = String::from("abc");`. Nach dem Move ist die alte Bindung ungültig.

| Aktion | Syntax |
| --- | --- |
| Verschieben | `let t = s;` |
| Eigenständige Kopie | `let t = s.clone();` |
| Geteilte Referenz | `let t = &s;` |
| Exklusive Referenz | `let t = &mut s;` |

### Slices

<!-- quick: &"abc"[..2] -->

Byte-Indizes müssen auf UTF-8-Zeichengrenzen liegen.

| Aktion | Syntax |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
Was verschiebt den String s?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` implementiert `Copy` nicht.
:::

## Vektoren und Muster

### Vec und Option

<!-- quick: v.get(0) -->

| Aktion | Syntax |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Fehlerbehandlung

### Result und ?

<!-- quick: "42".parse::<u16>() -->

In `src/main.rs` holt `?` den Wert oder gibt vorzeitig einen kompatiblen Fehler zurück.

| Aktion | Syntax |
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

## Weiterführende Links

[Rust Referenz](https://doc.rust-lang.org/book/)

- [C++ Spickzettel](./cpp.md)
- [GDB Spickzettel](./gdb.md)
- [Big-O-Notation Spickzettel](./big-o-notation.md)
