---
reference: syntax
title: "Шпаргалка по Rust: Синтаксис, владение и Cargo | LabEx"
description: "Синтаксис Rust для владения, заимствования, срезов, сопоставления и ошибок. Запустите пример Result через Cargo."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Шпаргалка по Rust

> [Практика LabEx · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Синтаксис Rust для владения, заимствования, срезов, сопоставления и ошибок. Запустите пример Result через Cargo.

## Команды Cargo

### Работа с проектом

<!-- quick: cargo check -->

| Действие | Синтаксис |
| --- | --- |
| Создать проект программы | `cargo new demo` |
| Войти в каталог | `cd demo` |
| Проверить без итогового файла | `cargo check` |
| Собрать и запустить | `cargo run` |
| Запустить тесты | `cargo test` |
| Релизная сборка | `cargo build --release` |

## Синтаксис Rust

### Привязки и типы

<!-- quick: let mut n = 3; -->

| Действие | Синтаксис |
| --- | --- |
| Неизменяемая | `let n: i32 = 3;` |
| Изменяемая | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Выражения

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Действие | Синтаксис |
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

## Владение и заимствование

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Каждая строка начинается с `let mut s = String::from("abc");`. После перемещения старая привязка недоступна.

| Действие | Синтаксис |
| --- | --- |
| Перемещение | `let t = s;` |
| Отдельная копия | `let t = s.clone();` |
| Общая ссылка | `let t = &s;` |
| Исключительная ссылка | `let t = &mut s;` |

### Срезы

<!-- quick: &"abc"[..2] -->

Байтовые индексы должны лежать на границах символов UTF-8.

| Действие | Синтаксис |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
Что перемещает String с именем s?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` не реализует `Copy`.
:::

## Векторы и шаблоны

### Vec и Option

<!-- quick: v.get(0) -->

| Действие | Синтаксис |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Обработка ошибок

### Result и ?

<!-- quick: "42".parse::<u16>() -->

В `src/main.rs` оператор `?` извлекает значение или досрочно возвращает совместимую ошибку.

| Действие | Синтаксис |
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

## Полезные ссылки

[Rust справочник](https://doc.rust-lang.org/book/)

- [Шпаргалка по C++](./cpp.md)
- [Шпаргалка по GDB](./gdb.md)
- [Шпаргалка по нотации «О большое»](./big-o-notation.md)
