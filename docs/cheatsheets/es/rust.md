---
reference: syntax
title: "Guía rápida de Rust: Sintaxis, propiedad y Cargo | LabEx"
description: "Consulta sintaxis de Rust, propiedad, préstamos, segmentos, patrones y errores. Prueba un ejemplo de Result con Cargo."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Guía rápida de Rust

> [Laboratorio LabEx · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Consulta sintaxis de Rust, propiedad, préstamos, segmentos, patrones y errores. Prueba un ejemplo de Result con Cargo.

## Comandos Cargo

### Flujo de proyecto

<!-- quick: cargo check -->

| Acción | Sintaxis |
| --- | --- |
| Crear proyecto binario | `cargo new demo` |
| Entrar al proyecto | `cd demo` |
| Comprobar sin binario final | `cargo check` |
| Compilar y ejecutar | `cargo run` |
| Ejecutar pruebas | `cargo test` |
| Versión de lanzamiento | `cargo build --release` |

## Sintaxis Rust

### Variables y tipos

<!-- quick: let mut n = 3; -->

| Acción | Sintaxis |
| --- | --- |
| Inmutable | `let n: i32 = 3;` |
| Mutable | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Expresiones

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Acción | Sintaxis |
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

## Propiedad y préstamos

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Cada fila parte de `let mut s = String::from("abc");`. Tras mover, el nombre anterior queda inutilizable.

| Acción | Sintaxis |
| --- | --- |
| Mover | `let t = s;` |
| Copia independiente | `let t = s.clone();` |
| Préstamo compartido | `let t = &s;` |
| Préstamo exclusivo | `let t = &mut s;` |

### Segmentos

<!-- quick: &"abc"[..2] -->

Los índices son bytes en límites de caracteres UTF-8.

| Acción | Sintaxis |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
¿Cuál mueve un String llamado s?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` no implementa `Copy`.
:::

## Vectores y patrones

### Vec y Option

<!-- quick: v.get(0) -->

| Acción | Sintaxis |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Gestión de errores

### Result y ?

<!-- quick: "42".parse::<u16>() -->

En `src/main.rs`, `?` extrae el valor o devuelve antes un error compatible.

| Acción | Sintaxis |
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

## Enlaces relacionados

[Rust referencia](https://doc.rust-lang.org/book/)

- [Hoja de Trucos de C++](./cpp.md)
- [Guía rápida de GDB](./gdb.md)
- [Guía rápida de notación Big O](./big-o-notation.md)
