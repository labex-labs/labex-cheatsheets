---
reference: syntax
title: "Guia rápido de Rust: Sintaxe, posse e Cargo | LabEx"
description: "Consulte a sintaxe Rust para posse, empréstimos, fatias, padrões e erros. Teste um exemplo de Result com Cargo."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Guia rápido de Rust

> [Laboratório LabEx · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Consulte a sintaxe Rust para posse, empréstimos, fatias, padrões e erros. Teste um exemplo de Result com Cargo.

## Comandos Cargo

### Fluxo do projeto

<!-- quick: cargo check -->

| Ação | Sintaxe |
| --- | --- |
| Criar projeto binário | `cargo new demo` |
| Entrar no projeto | `cd demo` |
| Verificar sem binário final | `cargo check` |
| Compilar e executar | `cargo run` |
| Executar testes | `cargo test` |
| Build de lançamento | `cargo build --release` |

## Sintaxe Rust

### Variáveis e tipos

<!-- quick: let mut n = 3; -->

| Ação | Sintaxe |
| --- | --- |
| Imutável | `let n: i32 = 3;` |
| Mutável | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Expressões

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Ação | Sintaxe |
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

## Posse e empréstimo

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Cada linha começa com `let mut s = String::from("abc");`. Após mover, o nome anterior fica indisponível.

| Ação | Sintaxe |
| --- | --- |
| Mover | `let t = s;` |
| Cópia independente | `let t = s.clone();` |
| Empréstimo compartilhado | `let t = &s;` |
| Empréstimo exclusivo | `let t = &mut s;` |

### Fatias

<!-- quick: &"abc"[..2] -->

Os índices em bytes devem respeitar limites de caracteres UTF-8.

| Ação | Sintaxe |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
Qual move a String s?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` não implementa `Copy`.
:::

## Vetores e padrões

### Vec e Option

<!-- quick: v.get(0) -->

| Ação | Sintaxe |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Tratamento de erros

### Result e ?

<!-- quick: "42".parse::<u16>() -->

Em `src/main.rs`, `?` extrai o valor ou retorna antecipadamente um erro compatível.

| Ação | Sintaxe |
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

## Links relacionados

[Rust referência](https://doc.rust-lang.org/book/)

- [Folha de Dicas de C++](./cpp.md)
- [Guia rápido de GDB](./gdb.md)
- [Guia rápido de notação Big O](./big-o-notation.md)
