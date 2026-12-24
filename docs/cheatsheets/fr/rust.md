---
reference: syntax
title: "Aide-mémoire Rust : Syntaxe, propriété et Cargo | LabEx"
description: "Retrouvez la syntaxe Rust pour la propriété, les emprunts, les tranches, les motifs et les erreurs. Testez Result avec Cargo."
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Aide-mémoire Rust

> [TP LabEx · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Retrouvez la syntaxe Rust pour la propriété, les emprunts, les tranches, les motifs et les erreurs. Testez Result avec Cargo.

## Commandes Cargo

### Étapes du projet

<!-- quick: cargo check -->

| Action | Syntaxe |
| --- | --- |
| Créer un projet binaire | `cargo new demo` |
| Entrer dans le projet | `cd demo` |
| Vérifier sans binaire final | `cargo check` |
| Compiler et exécuter | `cargo run` |
| Lancer les tests | `cargo test` |
| Compilation finale | `cargo build --release` |

## Syntaxe Rust

### Variables et types

<!-- quick: let mut n = 3; -->

| Action | Syntaxe |
| --- | --- |
| Immuable | `let n: i32 = 3;` |
| Mutable | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### Expressions

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| Action | Syntaxe |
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

## Propriété et emprunt

### Move vs Clone

<!-- quick: let t = s.clone(); -->

Chaque ligne part de `let mut s = String::from("abc");`. Après déplacement, l’ancien nom est inutilisable.

| Action | Syntaxe |
| --- | --- |
| Déplacement | `let t = s;` |
| Copie indépendante | `let t = s.clone();` |
| Emprunt partagé | `let t = &s;` |
| Emprunt exclusif | `let t = &mut s;` |

### Tranches

<!-- quick: &"abc"[..2] -->

Les indices en octets doivent respecter les limites des caractères UTF-8.

| Action | Syntaxe |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
Quelle ligne déplace le String s ?

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` n’implémente pas `Copy`.
:::

## Vecteurs et motifs

### Vec et Option

<!-- quick: v.get(0) -->

| Action | Syntaxe |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## Gestion des erreurs

### Result et ?

<!-- quick: "42".parse::<u16>() -->

Dans `src/main.rs`, `?` extrait la valeur ou renvoie aussitôt une erreur compatible.

| Action | Syntaxe |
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

## Liens utiles

[Rust référence](https://doc.rust-lang.org/book/)

- [Feuille de triche C++](./cpp.md)
- [Aide-mémoire GDB](./gdb.md)
- [Aide-mémoire de la notation Big O](./big-o-notation.md)
