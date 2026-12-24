---
reference: syntax
title: "Rust チートシート：構文・所有権・Cargo | LabEx"
description: "Rust の所有権、借用、スライス、パターンマッチ、エラー処理を確認し、Result の例を Cargo で実行します。"
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Rust チートシート

> [LabEx 演習 · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> Rust の所有権、借用、スライス、パターンマッチ、エラー処理を確認し、Result の例を Cargo で実行します。

## Cargo コマンド

### プロジェクトの流れ

<!-- quick: cargo check -->

| 操作 | 構文 |
| --- | --- |
| 実行プロジェクト作成 | `cargo new demo` |
| プロジェクトへ移動 | `cd demo` |
| 最終バイナリなしで検査 | `cargo check` |
| ビルドと実行 | `cargo run` |
| テスト実行 | `cargo test` |
| リリースビルド | `cargo build --release` |

## Rust 構文

### 束縛と型

<!-- quick: let mut n = 3; -->

| 操作 | 構文 |
| --- | --- |
| 不変 | `let n: i32 = 3;` |
| 可変 | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### 式

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| 操作 | 構文 |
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

## 所有権と借用

### Move vs Clone

<!-- quick: let t = s.clone(); -->

各行は `let mut s = String::from("abc");` から始まります。ムーブ後は元の変数を使えません。

| 操作 | 構文 |
| --- | --- |
| ムーブ | `let t = s;` |
| 独立した複製 | `let t = s.clone();` |
| 共有借用 | `let t = &s;` |
| 排他借用 | `let t = &mut s;` |

### スライス

<!-- quick: &"abc"[..2] -->

バイト位置は UTF-8 の文字境界に合わせます。

| 操作 | 構文 |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
String 型の s をムーブするのは？

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` は `Copy` を実装しません。
:::

## ベクタとパターン

### Vec と Option

<!-- quick: v.get(0) -->

| 操作 | 構文 |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## エラー処理

### Result と ?

<!-- quick: "42".parse::<u16>() -->

`src/main.rs` の `?` は成功値を取り出し、失敗時は互換性のあるエラーを返して終了します。

| 操作 | 構文 |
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

## 関連リンク

[Rust リファレンス](https://doc.rust-lang.org/book/)

- [C++ チートシート](./cpp.md)
- [GDB チートシート](./gdb.md)
- [オーダー記法チートシート](./big-o-notation.md)
