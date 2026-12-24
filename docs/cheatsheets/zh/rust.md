---
reference: syntax
title: "Rust 速查表：语法、所有权与 Cargo | LabEx"
description: "速查 Rust 所有权、借用、切片、模式匹配与错误处理语法，运行完整的 Result 示例并用 Cargo 检查。"
pdfUrl: '/cheatsheets/pdf/rust-cheatsheet.pdf'
---

# Rust 速查表

> [LabEx 实验 · Rust](https://labex.io/tutorials/rust-ownership-scope-and-moves-726495)
>
> 速查 Rust 所有权、借用、切片、模式匹配与错误处理语法，运行完整的 Result 示例并用 Cargo 检查。

## Cargo 命令

### 项目流程

<!-- quick: cargo check -->

| 操作 | 语法 |
| --- | --- |
| 新建可执行项目 | `cargo new demo` |
| 进入项目 | `cd demo` |
| 检查但不生成最终二进制 | `cargo check` |
| 编译运行 | `cargo run` |
| 运行测试 | `cargo test` |
| 发布构建 | `cargo build --release` |

## Rust 语法

### 绑定与类型

<!-- quick: let mut n = 3; -->

| 操作 | 语法 |
| --- | --- |
| 不可变 | `let n: i32 = 3;` |
| 可变 | `let mut n = 3;` |
| (i32, bool) | `let pair = (3, true);` |
| [u8; 4] | `let a = [0_u8; 4];` |
| &str | `let text = "abc";` |
| String | `let s = String::from("abc");` |

### 表达式

<!-- quick: fn double(n: i32) -> i32 { n * 2 } -->

| 操作 | 语法 |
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

## 所有权与借用

### Move vs Clone

<!-- quick: let t = s.clone(); -->

每行都从新的 `let mut s = String::from("abc");` 开始。移动后原绑定不可再用。

| 操作 | 语法 |
| --- | --- |
| 移动 | `let t = s;` |
| 独立副本 | `let t = s.clone();` |
| 共享借用 | `let t = &s;` |
| 独占借用 | `let t = &mut s;` |

### 切片

<!-- quick: &"abc"[..2] -->

字符串切片按字节索引，两端必须是 UTF-8 字符边界。

| 操作 | 语法 |
| --- | --- |
| "ab" | `&"abc"[..2]` |
| "bc" | `&"abc"[1..]` |
| 2 | `"é".len()` |
| 1 | `"é".chars().count()` |

:::quiz rust-move
哪个操作移动 String 类型的 s？

- [ ] `let t = &s;`
- [x] `let t = s;`
- [ ] `let t = s.clone();`
- [ ] `let t = s.as_str();`

`String` 没有实现 `Copy`。
:::

## 向量与模式

### Vec 与 Option

<!-- quick: v.get(0) -->

| 操作 | 语法 |
| --- | --- |
| Vec<i32> | `let v = vec![2, 4];` |
| Some(&2) | `v.get(0)` |
| None | `v.get(2)` |
| 6 | `v.iter().sum::<i32>()` |
| 2 | `v.first().copied().unwrap_or(0)` |
| 0 | `match v.get(2) { Some(x) => *x, None => 0 }` |

## 错误处理

### Result 与 ?

<!-- quick: "42".parse::<u16>() -->

在 `src/main.rs` 中，`?` 取出成功值，出错则提前返回兼容的错误。

| 操作 | 语法 |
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

## 相关链接

[Rust 参考资料](https://doc.rust-lang.org/book/)

- [C++ 速查表](./cpp.md)
- [GDB 速查表](./gdb.md)
- [大 O 表示法速查表](./big-o-notation.md)
