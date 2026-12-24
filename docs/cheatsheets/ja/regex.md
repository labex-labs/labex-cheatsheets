---
reference: syntax
title: "正規表現チートシート：Regex の構文と例 | LabEx"
description: "正規表現と一致結果を比較し、文字クラス、アンカー、量指定子、グループを JavaScript、Python、Java で使います。"
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# 正規表現チートシート

> [LabEx 演習 · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> 正規表現と一致結果を比較し、文字クラス、アンカー、量指定子、グループを JavaScript、Python、Java で使います。

## 文字クラス

### 最初の一致

<!-- quick: [0-9]+ -->

入力 -> 最初の一致。N/A は一致なし。既定の設定で区切り記号は省略します。

| 操作 | パターン |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### 記号そのもの

<!-- quick: \. -->

| 操作 | パターン |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## アンカーと境界

### 先頭・末尾・単語境界

<!-- quick: \bcat\b -->

単一行で `^` と `$` は両端を表します。末尾の改行の扱いは処理系で異なります。完全一致には Python の `fullmatch` や Java の `matches` を使います。

| 操作 | パターン |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
改行のない入力で ASCII 数字 2 桁だけを受け付けるのは？

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

両端を固定し、回数を 2 に指定します。
:::

## 量指定子

### 繰り返し回数

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| 操作 | パターン |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### 最長一致と最短一致

<!-- quick: <.*?> -->

| 操作 | パターン |
| --- | --- |
| <a><b> -> <a><b> | `<.*>` |
| <a><b> -> <a> | `<.*?>` |
| <a><b> -> <a> | `<[^>]*>` |

:::quiz regex-lazy
`<.*?>` + `<a><b>` = ?

- [ ] `<a><b>`
- [x] `<a>`
- [ ] `<b>`
- [ ] `a`

`.*?` は最初に一致できる閉じ山括弧で止まります。
:::

## グループと選択

### キャプチャと再利用

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` はキャプチャ、`(?:…)` は非キャプチャ、`\1` は最初のキャプチャへの後方参照です。

| 操作 | パターン |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` で `dev-42` のグループ 2 は？

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

ハイフンはどちらのグループにも含まれません。
:::

## JavaScript, Python & Java

### すべての数を検索

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` と `\w` は Unicode 設定に依存します。ASCII 数字は `[0-9]`、Java 文字列のバックスラッシュは 2 個です。

| 操作 | パターン |
| --- | --- |
| JavaScript | `"a2b14".match(/[0-9]+/g)` |
| Python (import re) | `re.findall(r"[0-9]+", "a2b14")` |
| Java (java.util.regex) | `Pattern.compile("[0-9]+").matcher("a2b14")` |

```java
var m = java.util.regex.Pattern.compile("[0-9]+").matcher("a2b14");
while (m.find()) System.out.println(m.group());
// 2
// 14
```

## 関連リンク

[Regex リファレンス](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Python チートシート](./python.md)
- [JavaScript チートシート](./javascript.md)
- [Bash コマンドチートシート](./shell.md)
- [jq チートシート](./jq.md)
