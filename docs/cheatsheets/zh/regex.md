---
reference: syntax
title: "正则表达式速查表：Regex 语法与匹配示例 | LabEx"
description: "用实际匹配结果速查正则表达式的字符类、锚点、量词和分组，在 JavaScript、Python 与 Java 中使用同一模式。"
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# 正则表达式速查表

> [LabEx 实验 · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> 用实际匹配结果速查正则表达式的字符类、锚点、量词和分组，在 JavaScript、Python 与 Java 中使用同一模式。

## 字符类

### 首次匹配

<!-- quick: [0-9]+ -->

输入 -> 首次匹配，N/A 表示不匹配。模式使用默认选项，省略语言分隔符。

| 操作 | 模式 |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### 字面标点

<!-- quick: \. -->

| 操作 | 模式 |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## 锚点与边界

### 开头、结尾与单词边界

<!-- quick: \bcat\b -->

单行中 `^` 和 `$` 限定首尾。不同引擎对末尾换行处理不同。整串匹配可用 Python 的 `fullmatch` 或 Java 的 `matches`。

| 操作 | 模式 |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
对于不含换行的输入，哪个模式仅接受两位 ASCII 数字？

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

限定首尾，再指定重复两次。
:::

## 量词

### 重复次数

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| 操作 | 模式 |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### 贪婪与懒惰匹配

<!-- quick: <.*?> -->

| 操作 | 模式 |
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

`.*?` 在第一个可结束匹配的右尖括号处停止。
:::

## 分组与分支

### 捕获与复用

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` 捕获文本，`(?:…)` 只分组，`\1` 引用第一组捕获的内容。

| 操作 | 模式 |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` 匹配 `dev-42` 时，第 2 组是什么？

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

连字符在两个分组之外。
:::

## JavaScript, Python & Java

### 查找所有数字

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` 和 `\w` 受 Unicode 设置影响。ASCII 数字用 `[0-9]`，Java 字符串中的反斜杠要写两次。

| 操作 | 模式 |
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

## 相关链接

[正则表达式参考资料](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Python 速查表](./python.md)
- [JavaScript 速查表](./javascript.md)
- [Bash 命令速查表](./shell.md)
- [jq 速查表](./jq.md)
