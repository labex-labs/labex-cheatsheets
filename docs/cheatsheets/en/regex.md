---
reference: syntax
title: "Regex Cheat Sheet: Regular Expressions & Examples | LabEx"
description: "Compare regex patterns with real matches. Look up character classes, anchors, quantifiers and groups, then use the same expression in JavaScript, Python and Java."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# Regex Cheat Sheet

> [LabEx lab · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> Compare regex patterns with real matches. Look up character classes, anchors, quantifiers and groups, then use the same expression in JavaScript, Python and Java.

## Character classes

### First match

<!-- quick: [0-9]+ -->

Input -> first match. N/A means no match. Examples use default flags without language delimiters.

| Task | Pattern |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### Literal punctuation

<!-- quick: \. -->

| Task | Pattern |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## Anchors and boundaries

### Start, end and word boundary

<!-- quick: \bcat\b -->

For a single line, `^` anchors the start and `$` the end. Final newlines vary by engine. Use `fullmatch` in Python or `matches` in Java for the entire string.

| Task | Pattern |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
Which accepts only two ASCII digits on a single line with no newline?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

Anchor both ends and set the count to two.
:::

## Quantifiers

### Repetition counts

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| Task | Pattern |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### Greedy vs lazy

<!-- quick: <.*?> -->

| Task | Pattern |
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

`.*?` stops at the first possible closing bracket.
:::

## Groups and alternatives

### Capture and reuse

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` captures, `(?:…)` groups without capturing and `\1` repeats the first captured text.

| Task | Pattern |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` on `dev-42`. Group 2?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

The hyphen is outside both groups.
:::

## JavaScript, Python & Java

### Find all numbers

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` and `\w` vary with Unicode settings. Use `[0-9]` for ASCII digits. Java string literals need doubled backslashes.

| Task | Pattern |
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

## Relevant Links

[Regex reference](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Python Cheat Sheet](./python.md)
- [JavaScript Cheat Sheet](./javascript.md)
- [Bash Commands Cheat Sheet](./shell.md)
- [jq Cheat Sheet](./jq.md)
