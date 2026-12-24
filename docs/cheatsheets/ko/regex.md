---
reference: syntax
title: "정규 표현식 치트 시트 · Regex 문법과 예제 | LabEx"
description: "패턴과 일치 결과를 비교하고 JavaScript, Python, Java의 문자 클래스, 앵커, 수량자, 그룹을 확인하세요."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# 정규 표현식 치트 시트

> [LabEx 실습 · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> 패턴과 일치 결과를 비교하고 JavaScript, Python, Java의 문자 클래스, 앵커, 수량자, 그룹을 확인하세요.

## 문자 클래스

### 첫 일치

<!-- quick: [0-9]+ -->

입력 -> 첫 일치. N/A는 일치 없음입니다. 기본 설정이며 구분자는 생략합니다.

| 작업 | 패턴 |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### 문장 부호 자체

<!-- quick: \. -->

| 작업 | 패턴 |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## 앵커와 경계

### 시작, 끝, 단어 경계

<!-- quick: \bcat\b -->

한 줄에서 `^`와 `$`는 양 끝을 나타냅니다. 끝 줄 바꿈 처리는 엔진마다 다릅니다. 전체 일치는 Python의 `fullmatch`나 Java의 `matches`를 쓰세요.

| 작업 | 패턴 |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
줄 바꿈이 없을 때 ASCII 숫자 두 자리만 허용하는 패턴은?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

양 끝을 고정하고 횟수를 2로 지정합니다.
:::

## 수량자

### 반복 횟수

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| 작업 | 패턴 |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### 최대 일치와 최소 일치

<!-- quick: <.*?> -->

| 작업 | 패턴 |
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

`.*?`는 처음 일치할 수 있는 닫는 꺾쇠에서 멈춥니다.
:::

## 그룹과 선택

### 캡처와 재사용

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)`는 캡처, `(?:…)`는 비캡처 그룹이며 `\1`은 첫 캡처를 반복합니다.

| 작업 | 패턴 |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)`로 `dev-42`를 찾을 때 그룹 2는?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

하이픈은 두 그룹 밖에 있습니다.
:::

## JavaScript, Python & Java

### 모든 숫자 찾기

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d`와 `\w`는 유니코드 설정에 따라 다릅니다. ASCII 숫자는 `[0-9]`를 쓰고 Java 문자열에서는 역슬래시를 두 번 씁니다.

| 작업 | 패턴 |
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

## 관련 링크

[Regex 참조](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Python 치트 시트](./python.md)
- [JavaScript 치트 시트](./javascript.md)
- [Bash 명령어 치트 시트](./shell.md)
- [jq 치트 시트](./jq.md)
