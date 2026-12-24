---
reference: syntax
title: "Regex Spickzettel – Reguläre Ausdrücke | LabEx"
description: "Muster mit Treffern vergleichen und Zeichenklassen, Anker, Quantoren und Gruppen in JavaScript, Python und Java nachschlagen."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# Regex Spickzettel

> [LabEx-Übung · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> Muster mit Treffern vergleichen und Zeichenklassen, Anker, Quantoren und Gruppen in JavaScript, Python und Java nachschlagen.

## Zeichenklassen

### Erster Treffer

<!-- quick: [0-9]+ -->

Eingabe -> erster Treffer. N/A bedeutet kein Treffer. Standardoptionen, ohne Begrenzer.

| Aktion | Muster |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### Wörtliche Satzzeichen

<!-- quick: \. -->

| Aktion | Muster |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## Anker und Grenzen

### Anfang, Ende und Wortgrenze

<!-- quick: \bcat\b -->

`^` und `$` markieren Anfang und Ende einer Zeile ohne Umbruch. Letzte Umbrüche sind engineabhängig. Für den ganzen String `fullmatch` in Python oder `matches` in Java nutzen.

| Aktion | Muster |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
Welches Muster akzeptiert ohne Zeilenumbruch nur zwei ASCII-Ziffern?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

Beide Enden verankern und zweimal wiederholen.
:::

## Quantoren

### Wiederholungen

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| Aktion | Muster |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### Gierig und genügsam

<!-- quick: <.*?> -->

| Aktion | Muster |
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

`.*?` endet an der ersten möglichen schließenden Klammer.
:::

## Gruppen und Alternativen

### Erfassen und wiederverwenden

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` erfasst Text, `(?:…)` gruppiert ohne Erfassung und `\1` wiederholt den ersten erfassten Text.

| Aktion | Muster |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` auf `dev-42`. Gruppe 2?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

Der Bindestrich liegt außerhalb beider Gruppen.
:::

## JavaScript, Python & Java

### Alle Zahlen finden

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` und `\w` hängen von Unicode-Optionen ab. Für ASCII `[0-9]` verwenden und Backslashes in Java-Strings verdoppeln.

| Aktion | Muster |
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

## Weiterführende Links

[Regex Referenz](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Python Spickzettel](./python.md)
- [JavaScript Spickzettel](./javascript.md)
- [Bash Befehle Spickzettel](./shell.md)
- [jq Spickzettel](./jq.md)
