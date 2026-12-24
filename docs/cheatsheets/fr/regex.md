---
reference: syntax
title: "Aide-mémoire des expressions régulières : motifs et exemples | LabEx"
description: "Comparez motifs et résultats. Retrouvez classes, ancres, quantificateurs et groupes en JavaScript, Python et Java."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# Aide-mémoire des expressions régulières

> [TP LabEx · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> Comparez motifs et résultats. Retrouvez classes, ancres, quantificateurs et groupes en JavaScript, Python et Java.

## Classes de caractères

### Première correspondance

<!-- quick: [0-9]+ -->

Entrée -> premier résultat. N/A indique un échec. Options par défaut, sans délimiteurs.

| Action | Motif |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### Ponctuation littérale

<!-- quick: \. -->

| Action | Motif |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## Ancres et limites

### Début, fin et limite de mot

<!-- quick: \bcat\b -->

Sur une ligne `^` et `$` marquent les extrémités. Le saut final dépend du moteur. Pour la chaîne entière, utilisez `fullmatch` en Python ou `matches` en Java.

| Action | Motif |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
Sans saut de ligne, quel motif exige exactement deux chiffres ASCII ?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

Ancrez les deux extrémités et exigez deux chiffres.
:::

## Quantificateurs

### Répétitions

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| Action | Motif |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### Gourmand et paresseux

<!-- quick: <.*?> -->

| Action | Motif |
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

`.*?` s’arrête au premier chevron fermant possible.
:::

## Groupes et alternatives

### Capture et réutilisation

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` capture, `(?:…)` groupe sans capturer et `\1` reprend la première capture.

| Action | Motif |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` sur `dev-42`. Groupe 2 ?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

Le tiret est hors des groupes.
:::

## JavaScript, Python & Java

### Trouver tous les nombres

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` et `\w` dépendent des options Unicode. Utilisez `[0-9]` pour ASCII et doublez les antislashs dans les chaînes Java.

| Action | Motif |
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

## Liens utiles

[Regex référence](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Feuille de triche Python](./python.md)
- [Feuille de triche JavaScript](./javascript.md)
- [Aide-mémoire des commandes Bash](./shell.md)
- [Aide-mémoire jq](./jq.md)
