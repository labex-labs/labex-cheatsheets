---
reference: syntax
title: "Guia rápido de expressões regulares: padrões e exemplos | LabEx"
description: "Compare padrões e resultados. Consulte classes, âncoras, quantificadores e grupos em JavaScript, Python e Java."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# Guia rápido de expressões regulares

> [Laboratório LabEx · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> Compare padrões e resultados. Consulte classes, âncoras, quantificadores e grupos em JavaScript, Python e Java.

## Classes de caracteres

### Primeira ocorrência

<!-- quick: [0-9]+ -->

Entrada -> primeira ocorrência. N/A indica falha. Opções padrão, sem delimitadores.

| Ação | Padrão |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### Pontuação literal

<!-- quick: \. -->

| Ação | Padrão |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## Âncoras e limites

### Início, fim e limite de palavra

<!-- quick: \bcat\b -->

Em uma linha, `^` e `$` marcam os extremos. A quebra final varia por motor. Para a string inteira use `fullmatch` em Python ou `matches` em Java.

| Ação | Padrão |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
Sem quebras de linha, qual aceita apenas dois dígitos ASCII?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

Fixe as duas extremidades e exija duas repetições.
:::

## Quantificadores

### Repetições

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| Ação | Padrão |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### Guloso e preguiçoso

<!-- quick: <.*?> -->

| Ação | Padrão |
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

`.*?` para no primeiro fechamento possível.
:::

## Grupos e alternativas

### Captura e reutilização

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` captura, `(?:…)` agrupa sem capturar e `\1` repete a primeira captura.

| Ação | Padrão |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` em `dev-42`. Grupo 2?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

O hífen fica fora dos dois grupos.
:::

## JavaScript, Python & Java

### Encontrar todos os números

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` e `\w` dependem de Unicode. Use `[0-9]` para ASCII e duplique as barras invertidas nas strings Java.

| Ação | Padrão |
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

## Links relacionados

[Regex referência](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Folha de Dicas Python](./python.md)
- [Folha de Dicas de JavaScript](./javascript.md)
- [Folha de consulta de comandos Bash](./shell.md)
- [Guia rápido de jq](./jq.md)
