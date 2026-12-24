---
reference: syntax
title: "Guía rápida de expresiones regulares: patrones y ejemplos | LabEx"
description: "Compara patrones y coincidencias. Consulta clases, anclas, cuantificadores y grupos en JavaScript, Python y Java."
pdfUrl: '/cheatsheets/pdf/regex-cheatsheet.pdf'
---

# Guía rápida de expresiones regulares

> [Laboratorio LabEx · Python Regex](https://labex.io/tutorials/python-python-regular-expressions-633664)
>
> Compara patrones y coincidencias. Consulta clases, anclas, cuantificadores y grupos en JavaScript, Python y Java.

## Clases de caracteres

### Primera coincidencia

<!-- quick: [0-9]+ -->

Entrada -> primera coincidencia. N/A indica fallo. Opciones predeterminadas, sin delimitadores.

| Acción | Patrón |
| --- | --- |
| cut cat -> cut | `c.t` |
| cut cot -> cot | `c[ao]t` |
| cat cot -> cot | `c[^a]t` |
| A42B7 -> 42 | `[0-9]+` |
| 42Paris -> Paris | `[A-Za-z]+` |
| #dev_2 -> dev_2 | `\w+` |

### Puntuación literal

<!-- quick: \. -->

| Acción | Patrón |
| --- | --- |
| v2.1 -> . | `\.` |
| aab a+b -> a+b | `a\+b` |
| id[42] -> [42] | `\[[0-9]+\]` |
| a\b -> \ | `\\` |

## Anclas y límites

### Inicio, fin y límite de palabra

<!-- quick: \bcat\b -->

En una línea `^` y `$` marcan los extremos. El salto final varía según el motor. Para toda la cadena usa `fullmatch` en Python o `matches` en Java.

| Acción | Patrón |
| --- | --- |
| scat -> N/A | `^cat` |
| bobcat -> cat | `cat$` |
| cats cat! -> cat | `\bcat\b` |
| A2026 -> N/A | `^[0-9]{4}$` |
| 2026 -> 2026 | `^[0-9]{4}$` |

:::quiz regex-exact
Sin saltos de línea, ¿cuál acepta solo dos dígitos ASCII?

- [ ] `[0-9]{2}`
- [ ] `^[0-9]+$`
- [x] `^[0-9]{2}$`
- [ ] `[0-9]{2}$`

Fija ambos extremos y exige dos repeticiones.
:::

## Cuantificadores

### Repeticiones

<!-- quick: b{2,4} -->

`?` = 0–1, `*` = 0+, `+` = 1+, `{n}` = n, `{n,m}` = n–m, `{n,}` = n+.

| Acción | Patrón |
| --- | --- |
| color -> color | `colou?r` |
| ac -> ac | `ab*c` |
| ac -> N/A | `ab+c` |
| abbc -> abbc | `ab{2}c` |
| abbbbb -> bbbb | `b{2,4}` |
| abbbbb -> bbbbb | `b{2,}` |

### Voraz y perezoso

<!-- quick: <.*?> -->

| Acción | Patrón |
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

`.*?` se detiene en el primer cierre posible.
:::

## Grupos y alternativas

### Captura y reutilización

<!-- quick: ([a-z]+)-([0-9]+) -->

`(…)` captura, `(?:…)` agrupa sin capturar y `\1` repite la primera captura.

| Acción | Patrón |
| --- | --- |
| dogs -> dog | `cat\|dog` |
| ababc -> abab | `(?:ab)+` |
| dev-42 -> dev-42 | `([a-z]+)-([0-9]+)` |
| go go! -> go go | `\b([a-z]+) \1\b` |

:::quiz regex-capture
`([a-z]+)-([0-9]+)` sobre `dev-42`. ¿Grupo 2?

- [ ] `dev-42`
- [x] `42`
- [ ] `dev`
- [ ] `-42`

El guion queda fuera de ambos grupos.
:::

## JavaScript, Python & Java

### Buscar todos los números

<!-- quick: "a2b14".match(/[0-9]+/g) -->

`\d` y `\w` dependen de Unicode. Usa `[0-9]` para ASCII y barras invertidas dobles en cadenas Java.

| Acción | Patrón |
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

## Enlaces relacionados

[Regex referencia](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Regular_expressions/Cheatsheet)

- [Hoja de Trucos de Python](./python.md)
- [Hoja de Trucos de JavaScript](./javascript.md)
- [Hoja de trucos de comandos Bash](./shell.md)
- [Guía rápida de jq](./jq.md)
