---
reference: commands
title: "Guía rápida de jq: Filtros JSON y arrays | LabEx"
description: "Copia comandos jq y compara select, map, sort_by, reduce y la salida sin comillas sobre el mismo array JSON."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# Guía rápida de jq

> [Laboratorio LabEx · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> Copia comandos jq y compara select, map, sort_by, reduce y la salida sin comillas sobre el mismo array JSON.

## Línea de comandos jq

### Entrada JSON

<!-- quick: jq '.' a.json -->

Guarda el array en `a.json`. Usa comillas de Bash. Cada comando lee el original y la barra separa líneas de salida.

| Comando | Acción |
| --- | --- |
| `jq '.' a.json` | Formatear |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### Índices y campos

<!-- quick: jq '.[0].name' a.json -->

| Comando | Acción |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## Flujos y arrays

### Salida sin comillas (-r)

<!-- quick: jq -r '.[].name' a.json -->

| Comando | Acción |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map y select

<!-- quick: jq 'map(.n)' a.json -->

| Comando | Acción |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
¿Qué filtro genera un único array `[3,1]`?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## Ordenar y agrupar

### Orden y grupos

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| Comando | Acción |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| Comando | Acción |
| --- | --- |
| `jq 'map(.n) \| add' a.json` | 4 |
| `jq 'map(.n) \| add / length' a.json` | 2 |
| `jq 'reduce .[] as $x (0; . + $x.n)' a.json` | 4 |
| `jq 'any(.[]; .n > 2)' a.json` | true |

:::quiz jq-sum
`[3,1]` -> `add` = ?

- [ ] `2`
- [x] `4`
- [ ] `3`
- [ ] `1`

`3 + 1 = 4`.
:::

## Transformar JSON

### Objetos y cambios

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` modifica la salida y conserva el archivo.

| Comando | Acción |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### Alternativas (//)

| Comando | Acción |
| --- | --- |
| `jq -n 'null // 7'` | 7 |
| `jq -n 'false // 7'` | 7 |
| `jq -n '0 // 7'` | 0 |

:::quiz jq-fallback
`jq -n '0 // 7'` = ?

- [ ] `7`
- [x] `0`
- [ ] `null`
- [ ] `false`

`//` descarta false y null y conserva el cero.
:::

## Enlaces relacionados

[jq referencia](https://jqlang.org/manual/)

- [Hoja de trucos de comandos Bash](./shell.md)
- [Hoja de Trucos de JavaScript](./javascript.md)
- [Hoja de trucos de comandos Kubernetes](./kubernetes.md)
- [Guía rápida de comandos de PowerShell](./powershell.md)
