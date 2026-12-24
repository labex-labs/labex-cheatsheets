---
reference: commands
title: "Шпаргалка по jq: Фильтры JSON и массивы | LabEx"
description: "Команды jq для JSON. Сравните select, map, sort_by, reduce и вывод без кавычек на одном массиве."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# Шпаргалка по jq

> [Практика LabEx · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> Команды jq для JSON. Сравните select, map, sort_by, reduce и вывод без кавычек на одном массиве.

## Командная строка jq

### Ввод JSON

<!-- quick: jq '.' a.json -->

Сохраните массив в `a.json`. Кавычки для Bash. Каждая команда читает исходный файл. Косая черта разделяет строки вывода.

| Команда | Действие |
| --- | --- |
| `jq '.' a.json` | Форматирование |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### Индексы и поля

<!-- quick: jq '.[0].name' a.json -->

| Команда | Действие |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## Потоки и массивы

### Без кавычек (-r)

<!-- quick: jq -r '.[].name' a.json -->

| Команда | Действие |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map и select

<!-- quick: jq 'map(.n)' a.json -->

| Команда | Действие |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
Какой фильтр выдаёт один массив `[3,1]`?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## Сортировка и агрегация

### Сортировка и группы

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| Команда | Действие |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| Команда | Действие |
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

## Преобразование JSON

### Объекты и изменения

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` меняет результат, сохраняя исходный файл.

| Команда | Действие |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### Запасные значения (//)

| Команда | Действие |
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

`//` отбрасывает false и null, но сохраняет ноль.
:::

## Полезные ссылки

[jq справочник](https://jqlang.org/manual/)

- [Шпаргалка по командам Bash](./shell.md)
- [Шпаргалка по JavaScript](./javascript.md)
- [Шпаргалка по командам Kubernetes](./kubernetes.md)
- [Шпаргалка по командам PowerShell](./powershell.md)
