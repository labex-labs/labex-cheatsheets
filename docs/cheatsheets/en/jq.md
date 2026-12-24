---
reference: commands
title: "jq Cheat Sheet: JSON Filters, Arrays & Examples | LabEx"
description: "Copy jq commands for JSON files. Compare select, map, sort_by, reduce and raw output with results from one sample array."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# jq Cheat Sheet

> [LabEx lab · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> Copy jq commands for JSON files. Compare select, map, sort_by, reduce and raw output with results from one sample array.

## jq command line

### JSON input

<!-- quick: jq '.' a.json -->

Save this array as `a.json`. Commands use Bash quoting. Each row reads the original file. A slash between results marks a new output line.

| Command | Task |
| --- | --- |
| `jq '.' a.json` | Pretty-print |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### Index and field access

<!-- quick: jq '.[0].name' a.json -->

| Command | Task |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## Streams and arrays

### Raw output (-r)

<!-- quick: jq -r '.[].name' a.json -->

| Command | Task |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map and select

<!-- quick: jq 'map(.n)' a.json -->

| Command | Task |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
Which filter produces the single array `[3,1]`?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## Sort and aggregate

### sort_by and group_by

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| Command | Task |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| Command | Task |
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

## Transform JSON

### Objects and updates

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` updates the output value. The input file stays unchanged.

| Command | Task |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### Fallbacks (//)

| Command | Task |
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

`//` skips false and null. Zero is a value.
:::

## Relevant Links

[jq reference](https://jqlang.org/manual/)

- [Bash Commands Cheat Sheet](./shell.md)
- [JavaScript Cheat Sheet](./javascript.md)
- [Kubernetes Commands Cheat Sheet](./kubernetes.md)
- [PowerShell Commands Cheat Sheet](./powershell.md)
