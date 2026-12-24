---
reference: commands
title: "jq Spickzettel – JSON-Filter und Arrays | LabEx"
description: "jq-Befehle kopieren und select, map, sort_by, reduce sowie Rohausgabe am selben JSON-Array vergleichen."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# jq Spickzettel

> [LabEx-Übung · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> jq-Befehle kopieren und select, map, sort_by, reduce sowie Rohausgabe am selben JSON-Array vergleichen.

## jq-Kommandozeile

### JSON-Eingabe

<!-- quick: jq '.' a.json -->

Array als `a.json` speichern. Bash-Quoting verwenden. Jeder Befehl liest das Original. Schrägstriche trennen Ausgabezeilen.

| Befehl | Aktion |
| --- | --- |
| `jq '.' a.json` | Formatiert ausgeben |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### Indizes und Felder

<!-- quick: jq '.[0].name' a.json -->

| Befehl | Aktion |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## Streams und Arrays

### Rohausgabe (-r)

<!-- quick: jq -r '.[].name' a.json -->

| Befehl | Aktion |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map und select

<!-- quick: jq 'map(.n)' a.json -->

| Befehl | Aktion |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
Welcher Filter liefert ein einziges Array `[3,1]`?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## Sortieren und aggregieren

### Sortieren und gruppieren

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| Befehl | Aktion |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| Befehl | Aktion |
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

## JSON umformen

### Objekte und Änderungen

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` ändert die Ausgabe. Die Datei bleibt gleich.

| Befehl | Aktion |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### Ersatzwerte (//)

| Befehl | Aktion |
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

`//` überspringt false und null, behält aber die Zahl 0.
:::

## Weiterführende Links

[jq Referenz](https://jqlang.org/manual/)

- [Bash Befehle Spickzettel](./shell.md)
- [JavaScript Spickzettel](./javascript.md)
- [Kubernetes Befehle Spickzettel](./kubernetes.md)
- [PowerShell-Befehle Spickzettel](./powershell.md)
