---
reference: commands
title: "Aide-mémoire jq : Filtres JSON et tableaux | LabEx"
description: "Copiez des commandes jq et comparez select, map, sort_by, reduce et la sortie brute sur un même tableau JSON."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# Aide-mémoire jq

> [TP LabEx · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> Copiez des commandes jq et comparez select, map, sort_by, reduce et la sortie brute sur un même tableau JSON.

## Ligne de commande jq

### Entrée JSON

<!-- quick: jq '.' a.json -->

Enregistrez le tableau dans `a.json`. Syntaxe Bash. Chaque commande lit l’original. La barre sépare les lignes de sortie.

| Commande | Action |
| --- | --- |
| `jq '.' a.json` | Formater |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### Indices et champs

<!-- quick: jq '.[0].name' a.json -->

| Commande | Action |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## Flux et tableaux

### Sortie brute (-r)

<!-- quick: jq -r '.[].name' a.json -->

| Commande | Action |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map et select

<!-- quick: jq 'map(.n)' a.json -->

| Commande | Action |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
Quel filtre produit le tableau unique `[3,1]` ?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## Tri et agrégation

### Tri et groupes

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| Commande | Action |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| Commande | Action |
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

## Transformer JSON

### Objets et mises à jour

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` modifie la sortie et préserve le fichier.

| Commande | Action |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### Valeurs de repli (//)

| Commande | Action |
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

`//` ignore false et null et garde zéro.
:::

## Liens utiles

[jq référence](https://jqlang.org/manual/)

- [Aide-mémoire des commandes Bash](./shell.md)
- [Feuille de triche JavaScript](./javascript.md)
- [Aide-mémoire des commandes Kubernetes](./kubernetes.md)
- [Aide-mémoire des commandes PowerShell](./powershell.md)
