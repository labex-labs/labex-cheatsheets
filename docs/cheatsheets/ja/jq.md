---
reference: commands
title: "jq チートシート：JSON フィルターと配列 | LabEx"
description: "同じ JSON 配列で jq の select、map、sort_by、reduce と文字列の生出力を比較します。"
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# jq チートシート

> [LabEx 演習 · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> 同じ JSON 配列で jq の select、map、sort_by、reduce と文字列の生出力を比較します。

## jq コマンドライン

### JSON 入力

<!-- quick: jq '.' a.json -->

配列を `a.json` に保存します。Bash の引用規則を使い、元ファイルを読みます。結果のスラッシュは改行です。

| コマンド | 操作 |
| --- | --- |
| `jq '.' a.json` | 整形表示 |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### 添字とフィールド

<!-- quick: jq '.[0].name' a.json -->

| コマンド | 操作 |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## ストリームと配列

### 生出力 (-r)

<!-- quick: jq -r '.[].name' a.json -->

| コマンド | 操作 |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map と select

<!-- quick: jq 'map(.n)' a.json -->

| コマンド | 操作 |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
単一の配列 `[3,1]` を返すのは？

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## 並べ替えと集計

### ソートとグループ化

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| コマンド | 操作 |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| コマンド | 操作 |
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

## JSON の変換

### オブジェクトと更新

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` は出力を変更し、元ファイルを保持します。

| コマンド | 操作 |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### 代替値 (//)

| コマンド | 操作 |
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

`//` は false と null を除き、0 は残します。
:::

## 関連リンク

[jq リファレンス](https://jqlang.org/manual/)

- [Bash コマンドチートシート](./shell.md)
- [JavaScript チートシート](./javascript.md)
- [Kubernetes コマンドチートシート](./kubernetes.md)
- [PowerShell コマンドチートシート](./powershell.md)
