---
reference: commands
title: "jq 速查表：JSON 筛选、数组与示例 | LabEx"
description: "复制可运行的 jq 命令，用同一组 JSON 数据对比 select、map、sort_by、reduce 以及原始字符串输出。"
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# jq 速查表

> [LabEx 实验 · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> 复制可运行的 jq 命令，用同一组 JSON 数据对比 select、map、sort_by、reduce 以及原始字符串输出。

## jq 命令行

### JSON 输入

<!-- quick: jq '.' a.json -->

将数组保存为 `a.json`，按 Bash 引号规则执行。每行读取原文件，结果中的斜杠分隔不同的输出行。

| 命令 | 操作 |
| --- | --- |
| `jq '.' a.json` | 格式化输出 |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### 下标与字段

<!-- quick: jq '.[0].name' a.json -->

| 命令 | 操作 |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## 流与数组

### 原始输出 (-r)

<!-- quick: jq -r '.[].name' a.json -->

| 命令 | 操作 |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map 与 select

<!-- quick: jq 'map(.n)' a.json -->

| 命令 | 操作 |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
哪个筛选器输出单个数组 `[3,1]`？

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## 排序与聚合

### 排序与分组

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| 命令 | 操作 |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| 命令 | 操作 |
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

## 转换 JSON

### 对象与更新

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=` 更新输出值，原文件保持不变。

| 命令 | 操作 |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### 后备值 (//)

| 命令 | 操作 |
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

`//` 跳过 false 和 null，保留 0。
:::

## 相关链接

[jq 参考资料](https://jqlang.org/manual/)

- [Bash 命令速查表](./shell.md)
- [JavaScript 速查表](./javascript.md)
- [Kubernetes 命令速查表](./kubernetes.md)
- [PowerShell 命令速查表](./powershell.md)
