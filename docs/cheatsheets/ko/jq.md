---
reference: commands
title: "jq 치트 시트 · JSON 필터와 배열 | LabEx"
description: "하나의 JSON 배열로 jq의 select, map, sort_by, reduce와 원시 문자열 출력을 비교하고 명령을 복사하세요."
pdfUrl: '/cheatsheets/pdf/jq-cheatsheet.pdf'
---

# jq 치트 시트

> [LabEx 실습 · JSON API](https://labex.io/tutorials/shell-add-a-ticket-summary-endpoint-726424)
>
> 하나의 JSON 배열로 jq의 select, map, sort_by, reduce와 원시 문자열 출력을 비교하고 명령을 복사하세요.

## jq 명령줄

### JSON 입력

<!-- quick: jq '.' a.json -->

배열을 `a.json`으로 저장합니다. Bash 인용 방식을 쓰며 각 명령은 원본을 읽습니다. 결과의 슬래시는 줄 바꿈입니다.

| 명령어 | 작업 |
| --- | --- |
| `jq '.' a.json` | 보기 좋게 출력 |
| `jq 'type' a.json` | "array" |
| `jq 'length' a.json` | 2 |

```json
[
  {"name":"Ada","n":3,"team":"red"},
  {"name":"Lin","n":1,"team":"blue"}
]
```

### 인덱스와 필드

<!-- quick: jq '.[0].name' a.json -->

| 명령어 | 작업 |
| --- | --- |
| `jq '.[0].name' a.json` | "Ada" |
| `jq '.[-1].n' a.json` | 1 |
| `jq '.[0]["team"]' a.json` | "red" |
| `jq '.[0] \| keys' a.json` | ["n","name","team"] |
| `jq '.[0].id // 0' a.json` | 0 |

## 스트림과 배열

### 원시 출력 (-r)

<!-- quick: jq -r '.[].name' a.json -->

| 명령어 | 작업 |
| --- | --- |
| `jq '.[].name' a.json` | "Ada" / "Lin" |
| `jq -r '.[].name' a.json` | Ada / Lin |
| `jq -c '[.[].name]' a.json` | ["Ada","Lin"] |
| `jq -r '.[] \| [.name,.n] \| @csv' a.json` | "Ada",3 / "Lin",1 |

### map과 select

<!-- quick: jq 'map(.n)' a.json -->

| 명령어 | 작업 |
| --- | --- |
| `jq 'map(.n)' a.json` | [3,1] |
| `jq '.[] \| select(.n > 1) \| .name' a.json` | "Ada" |
| `jq 'map(select(.n > 1) \| .name)' a.json` | ["Ada"] |
| `jq --arg t red '.[] \| select(.team == $t) \| .n' a.json` | 3 |
| `jq --argjson k 2 'map(.n * $k)' a.json` | [6,2] |

:::quiz jq-array
단일 배열 `[3,1]`을 출력하는 필터는?

- [ ] `.[]`
- [ ] `.[].n`
- [x] `map(.n)`
- [ ] `.[0].n`

`map(.n)` = `[.[].n]`.
:::

## 정렬과 집계

### 정렬과 그룹화

<!-- quick: jq 'sort_by(.n) | map(.name)' a.json -->

| 명령어 | 작업 |
| --- | --- |
| `jq 'sort_by(.n) \| map(.name)' a.json` | ["Lin","Ada"] |
| `jq 'max_by(.n).name' a.json` | "Ada" |
| `jq 'map(.team) \| unique' a.json` | ["blue","red"] |
| `jq 'group_by(.team) \| map(length)' a.json` | [1,1] |

### add / reduce

<!-- quick: jq 'map(.n) | add' a.json -->

| 명령어 | 작업 |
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

## JSON 변환

### 개체와 갱신

<!-- quick: jq '.[0] | {name,n}' a.json -->

`|=`는 출력만 바꾸며 원본 파일을 유지합니다.

| 명령어 | 작업 |
| --- | --- |
| `jq '.[0] \| {name,n}' a.json` | {"name":"Ada","n":3} |
| `jq '.[1] \| del(.team)' a.json` | {"name":"Lin","n":1} |
| `jq '.[0] \| .n \|= . + 1 \| .n' a.json` | 4 |
| `jq -r '.[0] \| "\(.name):\(.n)"' a.json` | Ada:3 |

### 대체 값 (//)

| 명령어 | 작업 |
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

`//`는 false와 null을 건너뛰고 0은 유지합니다.
:::

## 관련 링크

[jq 참조](https://jqlang.org/manual/)

- [Bash 명령어 치트 시트](./shell.md)
- [JavaScript 치트 시트](./javascript.md)
- [Kubernetes 명령어 치트 시트](./kubernetes.md)
- [PowerShell 명령어 치트 시트](./powershell.md)
