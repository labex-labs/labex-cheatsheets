---
reference: commands
title: "PowerShell 명령어 치트 시트 · 파이프라인과 파일 | LabEx"
description: "PowerShell 7 명령으로 cmdlet 찾기, 개체 필터링, 프로세스 정렬, 파일 검색, JSON과 CSV 변환을 수행하세요."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# PowerShell 명령어 치트 시트

> [LabEx 실습 · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> PowerShell 7 명령으로 cmdlet 찾기, 개체 필터링, 프로세스 정렬, 파일 검색, JSON과 CSV 변환을 수행하세요.

## PowerShell 7 (pwsh)

### 명령 찾기

<!-- quick: Get-Command -Verb Get -->

| 명령어 | 작업 |
| --- | --- |
| `$PSVersionTable.PSVersion` | 버전 |
| `Get-Command -Verb Get` | 동사 Get |
| `Get-Command -Noun Process` | 명사 Process |
| `Get-Help Get-ChildItem -Examples` | 도움말 예제 |
| `Get-Alias gci` | Get-ChildItem |

### 변수와 배열

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| 명령어 | 작업 |
| --- | --- |
| `$nums = 1..5` | 1, 2, 3, 4, 5 |
| `$nums[0]` | 1 |
| `$nums[-1]` | 5 |
| `$nums.Count` | 5 |
| `$nums \| ForEach-Object { $_ * 2 }` | 2, 4, 6, 8, 10 |

:::quiz powershell-index
`$nums = 1..5`, `$nums[-1]` = ?

- [ ] `1`
- [ ] `2`
- [ ] `4`
- [x] `5`

`-1`은 마지막 항목을 선택합니다.
:::

## 개체 파이프라인

### Get-Process

<!-- quick: Get-Process | Get-Member -->

cmdlet은 개체를 전달합니다. `$_`는 현재 항목입니다. Format-Table은 마지막 표시 단계에서만 쓰세요.

| 명령어 | 작업 |
| --- | --- |
| `Get-Process \| Get-Member` | 속성과 메서드 |
| `Get-Process \| Select-Object Name, Id` | 속성 선택 |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | 메모리 내림차순 |
| `Get-Process \| Measure-Object` | 프로세스 수 |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| 명령어 | 작업 |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
조건을 만족하는 항목만 남기려면?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

전자는 행을 거르고 후자는 속성을 선택합니다.
:::

## 파일과 경로

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| 명령어 | 작업 |
| --- | --- |
| `Get-Location` | 현재 경로 |
| `Set-Location $HOME` | 홈 폴더 |
| `Get-ChildItem -File -Filter *.log` | 현재 로그 파일 |
| `Test-Path ./app.log -PathType Leaf` | 파일 존재 여부 |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| 명령어 | 작업 |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | 마지막 10줄 |
| `Select-String -Path ./*.log -Pattern 'error'` | 정규식 검색 |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | 문자열 a.b |

## JSON과 CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| 명령어 | 작업 |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| 명령어 | 작업 |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | 처음 세 행 |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
여러 줄 JSON을 한 문자열로 읽으려면?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw`는 줄 바꿈을 포함한 문자열을 반환합니다.
:::

## 관련 링크

[PowerShell 참조](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Bash 명령어 치트 시트](./shell.md)
- [정규 표현식 치트 시트](./regex.md)
- [jq 치트 시트](./jq.md)
