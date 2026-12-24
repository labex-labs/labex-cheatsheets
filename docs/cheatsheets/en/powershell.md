---
reference: commands
title: "PowerShell Commands Cheat Sheet: Pipelines & Files | LabEx"
description: "Use PowerShell 7 commands to find cmdlets, filter objects with Where-Object, sort processes, search files and convert JSON and CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# PowerShell Commands Cheat Sheet

> [LabEx lab · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> Use PowerShell 7 commands to find cmdlets, filter objects with Where-Object, sort processes, search files and convert JSON and CSV.

## PowerShell 7 (pwsh)

### Command discovery

<!-- quick: Get-Command -Verb Get -->

| Command | Task |
| --- | --- |
| `$PSVersionTable.PSVersion` | Version |
| `Get-Command -Verb Get` | Verb = Get |
| `Get-Command -Noun Process` | Noun = Process |
| `Get-Help Get-ChildItem -Examples` | Help examples |
| `Get-Alias gci` | Get-ChildItem |

### Variables and arrays

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Command | Task |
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

`-1` selects the last element.
:::

## Object pipelines

### Get-Process

<!-- quick: Get-Process | Get-Member -->

Cmdlets pass objects through the pipeline. `$_` is the current item. Use Format-Table only at the display step.

| Command | Task |
| --- | --- |
| `Get-Process \| Get-Member` | Properties and methods |
| `Get-Process \| Select-Object Name, Id` | Pick properties |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | Memory, high to low |
| `Get-Process \| Measure-Object` | Count processes |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Command | Task |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
Which cmdlet keeps items that meet a condition?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

`Where-Object` filters rows. `Select-Object` can project properties.
:::

## Files and paths

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Command | Task |
| --- | --- |
| `Get-Location` | Current path |
| `Set-Location $HOME` | Home directory |
| `Get-ChildItem -File -Filter *.log` | Log files here |
| `Test-Path ./app.log -PathType Leaf` | File exists? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Command | Task |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Last ten lines |
| `Select-String -Path ./*.log -Pattern 'error'` | Regex search |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Literal a.b |

## JSON and CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Command | Task |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Command | Task |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | First three rows |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
How do you read a multiline JSON file as one string?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`Get-Content -Raw` returns one string including line breaks.
:::

## Relevant Links

[PowerShell reference](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Bash Commands Cheat Sheet](./shell.md)
- [Regex Cheat Sheet](./regex.md)
- [jq Cheat Sheet](./jq.md)
