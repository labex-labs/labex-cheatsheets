---
reference: commands
title: "PowerShell 命令速查表：管道与文件 | LabEx"
description: "速查 PowerShell 7 命令，查找 cmdlet、用 Where-Object 筛选对象、排序进程、搜索文件并转换 JSON 与 CSV。"
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# PowerShell 命令速查表

> [LabEx 实验 · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> 速查 PowerShell 7 命令，查找 cmdlet、用 Where-Object 筛选对象、排序进程、搜索文件并转换 JSON 与 CSV。

## PowerShell 7 (pwsh)

### 查找命令

<!-- quick: Get-Command -Verb Get -->

| 命令 | 操作 |
| --- | --- |
| `$PSVersionTable.PSVersion` | 版本 |
| `Get-Command -Verb Get` | 动词为 Get |
| `Get-Command -Noun Process` | 名词为 Process |
| `Get-Help Get-ChildItem -Examples` | 帮助示例 |
| `Get-Alias gci` | Get-ChildItem |

### 变量与数组

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| 命令 | 操作 |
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

`-1` 选取最后一项。
:::

## 对象管道

### Get-Process

<!-- quick: Get-Process | Get-Member -->

cmdlet 通过管道传递对象，`$_` 表示当前项。仅在最后显示时使用 Format-Table。

| 命令 | 操作 |
| --- | --- |
| `Get-Process \| Get-Member` | 属性和方法 |
| `Get-Process \| Select-Object Name, Id` | 选择属性 |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | 内存降序 |
| `Get-Process \| Measure-Object` | 统计进程数 |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| 命令 | 操作 |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
哪个 cmdlet 保留符合条件的项？

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

前者筛选行，后者可选取属性。
:::

## 文件与路径

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| 命令 | 操作 |
| --- | --- |
| `Get-Location` | 当前路径 |
| `Set-Location $HOME` | 主目录 |
| `Get-ChildItem -File -Filter *.log` | 当前目录日志 |
| `Test-Path ./app.log -PathType Leaf` | 文件存在？ |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| 命令 | 操作 |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | 末尾十行 |
| `Select-String -Path ./*.log -Pattern 'error'` | 正则搜索 |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | 字面量 a.b |

## JSON 与 CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| 命令 | 操作 |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| 命令 | 操作 |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | 前三行 |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
如何将多行 JSON 读作一个字符串？

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` 返回含换行符的完整字符串。
:::

## 相关链接

[PowerShell 参考资料](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Bash 命令速查表](./shell.md)
- [正则表达式速查表](./regex.md)
- [jq 速查表](./jq.md)
