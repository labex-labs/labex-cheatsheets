---
reference: commands
title: "PowerShell コマンドチートシート：パイプラインとファイル | LabEx"
description: "PowerShell 7 のコマンドでコマンドレットの検索、オブジェクトの抽出、プロセスの並べ替え、ファイル検索、JSON と CSV の変換を行います。"
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# PowerShell コマンドチートシート

> [LabEx 演習 · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> PowerShell 7 のコマンドでコマンドレットの検索、オブジェクトの抽出、プロセスの並べ替え、ファイル検索、JSON と CSV の変換を行います。

## PowerShell 7 (pwsh)

### コマンド検索

<!-- quick: Get-Command -Verb Get -->

| コマンド | 操作 |
| --- | --- |
| `$PSVersionTable.PSVersion` | バージョン |
| `Get-Command -Verb Get` | 動詞 Get |
| `Get-Command -Noun Process` | 名詞 Process |
| `Get-Help Get-ChildItem -Examples` | 使用例 |
| `Get-Alias gci` | Get-ChildItem |

### 変数と配列

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| コマンド | 操作 |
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

`-1` は末尾の要素です。
:::

## オブジェクトパイプライン

### Get-Process

<!-- quick: Get-Process | Get-Member -->

パイプでオブジェクトを渡し、`$_` は現在の要素を表します。Format-Table は最後の表示だけに使います。

| コマンド | 操作 |
| --- | --- |
| `Get-Process \| Get-Member` | プロパティとメソッド |
| `Get-Process \| Select-Object Name, Id` | プロパティを選択 |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | メモリ降順 |
| `Get-Process \| Measure-Object` | プロセス数 |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| コマンド | 操作 |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
条件を満たす要素を残すのは？

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

前者は行を絞り込み、後者はプロパティを選べます。
:::

## ファイルとパス

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| コマンド | 操作 |
| --- | --- |
| `Get-Location` | 現在のパス |
| `Set-Location $HOME` | ホームへ移動 |
| `Get-ChildItem -File -Filter *.log` | 現在のログ一覧 |
| `Test-Path ./app.log -PathType Leaf` | ファイルの有無 |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| コマンド | 操作 |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | 末尾 10 行 |
| `Select-String -Path ./*.log -Pattern 'error'` | 正規表現検索 |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | 文字列 a.b |

## JSON と CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| コマンド | 操作 |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| コマンド | 操作 |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | 最初の 3 行 |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
複数行の JSON を 1 つの文字列で読むには？

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` は改行を含む文字列を返します。
:::

## 関連リンク

[PowerShell リファレンス](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Bash コマンドチートシート](./shell.md)
- [正規表現チートシート](./regex.md)
- [jq チートシート](./jq.md)
