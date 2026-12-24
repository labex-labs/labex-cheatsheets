---
reference: commands
title: "PowerShell-Befehle Spickzettel – Pipelines und Dateien | LabEx"
description: "PowerShell-7-Befehle zum Finden von Cmdlets, Filtern von Objekten, Sortieren von Prozessen und Konvertieren von JSON und CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# PowerShell-Befehle Spickzettel

> [LabEx-Übung · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> PowerShell-7-Befehle zum Finden von Cmdlets, Filtern von Objekten, Sortieren von Prozessen und Konvertieren von JSON und CSV.

## PowerShell 7 (pwsh)

### Befehle finden

<!-- quick: Get-Command -Verb Get -->

| Befehl | Aktion |
| --- | --- |
| `$PSVersionTable.PSVersion` | Version |
| `Get-Command -Verb Get` | Verb Get |
| `Get-Command -Noun Process` | Substantiv Process |
| `Get-Help Get-ChildItem -Examples` | Hilfebeispiele |
| `Get-Alias gci` | Get-ChildItem |

### Variablen und Arrays

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Befehl | Aktion |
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

`-1` wählt das letzte Element.
:::

## Objektpipelines

### Get-Process

<!-- quick: Get-Process | Get-Member -->

Cmdlets übergeben Objekte. `$_` ist das aktuelle Element. Format-Table nur für die letzte Anzeige nutzen.

| Befehl | Aktion |
| --- | --- |
| `Get-Process \| Get-Member` | Eigenschaften und Methoden |
| `Get-Process \| Select-Object Name, Id` | Eigenschaften wählen |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | Speicher absteigend |
| `Get-Process \| Measure-Object` | Prozesse zählen |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Befehl | Aktion |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
Welches Cmdlet filtert nach Bedingung?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

Ersteres filtert Zeilen, letzteres wählt Eigenschaften.
:::

## Dateien und Pfade

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Befehl | Aktion |
| --- | --- |
| `Get-Location` | Aktueller Pfad |
| `Set-Location $HOME` | Heimatverzeichnis |
| `Get-ChildItem -File -Filter *.log` | Lokale Protokolle |
| `Test-Path ./app.log -PathType Leaf` | Datei vorhanden? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Befehl | Aktion |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Letzte zehn Zeilen |
| `Select-String -Path ./*.log -Pattern 'error'` | Regex-Suche |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Wörtlich a.b |

## JSON und CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Befehl | Aktion |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Befehl | Aktion |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | Erste drei Zeilen |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
Wie mehrzeiliges JSON als einen String lesen?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` erhält Zeilenumbrüche im String.
:::

## Weiterführende Links

[PowerShell Referenz](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Bash Befehle Spickzettel](./shell.md)
- [Regex Spickzettel](./regex.md)
- [jq Spickzettel](./jq.md)
