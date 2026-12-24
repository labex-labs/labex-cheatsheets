---
reference: commands
title: "Guia rápido de comandos do PowerShell: Pipelines e arquivos | LabEx"
description: "Use comandos do PowerShell 7 para localizar cmdlets, filtrar objetos, ordenar processos, buscar arquivos e converter JSON e CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# Guia rápido de comandos do PowerShell

> [Laboratório LabEx · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> Use comandos do PowerShell 7 para localizar cmdlets, filtrar objetos, ordenar processos, buscar arquivos e converter JSON e CSV.

## PowerShell 7 (pwsh)

### Localizar comandos

<!-- quick: Get-Command -Verb Get -->

| Comando | Ação |
| --- | --- |
| `$PSVersionTable.PSVersion` | Versão |
| `Get-Command -Verb Get` | Verbo Get |
| `Get-Command -Noun Process` | Nome Process |
| `Get-Help Get-ChildItem -Examples` | Exemplos |
| `Get-Alias gci` | Get-ChildItem |

### Variáveis e vetores

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Comando | Ação |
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

`-1` seleciona o último elemento.
:::

## Pipelines de objetos

### Get-Process

<!-- quick: Get-Process | Get-Member -->

Os cmdlets passam objetos. `$_` representa o item atual. Use Format-Table só na exibição final.

| Comando | Ação |
| --- | --- |
| `Get-Process \| Get-Member` | Propriedades e métodos |
| `Get-Process \| Select-Object Name, Id` | Escolher propriedades |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | Memória decrescente |
| `Get-Process \| Measure-Object` | Contar processos |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Comando | Ação |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
Qual cmdlet mantém itens que atendem à condição?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

O primeiro filtra linhas e o segundo seleciona propriedades.
:::

## Arquivos e caminhos

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Comando | Ação |
| --- | --- |
| `Get-Location` | Caminho atual |
| `Set-Location $HOME` | Pasta pessoal |
| `Get-ChildItem -File -Filter *.log` | Arquivos de log |
| `Test-Path ./app.log -PathType Leaf` | Arquivo existe? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Comando | Ação |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Últimas dez linhas |
| `Select-String -Path ./*.log -Pattern 'error'` | Busca regex |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Texto literal a.b |

## JSON e CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Comando | Ação |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Comando | Ação |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | Primeiras três linhas |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
Como ler JSON multilinha em uma string?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` mantém as quebras em uma string.
:::

## Links relacionados

[PowerShell referência](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Folha de consulta de comandos Bash](./shell.md)
- [Guia rápido de expressões regulares](./regex.md)
- [Guia rápido de jq](./jq.md)
