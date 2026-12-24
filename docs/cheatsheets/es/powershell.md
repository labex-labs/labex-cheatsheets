---
reference: commands
title: "Guía rápida de comandos de PowerShell: Archivos y tuberías | LabEx"
description: "Usa comandos de PowerShell 7 para buscar cmdlets, filtrar objetos, ordenar procesos, buscar archivos y convertir JSON y CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# Guía rápida de comandos de PowerShell

> [Laboratorio LabEx · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> Usa comandos de PowerShell 7 para buscar cmdlets, filtrar objetos, ordenar procesos, buscar archivos y convertir JSON y CSV.

## PowerShell 7 (pwsh)

### Buscar comandos

<!-- quick: Get-Command -Verb Get -->

| Comando | Acción |
| --- | --- |
| `$PSVersionTable.PSVersion` | Versión |
| `Get-Command -Verb Get` | Verbo Get |
| `Get-Command -Noun Process` | Nombre Process |
| `Get-Help Get-ChildItem -Examples` | Ejemplos |
| `Get-Alias gci` | Get-ChildItem |

### Variables y matrices

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Comando | Acción |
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

`-1` elige el último elemento.
:::

## Tuberías de objetos

### Get-Process

<!-- quick: Get-Process | Get-Member -->

La tubería pasa objetos. `$_` es el actual. Reserva Format-Table para mostrar el resultado.

| Comando | Acción |
| --- | --- |
| `Get-Process \| Get-Member` | Propiedades y métodos |
| `Get-Process \| Select-Object Name, Id` | Elegir propiedades |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | Memoria descendente |
| `Get-Process \| Measure-Object` | Contar procesos |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Comando | Acción |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
¿Qué cmdlet conserva elementos que cumplen la condición?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

El primero filtra filas y el segundo permite elegir propiedades.
:::

## Archivos y rutas

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Comando | Acción |
| --- | --- |
| `Get-Location` | Ruta actual |
| `Set-Location $HOME` | Directorio personal |
| `Get-ChildItem -File -Filter *.log` | Archivos de registro |
| `Test-Path ./app.log -PathType Leaf` | ¿Existe el archivo? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Comando | Acción |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Últimas diez líneas |
| `Select-String -Path ./*.log -Pattern 'error'` | Búsqueda regex |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Texto literal a.b |

## JSON y CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Comando | Acción |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Comando | Acción |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | Primeras tres filas |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
¿Cómo leer JSON multilínea como una cadena?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` conserva los saltos en una cadena.
:::

## Enlaces relacionados

[PowerShell referencia](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Hoja de trucos de comandos Bash](./shell.md)
- [Guía rápida de expresiones regulares](./regex.md)
- [Guía rápida de jq](./jq.md)
