---
reference: commands
title: "Шпаргалка по командам PowerShell: Конвейеры и файлы | LabEx"
description: "Команды PowerShell 7 для поиска командлетов и файлов, фильтрации объектов, сортировки процессов и преобразования JSON и CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# Шпаргалка по командам PowerShell

> [Практика LabEx · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> Команды PowerShell 7 для поиска командлетов и файлов, фильтрации объектов, сортировки процессов и преобразования JSON и CSV.

## PowerShell 7 (pwsh)

### Поиск команд

<!-- quick: Get-Command -Verb Get -->

| Команда | Действие |
| --- | --- |
| `$PSVersionTable.PSVersion` | Версия |
| `Get-Command -Verb Get` | Глагол Get |
| `Get-Command -Noun Process` | Существительное Process |
| `Get-Help Get-ChildItem -Examples` | Примеры |
| `Get-Alias gci` | Get-ChildItem |

### Переменные и массивы

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Команда | Действие |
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

`-1` выбирает последний элемент.
:::

## Конвейеры объектов

### Get-Process

<!-- quick: Get-Process | Get-Member -->

Командлеты передают объекты. `$_` — текущий элемент. Применяйте Format-Table для вывода в конце.

| Команда | Действие |
| --- | --- |
| `Get-Process \| Get-Member` | Свойства и методы |
| `Get-Process \| Select-Object Name, Id` | Выбор свойств |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | По убыванию памяти |
| `Get-Process \| Measure-Object` | Число процессов |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Команда | Действие |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
Как оставить объекты по условию?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

Первый фильтрует строки, второй выбирает свойства.
:::

## Файлы и пути

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Команда | Действие |
| --- | --- |
| `Get-Location` | Текущий путь |
| `Set-Location $HOME` | Домашний каталог |
| `Get-ChildItem -File -Filter *.log` | Файлы журналов |
| `Test-Path ./app.log -PathType Leaf` | Файл существует? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Команда | Действие |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Последние 10 строк |
| `Select-String -Path ./*.log -Pattern 'error'` | Поиск по шаблону |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Строка a.b |

## JSON и CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Команда | Действие |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Команда | Действие |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | Первые три строки |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
Как прочитать многострочный JSON одной строкой?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` сохраняет переводы строк внутри строки.
:::

## Полезные ссылки

[PowerShell справочник](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Шпаргалка по командам Bash](./shell.md)
- [Шпаргалка по регулярным выражениям](./regex.md)
- [Шпаргалка по jq](./jq.md)
