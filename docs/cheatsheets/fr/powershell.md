---
reference: commands
title: "Aide-mémoire des commandes PowerShell : Pipelines et fichiers | LabEx"
description: "Découvrez les cmdlets PowerShell 7 pour filtrer les objets, trier les processus, rechercher des fichiers et convertir JSON et CSV."
pdfUrl: '/cheatsheets/pdf/powershell-cheatsheet.pdf'
---

# Aide-mémoire des commandes PowerShell

> [TP LabEx · PowerShell](https://labex.io/tutorials/getting-started-with-powershell-728710)
>
> Découvrez les cmdlets PowerShell 7 pour filtrer les objets, trier les processus, rechercher des fichiers et convertir JSON et CSV.

## PowerShell 7 (pwsh)

### Trouver des commandes

<!-- quick: Get-Command -Verb Get -->

| Commande | Action |
| --- | --- |
| `$PSVersionTable.PSVersion` | Version |
| `Get-Command -Verb Get` | Verbe Get |
| `Get-Command -Noun Process` | Nom Process |
| `Get-Help Get-ChildItem -Examples` | Exemples |
| `Get-Alias gci` | Get-ChildItem |

### Variables et tableaux

<!-- quick: $nums | ForEach-Object { $_ * 2 } -->

| Commande | Action |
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

`-1` sélectionne le dernier élément.
:::

## Pipelines d’objets

### Get-Process

<!-- quick: Get-Process | Get-Member -->

Les cmdlets transmettent des objets. `$_` est l’élément courant. Utilisez Format-Table à l’affichage final.

| Commande | Action |
| --- | --- |
| `Get-Process \| Get-Member` | Propriétés et méthodes |
| `Get-Process \| Select-Object Name, Id` | Choisir les propriétés |
| `Get-Process \| Sort-Object WorkingSet64 -Descending` | Mémoire décroissante |
| `Get-Process \| Measure-Object` | Compter les processus |

```powershell
Get-Process |
  Where-Object { $_.WorkingSet64 -gt 100MB } |
  Sort-Object WorkingSet64 -Descending |
  Select-Object -First 5 Name, Id, WorkingSet64
```

### Where-Object

<!-- quick: $nums | Where-Object { $_ -gt 3 } -->

| Commande | Action |
| --- | --- |
| `$nums \| Where-Object { $_ -gt 3 }` | 4, 5 |
| `$nums \| Where-Object { $_ -le 2 }` | 1, 2 |
| `$nums \| Where-Object { $_ % 2 -eq 0 }` | 2, 4 |
| `'readme.md' -like '*.md'` | True |
| `'build42' -match '[0-9]+$'` | True |

:::quiz powershell-filter
Quelle cmdlet garde les éléments qui vérifient la condition ?

- [ ] `Select-Object`
- [ ] `Sort-Object`
- [x] `Where-Object`
- [ ] `Get-Member`

Le premier filtre les lignes, le second sélectionne des propriétés.
:::

## Fichiers et chemins

### Get-ChildItem

<!-- quick: Get-ChildItem -File -Filter *.log -->

| Commande | Action |
| --- | --- |
| `Get-Location` | Chemin actuel |
| `Set-Location $HOME` | Dossier personnel |
| `Get-ChildItem -File -Filter *.log` | Journaux locaux |
| `Test-Path ./app.log -PathType Leaf` | Fichier présent ? |

### Select-String

<!-- quick: Select-String -Path ./*.log -Pattern 'error' -->

| Commande | Action |
| --- | --- |
| `Get-Content ./app.log -Tail 10` | Dix dernières lignes |
| `Select-String -Path ./*.log -Pattern 'error'` | Recherche regex |
| `Select-String -Path ./app.log -SimpleMatch 'a.b'` | Texte exact a.b |

## JSON et CSV

### ConvertFrom-Json

<!-- quick: @{ id = 7 } | ConvertTo-Json -Compress -->

| Commande | Action |
| --- | --- |
| `Get-Content ./data.json -Raw \| ConvertFrom-Json` | JSON -> Object |
| `('{"id":7}' \| ConvertFrom-Json).id` | 7 |
| `@{ id = 7 } \| ConvertTo-Json -Compress` | {"id":7} |

### Import-Csv

<!-- quick: Import-Csv ./data.csv -->

| Commande | Action |
| --- | --- |
| `Import-Csv ./data.csv` | CSV -> Object |
| `Import-Csv ./data.csv \| Select-Object -First 3` | Trois premières lignes |
| `Get-Process \| Select-Object Name, Id \| ConvertTo-Csv` | Object -> CSV |

:::quiz powershell-raw
Comment lire un JSON multiligne en une chaîne ?

- [ ] `-Tail`
- [ ] `-Filter`
- [x] `-Raw`
- [ ] `-Wait`

`-Raw` conserve les sauts dans une chaîne.
:::

## Liens utiles

[PowerShell référence](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_pipelines)

- [Aide-mémoire des commandes Bash](./shell.md)
- [Aide-mémoire des expressions régulières](./regex.md)
- [Aide-mémoire jq](./jq.md)
