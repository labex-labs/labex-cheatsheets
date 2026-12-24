---
reference: syntax
title: 'Fiche Mémo Python | LabEx'
description: 'Apprenez la programmation Python avec cette fiche mémo complète. Référence rapide pour la syntaxe Python, les structures de données, les fonctions, les classes, les bibliothèques et les meilleures pratiques pour les développeurs Python.'
pdfUrl: '/cheatsheets/pdf/python-cheatsheet.pdf'
---

# Feuille de triche Python

> [Visiter la Feuille de triche Python](https://pythoncheatsheet.org/)
>
> Pour des matériaux de référence Python complets, des exemples de syntaxe et une documentation détaillée, veuillez visiter [pythoncheatsheet.org](https://pythoncheatsheet.org/). Ce site indépendant fournit des feuilles de triche Python étendues couvrant les commandes essentielles, les concepts et les meilleures pratiques pour les développeurs Python.

## Bases de Python

### Valeurs et collections

| Action | Syntaxe |
| --- | --- |
| Entier | `age = 25` |
| Chaîne | `name = "Alice"` |
| Liste | `items = [1, 2, 3]` |
| Dictionnaire | `user = {"name": "Alice"}` |

### Opérations courantes

| Action | Syntaxe |
| --- | --- |
| Nombre d’éléments | `len(items)` |
| Premier élément | `items[0]` |
| Dernier élément | `items[-1]` |
| Tranche | `items[:2]` |
| Ajouter un élément | `items.append(4)` |
| Lire une clé | `user.get("name")` |
| Parcourir les valeurs | `for x in items: print(x)` |
| Garder les nombres positifs | `[x for x in items if x > 0]` |

### Fonctions

| Action | Syntaxe |
| --- | --- |
| Définir une fonction | `def square(x): return x * x` |
| Appeler une fonction | `square(4)` |
| Fonction anonyme | `lambda x: x * x` |
| Trier par longueur | `sorted(names, key=len)` |

## Liens pertinents

- [Feuille de triche Pandas](./pandas.md)
- [Feuille de triche JavaScript](./javascript.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Linux](./linux.md)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche Développement Web](./web-development.md)
- [Feuille de triche Science des données](./datascience.md)
- [Feuille de triche Docker](./docker.md)
- [Aide-mémoire des expressions régulières](./regex.md)
