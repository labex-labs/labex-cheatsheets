---
reference: syntax
title: "Aide-mémoire de la notation Big O : Temps et espace | LabEx"
description: "Comparez temps et espace pour boucles, tableaux, tables de hachage, recherche et tri. Étudiez le pire cas quand n double."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# Aide-mémoire de la notation Big O

> [Défi LabEx · Recherche dichotomique](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> Comparez temps et espace pour boucles, tableaux, tables de hachage, recherche et tri. Étudiez le pire cas quand n double.

## Ordres de croissance

### O, Omega, Theta

<!-- quick: O(g(n)) -->

Big O est une borne supérieure asymptotique. Précisez le cas. On compte les opérations de coût constant pour une entrée de taille n.

| Action | Résultat |
| --- | --- |
| Majorant | `O(g(n))` |
| Minorant | `Omega(g(n))` |
| Borne ajustée | `Theta(g(n))` |

### f(n) -> f(2n)

| f(n) | n = 8 | n = 16 |
| --- | --- | --- |
| 1 | 1 | 1 |
| log2 n | 3 | 4 |
| n | 8 | 16 |
| n log2 n | 24 | 64 |
| n^2 | 64 | 256 |
| 2^n | 256 | 65536 |
| n! | 40320 | 20922789888000 |

:::quiz big-o-notation-growth
`(2n)^2 / n^2` = ? (n > 0)

- [ ] `2`
- [x] `4`
- [ ] `8`
- [ ] `16`

`(2n)^2 = 4n^2`.
:::

## Complexité des boucles

### Python · n, m > 0

| Action | Résultat |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| Boucles imbriquées, n par n | `O(n^2)` |
| Boucles imbriquées, n par m | `O(n * m)` |
| Boucles successives, n puis m | `O(n + m)` |
| n, n // 2, n // 4, ... | `O(log n)` |

```python
# O(n + m)
for i in range(n):
    pass
for j in range(m):
    pass

# O(n * m)
for i in range(n):
    for j in range(m):
        pass
```

### Simplifier les bornes

| Action | Résultat |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
Borne la plus précise pour deux parcours successifs de n éléments ?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## Structures de données

### Tableau dynamique

<!-- quick: O(1) -->

| Action | Résultat |
| --- | --- |
| Lire par indice | `O(1)` |
| Ajout amorti en fin (doublement) | `O(1)` |
| Ajout avec réallocation | `O(n)` |
| Insérer au début | `O(n)` |

### Recherche

| Action | Résultat |
| --- | --- |
| Table de hachage, espérance(1) | `O(1)` |
| Chaînage, collision totale | `O(n)` |
| Liste chaînée, pire cas | `O(n)` |
| Arbre AVL, pire cas | `O(log n)` |

(1) Hachage uniforme, charge bornée et opérations sur clés à coût constant.

## Recherche et tri

### Temps maximal / espace auxiliaire

<!-- quick: O(log n) / O(1) -->

Incluez la pile dans la mémoire auxiliaire. Comparaison et accès par indice sont supposés constants.

| Action | Résultat |
| --- | --- |
| Recherche linéaire | `O(n) / O(1)` |
| Dichotomie itérative, tableau trié | `O(log n) / O(1)` |
| Tri par insertion | `O(n^2) / O(1)` |
| Tri fusion sur tableau | `O(n log n) / O(n)` |
| Tri par tas itératif | `O(n log n) / O(1)` |
| Tri rapide récursif déséquilibré | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
Borne la plus précise si chaque étape constante divise n par deux jusqu’à 1 ?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## Liens utiles

[Big O Notation référence](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Feuille de triche Python](./python.md)
- [Java Aide-mémoire](./java.md)
- [Aide-mémoire Rust](./rust.md)
