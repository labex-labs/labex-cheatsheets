---
reference: syntax
title: "Big-O-Notation Spickzettel – Zeit und Speicher | LabEx"
description: "Zeit und Platz für Schleifen, Arrays, Hashtabellen, Suche und Sortieren vergleichen. Wachstum bei doppeltem n prüfen."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# Big-O-Notation Spickzettel

> [LabEx-Aufgabe · Binäre Suche](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> Zeit und Platz für Schleifen, Arrays, Hashtabellen, Suche und Sortieren vergleichen. Wachstum bei doppeltem n prüfen.

## Wachstumsraten

### O, Omega, Theta

<!-- quick: O(g(n)) -->

Big O ist eine asymptotische Obergrenze. Den Fall separat angeben. n ist die Eingabegröße, gezählt werden Operationen mit konstanten Kosten.

| Aktion | Ergebnis |
| --- | --- |
| Obere Schranke | `O(g(n))` |
| Untere Schranke | `Omega(g(n))` |
| Enge Schranke | `Theta(g(n))` |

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

## Schleifenkomplexität

### Python · n, m > 0

| Aktion | Ergebnis |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| Verschachtelt, n mal n | `O(n^2)` |
| Verschachtelt, n mal m | `O(n * m)` |
| Nacheinander, erst n dann m | `O(n + m)` |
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

### Schranken vereinfachen

| Aktion | Ergebnis |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
Engste Schranke für zwei aufeinanderfolgende Durchläufe über n Elemente?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## Datenstrukturen

### Dynamisches Array

<!-- quick: O(1) -->

| Aktion | Ergebnis |
| --- | --- |
| Indexzugriff | `O(1)` |
| Anhängen, amortisiert (Verdopplung) | `O(1)` |
| Anhängen mit Umkopieren | `O(n)` |
| Vorne einfügen | `O(n)` |

### Suche

| Aktion | Ergebnis |
| --- | --- |
| Hashtabelle, erwartet(1) | `O(1)` |
| Verkettung, alle Schlüssel kollidieren | `O(n)` |
| Verkettete Liste, schlechtester Fall | `O(n)` |
| AVL-Baum, schlechtester Fall | `O(log n)` |

(1) Gleichmäßige Verteilung, begrenzter Lastfaktor und konstante Schlüsselkosten.

## Suche und Sortierung

### Maximalzeit / Zusatzspeicher

<!-- quick: O(log n) / O(1) -->

Der Zusatzspeicher enthält den Aufrufstapel. Vergleiche und Indexzugriffe kosten konstante Zeit.

| Aktion | Ergebnis |
| --- | --- |
| Lineare Suche | `O(n) / O(1)` |
| Iterative Binärsuche, sortiertes Array | `O(log n) / O(1)` |
| Insertionsort | `O(n^2) / O(1)` |
| Mergesort auf Arrays | `O(n log n) / O(n)` |
| Iterativer Heapsort | `O(n log n) / O(1)` |
| Rekursiver Quicksort, einseitige Teilung | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
Engste Schranke bei Halbierung bis 1 mit konstantem Aufwand pro Schritt?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## Weiterführende Links

[Big O Notation Referenz](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Python Spickzettel](./python.md)
- [Java Spickzettel](./java.md)
- [Rust Spickzettel](./rust.md)
