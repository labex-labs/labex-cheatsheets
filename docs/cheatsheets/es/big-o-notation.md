---
reference: syntax
title: "Guía rápida de notación Big O: Tiempo y espacio | LabEx"
description: "Compara tiempo y espacio en bucles, arrays, tablas hash, búsqueda y ordenación. Revisa el peor caso y el efecto de duplicar n."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# Guía rápida de notación Big O

> [Reto LabEx · Búsqueda binaria](https://labex.io/labs/python-binary-search-algorithm-185218)
>
> Compara tiempo y espacio en bucles, arrays, tablas hash, búsqueda y ordenación. Revisa el peor caso y el efecto de duplicar n.

## Tasas de crecimiento

### O, Omega, Theta

<!-- quick: O(g(n)) -->

Big O es una cota superior asintótica. Indica el caso aparte. n mide la entrada y se cuentan operaciones de coste constante.

| Acción | Resultado |
| --- | --- |
| Cota superior | `O(g(n))` |
| Cota inferior | `Omega(g(n))` |
| Cota ajustada | `Theta(g(n))` |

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

## Complejidad de bucles

### Python · n, m > 0

| Acción | Resultado |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| Bucles anidados, n por n | `O(n^2)` |
| Bucles anidados, n por m | `O(n * m)` |
| Bucles sucesivos, n y luego m | `O(n + m)` |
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

### Simplificar cotas

| Acción | Resultado |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
¿Cota más ajustada de dos recorridos sucesivos de n elementos?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## Estructuras de datos

### Vector dinámico

<!-- quick: O(1) -->

| Acción | Resultado |
| --- | --- |
| Leer por índice | `O(1)` |
| Añadir al final, amortizado (duplicación) | `O(1)` |
| Añadir con reasignación | `O(n)` |
| Insertar al inicio | `O(n)` |

### Búsqueda

| Acción | Resultado |
| --- | --- |
| Tabla hash, esperado(1) | `O(1)` |
| Encadenamiento, colisión total | `O(n)` |
| Lista enlazada, peor caso | `O(n)` |
| Árbol AVL, peor caso | `O(log n)` |

(1) Hash uniforme, carga acotada y claves de coste constante.

## Búsqueda y ordenación

### Peor tiempo / espacio extra

<!-- quick: O(log n) / O(1) -->

Cuenta la pila en el espacio auxiliar. Supón comparaciones y acceso por índice de coste constante.

| Acción | Resultado |
| --- | --- |
| Búsqueda lineal | `O(n) / O(1)` |
| Búsqueda binaria iterativa, vector ordenado | `O(log n) / O(1)` |
| Inserción | `O(n^2) / O(1)` |
| Mezcla en vector | `O(n log n) / O(n)` |
| Heapsort iterativo | `O(n log n) / O(1)` |
| Quicksort recursivo, partición sesgada | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
¿Cota más ajustada si cada paso constante reduce n a la mitad hasta 1?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## Enlaces relacionados

[Big O Notation referencia](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Hoja de Trucos de Python](./python.md)
- [Hoja de Trucos de Java](./java.md)
- [Guía rápida de Rust](./rust.md)
