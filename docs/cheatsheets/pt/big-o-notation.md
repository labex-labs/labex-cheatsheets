---
reference: syntax
title: "Guia rápido de notação Big O: Tempo e espaço | LabEx"
description: "Compare tempo e espaço de laços, vetores, tabelas hash, busca e ordenação. Veja o pior caso e o efeito de dobrar n."
pdfUrl: '/cheatsheets/pdf/big-o-notation-cheatsheet.pdf'
---

# Guia rápido de notação Big O

> [Trilha de aprendizagem de Python](https://labex.io/pt/learn/python)
>
> Compare tempo e espaço de laços, vetores, tabelas hash, busca e ordenação. Veja o pior caso e o efeito de dobrar n.

## Taxas de crescimento

### O, Omega, Theta

<!-- quick: O(g(n)) -->

Big O é um limite superior assintótico. Indique o caso à parte. Para entrada de tamanho n, conte operações de custo constante.

| Ação | Resultado |
| --- | --- |
| Limite superior | `O(g(n))` |
| Limite inferior | `Omega(g(n))` |
| Limite justo | `Theta(g(n))` |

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

## Complexidade dos laços

### Python · n, m > 0

| Ação | Resultado |
| --- | --- |
| a[0] | `O(1)` |
| for i in range(n) | `O(n)` |
| Laços aninhados, n por n | `O(n^2)` |
| Laços aninhados, n por m | `O(n * m)` |
| Laços seguidos, n e depois m | `O(n + m)` |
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

### Simplificar limites

| Ação | Resultado |
| --- | --- |
| 42 | `O(1)` |
| 3n + 10 | `O(n)` |
| 2n log2 n + n | `O(n log n)` |
| n^2 + 8n + 50 | `O(n^2)` |

:::quiz big-o-notation-loops
Limite mais justo para duas passagens consecutivas por n itens?

- [ ] `O(1)`
- [ ] `O(log n)`
- [x] `O(n)`
- [ ] `O(n^2)`

`n + n = 2n`, `Theta(n)`.
:::

## Estruturas de dados

### Vetor dinâmico

<!-- quick: O(1) -->

| Ação | Resultado |
| --- | --- |
| Leitura por índice | `O(1)` |
| Adicionar ao fim, amortizado (duplicação) | `O(1)` |
| Adicionar com realocação | `O(n)` |
| Inserir no início | `O(n)` |

### Busca

| Ação | Resultado |
| --- | --- |
| Tabela hash, esperado(1) | `O(1)` |
| Encadeamento, colisão total | `O(n)` |
| Lista ligada, pior caso | `O(n)` |
| Árvore AVL, pior caso | `O(log n)` |

(1) Hash uniforme, carga limitada e operações de chave de custo constante.

## Busca e ordenação

### Pior tempo / espaço auxiliar

<!-- quick: O(log n) / O(1) -->

Inclua a pilha no espaço auxiliar. Considere comparação e acesso por índice de custo constante.

| Ação | Resultado |
| --- | --- |
| Busca linear | `O(n) / O(1)` |
| Busca binária iterativa em vetor ordenado | `O(log n) / O(1)` |
| Inserção | `O(n^2) / O(1)` |
| Intercalação em vetor | `O(n log n) / O(n)` |
| Heapsort iterativo | `O(n log n) / O(1)` |
| Quicksort recursivo desequilibrado | `O(n^2) / O(n)` |

:::quiz big-o-notation-half
Limite mais justo se cada passo constante divide n por dois até 1?

- [x] `O(log n)`
- [ ] `O(n)`
- [ ] `O(n log n)`
- [ ] `O(n^2)`

`16 -> 8 -> 4 -> 2 -> 1`, `log2(16) = 4`.
:::

## Links relacionados

[Big O Notation referência](https://xlinux.nist.gov/dads/HTML/bigOnotation.html)

- [Folha de Dicas Python](https://labex.io/pythoncheatsheet/pt)
- [Java Cheat Sheet](./java.md)
- [Guia rápido de Rust](./rust.md)
