---
reference: commands
title: "Guia rápido de GDB: Pontos de parada e pilha | LabEx"
description: "Depure um programa C com GDB. Defina pontos de parada e observação, entre em funções e examine variáveis e a pilha."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# Guia rápido de GDB

> [Laboratório LabEx · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Depure um programa C com GDB. Defina pontos de parada e observação, entre em funções e examine variáveis e a pilha.

## Compilar e iniciar

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Salve o exemplo em `main.c`. Execute estes comandos no terminal e os próximos em `(gdb)`.

| Comando | Ação |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Símbolos sem otimização |
| `gdb ./demo` | Carregar executável |

```c
#include <stdio.h>
int twice(int x) {
    int result = x * 2;
    return result;
}
int main(void) {
    int n = 3;
    printf("%d\n", twice(n));
    return 0;
}
```

## Pontos de parada

### Parar em uma função

<!-- quick: break twice -->

| Comando | Ação |
| --- | --- |
| `break twice` | Entrada da função |
| `run` | Iniciar programa |
| `break main.c:8` | Arquivo e linha |
| `break twice if x == 3` | Parada condicional |

### Gerenciar por número

<!-- quick: info breakpoints -->

| Comando | Ação |
| --- | --- |
| `info breakpoints` | Listar números |
| `disable 1` | Desativar 1 |
| `enable 1` | Ativar 1 |
| `delete 1` | Excluir 1 |

:::quiz gdb-break
Como listar números dos pontos de parada?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Execução passo a passo

### Controle de execução

<!-- quick: next -->

| Comando | Ação |
| --- | --- |
| `next` | Passar sobre chamadas (n) |
| `step` | Entrar em chamadas (s) |
| `finish` | Até o retorno |
| `continue` | Continuar (c) |

:::quiz gdb-step
Na linha 8, como entrar em twice sem ponto de parada nela?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` entra no código com símbolos de depuração.
:::

## Variáveis e observação

### Examinar twice

<!-- quick: print x -->

| Comando | Ação |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Argumentos |
| `info locals` | Variáveis locais |

### Acompanhar mudanças

<!-- quick: watch result -->

Defina a observação em twice antes de atribuir result. A linha destacada costuma ser a próxima a executar.

| Comando | Ação |
| --- | --- |
| `watch result` | Parar quando mudar |
| `display x` | Mostrar a cada parada no escopo |
| `info display` | Identificadores |

## Quadros da pilha

### Pilha de chamadas

<!-- quick: bt -->

| Comando | Ação |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Linhas de código |
| `quit` | Sair do GDB |

```text
break twice
run
next
print result
bt
up
print n
continue
```

:::quiz gdb-result
Após executar a linha 3, o que mostra `print result`?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Links relacionados

[GDB referência](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [Folha de Dicas de Programação em C](./c-programming.md)
- [Folha de Dicas de C++](./cpp.md)
- [Guia rápido de Rust](./rust.md)
- [Guia rápido de Neovim](./neovim.md)
