---
reference: commands
title: "Guía rápida de GDB: Puntos de interrupción y pila | LabEx"
description: "Depura un programa C con GDB. Usa puntos de interrupción y vigilancia, entra en funciones y examina variables y la pila."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# Guía rápida de GDB

> [Laboratorio LabEx · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Depura un programa C con GDB. Usa puntos de interrupción y vigilancia, entra en funciones y examina variables y la pila.

## Compilar e iniciar

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Guarda el ejemplo como `main.c`. Ejecuta estos comandos en la terminal y los siguientes en `(gdb)`.

| Comando | Acción |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Símbolos sin optimizar |
| `gdb ./demo` | Cargar ejecutable |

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

## Puntos de interrupción

### Parar en una función

<!-- quick: break twice -->

| Comando | Acción |
| --- | --- |
| `break twice` | Entrada de función |
| `run` | Iniciar programa |
| `break main.c:8` | Archivo y línea |
| `break twice if x == 3` | Parada condicional |

### Gestión por número

<!-- quick: info breakpoints -->

| Comando | Acción |
| --- | --- |
| `info breakpoints` | Ver números |
| `disable 1` | Desactivar 1 |
| `enable 1` | Activar 1 |
| `delete 1` | Eliminar 1 |

:::quiz gdb-break
¿Cómo listar números de interrupción?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Ejecución paso a paso

### Control de ejecución

<!-- quick: next -->

| Comando | Acción |
| --- | --- |
| `next` | Pasar sobre llamadas (n) |
| `step` | Entrar en llamadas (s) |
| `finish` | Hasta el retorno |
| `continue` | Continuar (c) |

:::quiz gdb-step
En la línea 8, ¿cómo entrar en twice sin punto de interrupción allí?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` entra en código con símbolos de depuración.
:::

## Variables y vigilancia

### Inspeccionar twice

<!-- quick: print x -->

| Comando | Acción |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Argumentos |
| `info locals` | Variables locales |

### Seguir cambios

<!-- quick: watch result -->

Activa la vigilancia dentro de twice antes de asignar result. La línea marcada suele ser la siguiente en ejecutarse.

| Comando | Acción |
| --- | --- |
| `watch result` | Parar si cambia |
| `display x` | Mostrar en cada parada en ámbito |
| `info display` | Identificadores |

## Marcos de pila

### Traza de pila

<!-- quick: bt -->

| Comando | Acción |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Líneas de código |
| `quit` | Salir de GDB |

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
Tras ejecutar la línea 3, ¿qué muestra `print result`?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Enlaces relacionados

[GDB referencia](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [Hoja de Trucos de Programación en C](./c-programming.md)
- [Hoja de Trucos de C++](./cpp.md)
- [Guía rápida de Rust](./rust.md)
- [Guía rápida de Neovim](./neovim.md)
