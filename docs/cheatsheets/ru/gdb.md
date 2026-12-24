---
reference: commands
title: "Шпаргалка по GDB: Точки останова и стек | LabEx"
description: "Отладка программы на C в GDB. Задайте точки останова и наблюдения, войдите в функцию и изучите переменные и стек."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# Шпаргалка по GDB

> [Практика LabEx · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Отладка программы на C в GDB. Задайте точки останова и наблюдения, войдите в функцию и изучите переменные и стек.

## Сборка и запуск

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Сохраните пример в `main.c`. Выполните две команды в оболочке, остальные в `(gdb)`.

| Команда | Действие |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Символы без оптимизации |
| `gdb ./demo` | Загрузить программу |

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

## Точки останова

### Останов в функции

<!-- quick: break twice -->

| Команда | Действие |
| --- | --- |
| `break twice` | Вход в функцию |
| `run` | Запустить программу |
| `break main.c:8` | Файл и строка |
| `break twice if x == 3` | Останов по условию |

### Управление по номеру

<!-- quick: info breakpoints -->

| Команда | Действие |
| --- | --- |
| `info breakpoints` | Список номеров |
| `disable 1` | Отключить 1 |
| `enable 1` | Включить 1 |
| `delete 1` | Удалить 1 |

:::quiz gdb-break
Как вывести номера точек останова?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Пошаговое выполнение

### Управление выполнением

<!-- quick: next -->

| Команда | Действие |
| --- | --- |
| `next` | Шаг без входа (n) |
| `step` | Шаг с входом (s) |
| `finish` | До возврата |
| `continue` | Продолжить (c) |

:::quiz gdb-step
Как со строки 8 войти в twice без точки останова внутри?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` входит в функцию с отладочной информацией.
:::

## Переменные и наблюдение

### Проверка twice

<!-- quick: print x -->

| Команда | Действие |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Аргументы |
| `info locals` | Локальные переменные |

### Отслеживание изменений

<!-- quick: watch result -->

Задайте наблюдение внутри twice до присваивания result. Выделенная строка обычно выполняется следующей.

| Команда | Действие |
| --- | --- |
| `watch result` | Останов при изменении |
| `display x` | Показывать при остановке в области видимости |
| `info display` | Номера выражений |

## Кадры стека

### Стек вызовов

<!-- quick: bt -->

| Команда | Действие |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Исходные строки |
| `quit` | Выйти из GDB |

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
Что покажет `print result` после выполнения строки 3?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Полезные ссылки

[GDB справочник](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [Шпаргалка по языку программирования C](./c-programming.md)
- [Шпаргалка по C++](./cpp.md)
- [Шпаргалка по Rust](./rust.md)
- [Шпаргалка по Neovim](./neovim.md)
