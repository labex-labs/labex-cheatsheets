---
reference: commands
title: "GDB Spickzettel – Haltepunkte und Stack | LabEx"
description: "Ein C-Programm in GDB debuggen, Haltepunkte setzen, Funktionen schrittweise ausführen und Variablen im Stack prüfen."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# GDB Spickzettel

> [LabEx-Übung · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Ein C-Programm in GDB debuggen, Haltepunkte setzen, Funktionen schrittweise ausführen und Variablen im Stack prüfen.

## Kompilieren und starten

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Beispiel als `main.c` speichern. Diese Befehle in der Shell, alle weiteren in `(gdb)` ausführen.

| Befehl | Aktion |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Debug-Infos ohne Optimierung |
| `gdb ./demo` | Programm laden |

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

## Haltepunkte

### In Funktion anhalten

<!-- quick: break twice -->

| Befehl | Aktion |
| --- | --- |
| `break twice` | Funktionseinstieg |
| `run` | Programm starten |
| `break main.c:8` | Datei und Zeile |
| `break twice if x == 3` | Bedingter Halt |

### Nach Nummer verwalten

<!-- quick: info breakpoints -->

| Befehl | Aktion |
| --- | --- |
| `info breakpoints` | Nummern anzeigen |
| `disable 1` | Nr. 1 deaktivieren |
| `enable 1` | Nr. 1 aktivieren |
| `delete 1` | Nr. 1 löschen |

:::quiz gdb-break
Was listet die Haltepunktnummern auf?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Schrittweise ausführen

### Ablauf steuern

<!-- quick: next -->

| Befehl | Aktion |
| --- | --- |
| `next` | Aufrufe überspringen (n) |
| `step` | In Aufruf einsteigen (s) |
| `finish` | Bis zur Rückkehr |
| `continue` | Fortsetzen (c) |

:::quiz gdb-step
Wie gelangt man in Zeile 8 ohne weiteren Haltepunkt in twice?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` folgt dem Aufruf in Code mit Debug-Infos.
:::

## Variablen und Watchpoints

### twice untersuchen

<!-- quick: print x -->

| Befehl | Aktion |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Argumente |
| `info locals` | Lokale Variablen |

### Änderungen verfolgen

<!-- quick: watch result -->

Watchpoint in twice vor der Zuweisung an result setzen. Die markierte Zeile wird meist als Nächstes ausgeführt.

| Befehl | Aktion |
| --- | --- |
| `watch result` | Bei Wertänderung anhalten |
| `display x` | Bei Halt im Gültigkeitsbereich anzeigen |
| `info display` | Anzeigenummern |

## Stackframes

### Aufrufliste

<!-- quick: bt -->

| Befehl | Aktion |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Quellzeilen |
| `quit` | GDB beenden |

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
Was zeigt `print result` nach Ausführung von Zeile 3?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Weiterführende Links

[GDB Referenz](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [C Programmier-Spickzettel](./c-programming.md)
- [C++ Spickzettel](./cpp.md)
- [Rust Spickzettel](./rust.md)
- [Neovim Spickzettel](./neovim.md)
