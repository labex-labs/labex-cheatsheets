---
reference: commands
title: "Aide-mémoire GDB : Points d’arrêt et pile | LabEx"
description: "Déboguez un programme C avec GDB. Posez des points d’arrêt et de surveillance, inspectez les variables et la pile."
pdfUrl: '/cheatsheets/pdf/gdb-cheatsheet.pdf'
---

# Aide-mémoire GDB

> [TP LabEx · C + GDB](https://labex.io/tutorials/c-create-your-first-c-program-in-labex-438241)
>
> Déboguez un programme C avec GDB. Posez des points d’arrêt et de surveillance, inspectez les variables et la pile.

## Compiler et lancer

### main.c

<!-- quick: gcc -g -O0 main.c -o demo -->

Enregistrez le code dans `main.c`. Exécutez ces commandes dans le terminal puis passez à `(gdb)`.

| Commande | Action |
| --- | --- |
| `gcc -g -O0 main.c -o demo` | Symboles sans optimisation |
| `gdb ./demo` | Charger le binaire |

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

## Points d’arrêt

### Arrêt dans une fonction

<!-- quick: break twice -->

| Commande | Action |
| --- | --- |
| `break twice` | Entrée de fonction |
| `run` | Lancer le programme |
| `break main.c:8` | Fichier et ligne |
| `break twice if x == 3` | Arrêt conditionnel |

### Gestion par numéro

<!-- quick: info breakpoints -->

| Commande | Action |
| --- | --- |
| `info breakpoints` | Lister les numéros |
| `disable 1` | Désactiver 1 |
| `enable 1` | Activer 1 |
| `delete 1` | Supprimer 1 |

:::quiz gdb-break
Comment lister les numéros des points d’arrêt ?

- [ ] `info args`
- [x] `info breakpoints`
- [ ] `info locals`
- [ ] `bt`

`info breakpoints` = `info b`.
:::

## Pas à pas

### Contrôle d’exécution

<!-- quick: next -->

| Commande | Action |
| --- | --- |
| `next` | Passer les appels (n) |
| `step` | Entrer dans les appels (s) |
| `finish` | Jusqu’au retour |
| `continue` | Reprendre (c) |

:::quiz gdb-step
Ligne 8, comment entrer dans twice sans point d’arrêt dans la fonction ?

- [ ] `next`
- [ ] `continue`
- [x] `step`
- [ ] `finish`

`step` entre dans le code avec symboles de débogage.
:::

## Variables et surveillance

### Examiner twice

<!-- quick: print x -->

| Commande | Action |
| --- | --- |
| `print x` | x = 3 |
| `print /x x` | 0x3 |
| `whatis x` | int |
| `info args` | Arguments |
| `info locals` | Variables locales |

### Suivre les changements

<!-- quick: watch result -->

Surveillez result dans twice avant son affectation. La ligne indiquée est généralement celle à exécuter ensuite.

| Commande | Action |
| --- | --- |
| `watch result` | Arrêter au changement |
| `display x` | Afficher à chaque arrêt dans la portée |
| `info display` | Numéros d’affichage |

## Cadres de pile

### Pile des appels

<!-- quick: bt -->

| Commande | Action |
| --- | --- |
| `bt` | #0 twice, #1 main |
| `up` | twice -> main |
| `down` | main -> twice |
| `frame 0` | #0 twice |
| `list` | Lignes du source |
| `quit` | Quitter GDB |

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
Après exécution de la ligne 3, que donne `print result` ?

- [ ] `3`
- [x] `6`
- [ ] `9`
- [ ] `12`

`x = 3`, `result = x * 2 = 6`.
:::

## Liens utiles

[GDB référence](https://sourceware.org/gdb/current/onlinedocs/gdb.html/)

- [Feuille de triche C](./c-programming.md)
- [Feuille de triche C++](./cpp.md)
- [Aide-mémoire Rust](./rust.md)
- [Aide-mémoire Neovim](./neovim.md)
