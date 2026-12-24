---
reference: keys
title: "Aide-mémoire tmux : raccourcis clavier et commandes | LabEx"
description: "Divisez un volet, changez de fenêtre ou reprenez une session tmux. Appuyez sur Ctrl+b, relâchez les touches puis tapez la suivante. PDF à imprimer."
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# Aide-mémoire tmux

> [Pratiquer tmux sur LabEx](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> Laissez vos processus tourner après une déconnexion SSH.

## Raccourcis clavier de tmux

### Utiliser le préfixe

Dans tmux, appuyez sur `Ctrl+b`, relâchez les deux touches puis tapez `%` pour obtenir deux volets côte à côte. Suivez cette séquence pour les autres raccourcis. Tapez les commandes commençant par `tmux` dans le shell.

| Raccourci | Action |
| --- | --- |
| `Ctrl+b %` | Diviser en deux colonnes |
| `Ctrl+b "` | Diviser en deux lignes |
| `Ctrl+b Arrow` | Passer au volet indiqué par la flèche |
| `Ctrl+b z` | Agrandir le volet ou rétablir la disposition |
| `Ctrl+b c` | Créer une fenêtre |
| `Ctrl+b w` | Choisir une fenêtre dans l’arborescence |
| `Ctrl+b d` | Se détacher en laissant tourner les programmes |
| `Ctrl+b s` | Changer de session |
| `Ctrl+b [` | Passer en mode copie pour faire défiler le texte |
| `Ctrl+b ]` | Coller le dernier tampon de tmux |
| `Ctrl+b :` | Ouvrir l’invite de commandes de tmux |
| `Ctrl+b ?` | Afficher les raccourcis |

## Sessions

### Créer une session nommée

<!-- quick[Nouvelle session]: tmux new -s work -->

| Commande | Action |
| --- | --- |
| `tmux new -s work` | Hors de tmux, remplacez work par un nom de projet. Une session contient des fenêtres, chacune avec un ou plusieurs volets. |

### Se détacher et lister les sessions

<!-- quick[Lister les sessions]: tmux ls -->

| Commande | Action |
| --- | --- |
| `tmux ls` | Appuyez sur Ctrl+b puis d. Listez les sessions avec le même compte sur la même machine. |

### Reprendre une session après une coupure SSH

<!-- quick[Se rattacher]: tmux attach -t work -->

| Commande | Action |
| --- | --- |
| `tmux attach -t work` | Reconnectez-vous en SSH puis lancez la commande sur la machine distante. Un redémarrage de la machine met fin à la session. |

### Créer ou reprendre une session

| Commande | Action |
| --- | --- |
| `tmux new -As work` | Avec -A, tmux rejoint work si elle existe ou la crée. Dans tmux, utilisez Ctrl+b puis s pour changer de session. |

### Renommer ou terminer une session

Appuyez sur `Ctrl+b` puis `$` pour renommer la session. Enregistrez votre travail avant de lancer `tmux kill-session -t work`. Cette commande ferme la session et ses fenêtres non partagées.

## Fenêtres

### Changer de fenêtre, la renommer ou la fermer

Les fenêtres fonctionnent comme des onglets. Dans la barre d’état, `*` indique la fenêtre active.

| Raccourci | Action |
| --- | --- |
| `Ctrl+b n` | Fenêtre suivante |
| `Ctrl+b p` | Fenêtre précédente |
| `Ctrl+b l` | Dernière fenêtre active |
| `Ctrl+b 0–9` | Choisir une fenêtre par son numéro |
| `Ctrl+b ,` | Renommer la fenêtre |
| `Ctrl+b &` | Fermer la fenêtre et ses volets après confirmation |

## Division et taille des volets

### Diviser horizontalement ou verticalement

Dans un volet, `-h` ouvre un shell à droite. Ensuite, `-v` divise ce côté en deux volets superposés.

```bash
tmux split-window -h
tmux split-window -v
```

### Naviguer entre les volets, les redimensionner et les fermer

Appuyez sur `Ctrl+b` puis `:`, saisissez `resize-pane -R 5` et validez avec Entrée pour décaler la séparation de cinq colonnes vers la droite.

| Raccourci | Action |
| --- | --- |
| `Ctrl+b o` | Passer au volet suivant |
| `Ctrl+b q` | Afficher les numéros puis en taper un pour changer de volet |
| `Ctrl+b Ctrl+Arrow` | Ajuster d’une ligne ou d’une colonne |
| `Ctrl+b Space` | Parcourir les dispositions |
| `Ctrl+b !` | Déplacer le volet dans une nouvelle fenêtre |
| `Ctrl+b x` | Fermer le volet après confirmation |

## Défilement, recherche et copier-coller

### Remonter dans l’historique en mode copie

| Commande | Action |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Appuyez sur Ctrl+b puis [. Utilisez les flèches ou Page haut et Page bas. Quittez avec q. Vérifiez les touches actives avec la commande suivante. |

### Copier avec les touches Emacs ou vi

En mode copie, omettez le préfixe. Commencez la sélection, déplacez le curseur et copiez. Collez le contenu du tampon tmux avec `Ctrl+b` puis `]`. L’accès au presse-papiers dépend du terminal et de sa configuration.

| Action | Emacs | vi |
| --- | --- | --- |
| Chercher vers le haut | `Ctrl+r` | `?` |
| Commencer la sélection | `Ctrl+Space` | `Space` |
| Copier et quitter | `Alt+w` | `Enter` |

## Configuration et dépannage

### Activer la souris et les touches vi

Ajoutez ces lignes à `~/.tmux.conf` pour faire défiler le texte et choisir les volets à la souris et utiliser les touches vi en mode copie.

```text
set -g mouse on
setw -g mode-keys vi
```

### Recharger ~/.tmux.conf

| Commande | Action |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | Après enregistrement, exécutez cette commande dans un volet pour appliquer les changements sans redémarrer tmux. |

### Pourquoi Ctrl+b ne répond-il pas ?

Vérifiez le préfixe et les raccourcis. Si la première commande affiche `C-a`, utilisez `Ctrl+a`.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
Une compilation tourne dans un volet tmux via SSH. Comment vous déconnecter sans l’interrompre ?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

Appuyez sur `Ctrl+b` puis `d`. De retour sur la même machine, retrouvez la session avec `tmux ls`. Si elle s’appelle `work`, reprenez-la avec `tmux attach -t work`.
:::

## Liens utiles

[Manuel de tmux](https://man.openbsd.org/tmux.1)

- [Aide-mémoire des commandes Ubuntu](./linux.md)
- [Aide-mémoire des commandes Bash](./shell.md)
- [Aide-mémoire des commandes Vim](./vim.md)
- [Aide-mémoire Neovim](./neovim.md)
