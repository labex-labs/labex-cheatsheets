---
reference: commands
title: "Aide-mémoire Claude Code : CLI et commandes slash | LabEx"
description: "Retrouvez les options de Claude Code pour les plans, les permissions, CLAUDE.md, les sessions, le contexte et la sortie JSON."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Aide-mémoire Claude Code

> [TP LabEx · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Retrouvez les options de Claude Code pour les plans, les permissions, CLAUDE.md, les sessions, le contexte et la sortie JSON.

## Claude Code CLI

### Terminal

<!-- quick: claude --help -->

Options vérifiées sur 2.1.311. Consultez `claude --help` dans le terminal et `/help` en session pour votre version.

| Commande | Action |
| --- | --- |
| `claude --version` | Version |
| `claude --help` | Options CLI |
| `claude` | Session interactive |
| `claude "Explain README.md"` | Requête initiale |

### Reprendre depuis le terminal

<!-- quick: claude --continue -->

| Commande | Action |
| --- | --- |
| `claude --continue` | Dernière session du dossier |
| `claude --resume` | Choisir une session |
| `claude --resume docs-fix` | Par nom |

## Commandes slash

### Gestion des sessions

<!-- quick: /help -->

| Commande | Action |
| --- | --- |
| `/help` | Commandes disponibles |
| `/rename docs-fix` | Nommer la session |
| `/branch` | Créer une branche de discussion |
| `/resume` | Rouvrir la discussion |
| `/exit` | Quitter |

### Modèle et état

| Commande | Action |
| --- | --- |
| `/model` | Choix du modèle |
| `/status` | Compte et connexion |
| `/usage` | Consommation et limites |
| `/doctor` | Diagnostic |

:::quiz claude-code-resume
Comment reprendre la dernière session ici sans son nom ?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Instructions et permissions

### CLAUDE.md

<!-- quick: /init -->

| Commande | Action |
| --- | --- |
| `/init` | Initialiser les consignes |
| `/memory` | Consulter les fichiers mémoire |
| `/permissions` | Gérer les droits des outils |

### Plan et vérification

<!-- quick: claude --permission-mode plan -->

| Commande | Action |
| --- | --- |
| `claude --permission-mode plan` | Terminal · mode plan |
| `/plan` | Session · planifier |
| `/diff` | Session · voir les modifications |

:::quiz claude-code-rules
Où vérifier les permissions des outils ?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Contexte et sortie

### Contexte de discussion

<!-- quick: /context -->

| Commande | Action |
| --- | --- |
| `/context` | Voir l’utilisation |
| `/compact Keep test failures` | Résumer avec priorité |
| `/clear` | Nouvelle conversation |

### CLI non interactive

<!-- quick: claude -p "Explain git status" -->

Utilisez ce mode uniquement dans un dossier fiable. Il omet la confirmation interactive de confiance.

| Commande | Action |
| --- | --- |
| `claude -p "Explain git status"` | Afficher et quitter |
| `claude -p "Explain JSON" --output-format json` | Réponse JSON |
| `claude -p "Explain JSON" --no-session-persistence` | Sans sauvegarde locale |

:::quiz claude-code-compact
Quelle commande résume la discussion pour libérer du contexte ?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` résume et `/clear` recommence.
:::

## Liens utiles

[Claude Code référence](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Aide-mémoire des commandes Git](./git.md)
- [Aide-mémoire Markdown](./markdown.md)
- [Aide-mémoire Neovim](./neovim.md)
- [Aide-mémoire jq](./jq.md)
