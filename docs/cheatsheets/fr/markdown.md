---
reference: syntax
title: "Aide-mémoire Markdown : Syntaxe, tableaux et liens | LabEx"
description: "Copiez la syntaxe Markdown des titres, listes, liens, images et blocs de code. Ajoutez tableaux et tâches au README sur GitHub."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Aide-mémoire Markdown

> [TP LabEx · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Copiez la syntaxe Markdown des titres, listes, liens, images et blocs de code. Ajoutez tableaux et tâches au README sur GitHub.

## Titres et texte

### Niveaux de titre

<!-- quick: ## Setup -->

| Action | Syntaxe |
| --- | --- |
| H1 | `# Project` |
| H2 | `## Setup` |
| H3 | `### Linux` |
| H6 | `###### Note` |

:::quiz markdown-heading
H2 (ATX) = ?

- [ ] `# Setup`
- [ ] `Setup`
- [ ] `### Setup`
- [x] `## Setup`

H1 = `# Setup`, H2 = `## Setup`, H3 = `### Setup`.
:::

### Emphase et échappement

<!-- quick: **bold** -->

| Action | Syntaxe |
| --- | --- |
| Gras | `**bold**` |
| Italique | `*italic*` |
| Gras italique | `***both***` |
| *text* | `\*text\*` |
| Séparateur après ligne vide | `---` |

### Sauts de ligne

Terminez par une barre oblique inverse ou deux espaces pour forcer un saut. Laissez une ligne vide entre paragraphes.

```text
LabEx\
Docs

Setup
```

## Listes et citations

### Listes imbriquées

<!-- quick: - Linux -->

Alignez la puce enfant sur la première lettre du texte parent.

| Action | Syntaxe |
| --- | --- |
| Puce | `- Linux` |
| Élément numéroté | `1. Install` |
| Citation | `> Note` |
| Citation imbriquée | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## Liens et images

### Liens du README

<!-- quick: [Docs](./docs/start.md) -->

| Action | Syntaxe |
| --- | --- |
| Lien relatif | `[Docs](./docs/start.md)` |
| Lien web | `[LabEx](https://labex.io)` |
| Lien automatique | `<https://labex.io>` |
| Titre GitHub | `[Setup](#setup)` |

### Texte alternatif

<!-- quick: ![Map](map.png) -->

Décrivez l’image entre crochets. Laissez le texte vide pour une image décorative.

| Action | Syntaxe |
| --- | --- |
| Image | `![Map](map.png)` |
| Image cliquable | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Quel lien affiche Map et ouvre un PDF ?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

Libellé entre crochets et cible entre parenthèses.
:::

## Blocs de code

### Accents graves

<!-- quick: `git status` -->

Pour afficher des accents graves, entourez le texte d’une suite plus longue.

| Action | Syntaxe |
| --- | --- |
| Code en ligne | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| Ouvrir un bloc shell | ```` ```bash ```` |
| Fermer sur une ligne | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### Listes de tâches

<!-- quick: - [ ] Test -->

| Action | Syntaxe |
| --- | --- |
| À faire | `- [ ] Test` |
| Terminé | `- [x] Build` |
| Barré | `~~old~~` |

### Alignement des tableaux

<!-- quick: :---: -->

| Action | Syntaxe |
| --- | --- |
| Gauche | `:---` |
| Centre | `:---:` |
| Droite | `---:` |
| Barre verticale littérale | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
Quel marqueur aligne à droite ?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

Placez les deux-points uniquement à droite.
:::

## Liens utiles

[Markdown référence](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Aide-mémoire des commandes Git](./git.md)
- [Feuille de triche HTML](./html.md)
- [Aide-mémoire des expressions régulières](./regex.md)
