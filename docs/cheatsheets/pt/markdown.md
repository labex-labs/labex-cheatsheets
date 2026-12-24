---
reference: syntax
title: "Guia rápido de Markdown: Sintaxe, tabelas e links | LabEx"
description: "Copie a sintaxe Markdown de títulos, listas, links, imagens e código. Adicione tabelas e tarefas ao README no GitHub."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Guia rápido de Markdown

> [Laboratório LabEx · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Copie a sintaxe Markdown de títulos, listas, links, imagens e código. Adicione tabelas e tarefas ao README no GitHub.

## Títulos e texto

### Níveis de título

<!-- quick: ## Setup -->

| Ação | Sintaxe |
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

### Ênfase e escapes

<!-- quick: **bold** -->

| Ação | Sintaxe |
| --- | --- |
| Negrito | `**bold**` |
| Itálico | `*italic*` |
| Negrito e itálico | `***both***` |
| *text* | `\*text\*` |
| Divisória após linha vazia | `---` |

### Quebras de linha

Termine com uma barra invertida ou dois espaços para forçar a quebra. Separe parágrafos com uma linha vazia.

```text
LabEx\
Docs

Setup
```

## Listas e citações

### Listas aninhadas

<!-- quick: - Linux -->

Alinhe o marcador filho ao início do texto do item pai.

| Ação | Sintaxe |
| --- | --- |
| Marcador | `- Linux` |
| Item numerado | `1. Install` |
| Citação | `> Note` |
| Citação aninhada | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## Links e imagens

### Links do README

<!-- quick: [Docs](./docs/start.md) -->

| Ação | Sintaxe |
| --- | --- |
| Link relativo | `[Docs](./docs/start.md)` |
| Link da web | `[LabEx](https://labex.io)` |
| Link automático | `<https://labex.io>` |
| Título no GitHub | `[Setup](#setup)` |

### Texto alternativo

<!-- quick: ![Map](map.png) -->

Descreva a imagem entre colchetes. Se for decorativa, deixe o texto vazio.

| Ação | Sintaxe |
| --- | --- |
| Imagem | `![Map](map.png)` |
| Imagem com link | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Qual mostra Map como link para um PDF?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

Texto entre colchetes e destino entre parênteses.
:::

## Blocos de código

### Crases

<!-- quick: `git status` -->

Para mostrar crases, envolva o texto com uma sequência maior de crases.

| Ação | Sintaxe |
| --- | --- |
| Código em linha | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| Abrir bloco de shell | ```` ```bash ```` |
| Fechar em linha própria | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### Listas de tarefas

<!-- quick: - [ ] Test -->

| Ação | Sintaxe |
| --- | --- |
| Pendente | `- [ ] Test` |
| Concluída | `- [x] Build` |
| Tachado | `~~old~~` |

### Alinhamento de tabelas

<!-- quick: :---: -->

| Ação | Sintaxe |
| --- | --- |
| Esquerda | `:---` |
| Centro | `:---:` |
| Direita | `---:` |
| Barra vertical na célula | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
Como alinhar números à direita?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

Use dois-pontos só à direita.
:::

## Links relacionados

[Markdown referência](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Folha de consulta de comandos Git](./git.md)
- [Folha de Dicas de HTML](./html.md)
- [Guia rápido de expressões regulares](./regex.md)
