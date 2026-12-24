---
reference: syntax
title: "Guía rápida de Markdown: Sintaxis, tablas y enlaces | LabEx"
description: "Copia la sintaxis Markdown para títulos, listas, enlaces, imágenes y código. Añade tablas y tareas al README de GitHub."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Guía rápida de Markdown

> [Laboratorio LabEx · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Copia la sintaxis Markdown para títulos, listas, enlaces, imágenes y código. Añade tablas y tareas al README de GitHub.

## Títulos y texto

### Niveles de título

<!-- quick: ## Setup -->

| Acción | Sintaxis |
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

### Énfasis y escapes

<!-- quick: **bold** -->

| Acción | Sintaxis |
| --- | --- |
| Negrita | `**bold**` |
| Cursiva | `*italic*` |
| Negrita cursiva | `***both***` |
| *text* | `\*text\*` |
| Divisor tras línea vacía | `---` |

### Saltos de línea

Termina con una barra invertida o dos espacios para forzar el salto. Separa párrafos con una línea vacía.

```text
LabEx\
Docs

Setup
```

## Listas y citas

### Listas anidadas

<!-- quick: - Linux -->

Alinea la viñeta secundaria con la primera letra del texto superior.

| Acción | Sintaxis |
| --- | --- |
| Viñeta | `- Linux` |
| Elemento numerado | `1. Install` |
| Cita | `> Note` |
| Cita anidada | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## Enlaces e imágenes

### Enlaces del README

<!-- quick: [Docs](./docs/start.md) -->

| Acción | Sintaxis |
| --- | --- |
| Enlace relativo | `[Docs](./docs/start.md)` |
| Enlace web | `[LabEx](https://labex.io)` |
| Enlace automático | `<https://labex.io>` |
| Título de GitHub | `[Setup](#setup)` |

### Texto alternativo

<!-- quick: ![Map](map.png) -->

Describe la imagen entre corchetes. Deja el texto vacío si es decorativa.

| Acción | Sintaxis |
| --- | --- |
| Imagen | `![Map](map.png)` |
| Imagen con enlace | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
¿Cuál muestra Map como enlace a un PDF?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

Texto entre corchetes y destino entre paréntesis.
:::

## Bloques de código

### Acentos graves

<!-- quick: `git status` -->

Para mostrar acentos graves, usa más acentos graves alrededor.

| Acción | Sintaxis |
| --- | --- |
| Código en línea | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| Abrir bloque de shell | ```` ```bash ```` |
| Cerrar en línea propia | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### Listas de tareas

<!-- quick: - [ ] Test -->

| Acción | Sintaxis |
| --- | --- |
| Pendiente | `- [ ] Test` |
| Hecho | `- [x] Build` |
| Tachado | `~~old~~` |

### Alineación de tablas

<!-- quick: :---: -->

| Acción | Sintaxis |
| --- | --- |
| Izquierda | `:---` |
| Centro | `:---:` |
| Derecha | `---:` |
| Barra vertical literal | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
¿Qué marcador alinea cifras a la derecha?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

Pon dos puntos solo a la derecha.
:::

## Enlaces relacionados

[Markdown referencia](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Hoja de trucos de comandos Git](./git.md)
- [Hoja de Trucos de HTML](./html.md)
- [Guía rápida de expresiones regulares](./regex.md)
