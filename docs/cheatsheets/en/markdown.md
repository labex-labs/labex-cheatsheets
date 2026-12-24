---
reference: syntax
title: "Markdown Cheat Sheet: Syntax, Tables & Links | LabEx"
description: "Copy Markdown syntax for headings, lists, links, images and code blocks. Build a README with GitHub tables, task lists and escaped pipes."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Markdown Cheat Sheet

> [LabEx lab · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Copy Markdown syntax for headings, lists, links, images and code blocks. Build a README with GitHub tables, task lists and escaped pipes.

## Headings and text

### Heading levels

<!-- quick: ## Setup -->

| Task | Syntax |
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

### Emphasis and escapes

<!-- quick: **bold** -->

| Task | Syntax |
| --- | --- |
| Bold | `**bold**` |
| Italic | `*italic*` |
| Bold italic | `***both***` |
| *text* | `\*text\*` |
| Divider after a blank line | `---` |

### Line breaks

End a line with a backslash or two spaces for a hard break. Leave an empty line between paragraphs.

```text
LabEx\
Docs

Setup
```

## Lists and quotes

### Nested lists

<!-- quick: - Linux -->

Align a child marker with the first character of the parent text.

| Task | Syntax |
| --- | --- |
| Bullet | `- Linux` |
| Numbered item | `1. Install` |
| Quote | `> Note` |
| Nested quote | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## Links and images

### README links

<!-- quick: [Docs](./docs/start.md) -->

| Task | Syntax |
| --- | --- |
| Relative link | `[Docs](./docs/start.md)` |
| Web link | `[LabEx](https://labex.io)` |
| Autolink | `<https://labex.io>` |
| GitHub heading | `[Setup](#setup)` |

### Alt text

<!-- quick: ![Map](map.png) -->

Describe the image in brackets. Use an empty label for a purely decorative image.

| Task | Syntax |
| --- | --- |
| Image | `![Map](map.png)` |
| Clickable image | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Which displays the word Map as a link to a PDF?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

The label goes in brackets and the destination in parentheses.
:::

## Code blocks

### Backticks

<!-- quick: `git status` -->

To display backticks literally, wrap the span in a longer run of backticks.

| Task | Syntax |
| --- | --- |
| Inline code | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| Open a shell block | ```` ```bash ```` |
| Close on its own line | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### Task lists

<!-- quick: - [ ] Test -->

| Task | Syntax |
| --- | --- |
| Open | `- [ ] Test` |
| Done | `- [x] Build` |
| Strikethrough | `~~old~~` |

### Table alignment

<!-- quick: :---: -->

| Task | Syntax |
| --- | --- |
| Left | `:---` |
| Center | `:---:` |
| Right | `---:` |
| Literal pipe in a cell | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
Which marker right-aligns numbers?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

Put a colon only on the right edge of the separator.
:::

## Relevant Links

[Markdown reference](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Git Commands Cheat Sheet](./git.md)
- [HTML Cheat Sheet](./html.md)
- [Regex Cheat Sheet](./regex.md)
