---
reference: syntax
title: "Markdown Spickzettel – Syntax, Tabellen und Links | LabEx"
description: "Markdown für Überschriften, Listen, Links, Bilder und Code kopieren. GitHub-Tabellen und Aufgaben ins README einfügen."
pdfUrl: '/cheatsheets/pdf/markdown-cheatsheet.pdf'
---

# Markdown Spickzettel

> [LabEx-Übung · Git README](https://labex.io/tutorials/git-git-diff-deep-dive-387489)
>
> Markdown für Überschriften, Listen, Links, Bilder und Code kopieren. GitHub-Tabellen und Aufgaben ins README einfügen.

## Überschriften und Text

### Überschriftenebenen

<!-- quick: ## Setup -->

| Aktion | Syntax |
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

### Betonung und Maskierung

<!-- quick: **bold** -->

| Aktion | Syntax |
| --- | --- |
| Fett | `**bold**` |
| Kursiv | `*italic*` |
| Fett und kursiv | `***both***` |
| *text* | `\*text\*` |
| Trennlinie nach Leerzeile | `---` |

### Zeilenumbrüche

Backslash oder zwei Leerzeichen am Ende erzwingen einen Umbruch. Absätze durch Leerzeilen trennen.

```text
LabEx\
Docs

Setup
```

## Listen und Zitate

### Verschachtelte Listen

<!-- quick: - Linux -->

Das untergeordnete Zeichen am Textanfang des Elterneintrags ausrichten.

| Aktion | Syntax |
| --- | --- |
| Listenpunkt | `- Linux` |
| Nummerierter Eintrag | `1. Install` |
| Zitat | `> Note` |
| Unterzitat | `> > Detail` |

```text
1. Install
   - Linux
   - macOS
2. Run
```

## Links und Bilder

### README-Links

<!-- quick: [Docs](./docs/start.md) -->

| Aktion | Syntax |
| --- | --- |
| Relativer Link | `[Docs](./docs/start.md)` |
| Weblink | `[LabEx](https://labex.io)` |
| Automatischer Link | `<https://labex.io>` |
| GitHub-Überschrift | `[Setup](#setup)` |

### Alternativtext

<!-- quick: ![Map](map.png) -->

Bild in eckigen Klammern beschreiben. Bei reinem Dekor leer lassen.

| Aktion | Syntax |
| --- | --- |
| Bild | `![Map](map.png)` |
| Verlinktes Bild | `[![Map](map.png)](map.pdf)` |

:::quiz markdown-image
Was zeigt Map als PDF-Link an?

- [ ] `[Map](m.png)`
- [ ] `![Map](m.png)`
- [x] `[Map](m.pdf)`
- [ ] `<m.pdf>`

Text in eckigen Klammern, Ziel in runden.
:::

## Codeblöcke

### Backticks

<!-- quick: `git status` -->

Für wörtliche Backticks außen mehr Backticks verwenden als innen.

| Aktion | Syntax |
| --- | --- |
| Inline-Code | `` `git status` `` |
| a`b | ``` `` a`b `` ``` |
| Shell-Block beginnen | ```` ```bash ```` |
| Auf eigener Zeile schließen | ```` ``` ```` |

````text
```bash
git status
```
````

## GitHub Flavored Markdown (GFM)

### Aufgabenlisten

<!-- quick: - [ ] Test -->

| Aktion | Syntax |
| --- | --- |
| Offen | `- [ ] Test` |
| Erledigt | `- [x] Build` |
| Durchgestrichen | `~~old~~` |

### Tabellenausrichtung

<!-- quick: :---: -->

| Aktion | Syntax |
| --- | --- |
| Links | `:---` |
| Mittig | `:---:` |
| Rechts | `---:` |
| Senkrechter Strich in Zelle | `A\\|B` |

```text
| OS | Tests |
| :--- | ---: |
| Linux | 42 |
```

:::quiz markdown-align
Was richtet Zahlen rechts aus?

- [ ] `:---`
- [x] `---:`
- [ ] `:---:`
- [ ] `---`

Doppelpunkt nur rechts setzen.
:::

## Weiterführende Links

[Markdown Referenz](https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/basic-writing-and-formatting-syntax)

- [Git Befehle Spickzettel](./git.md)
- [HTML Spickzettel](./html.md)
- [Regex Spickzettel](./regex.md)
