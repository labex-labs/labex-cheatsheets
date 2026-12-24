---
reference: commands
title: "Claude Code Spickzettel – CLI und Slash-Befehle | LabEx"
description: "Claude Code für Planung, Berechtigungen, CLAUDE.md, Sitzungen, Kontext und JSON-Ausgabe bedienen."
pdfUrl: '/cheatsheets/pdf/claude-code-cheatsheet.pdf'
---

# Claude Code Spickzettel

> [LabEx-Übung · Claude Code](https://labex.io/tutorials/online-claude-code-playground-656100)
>
> Claude Code für Planung, Berechtigungen, CLAUDE.md, Sitzungen, Kontext und JSON-Ausgabe bedienen.

## Claude Code CLI

### Terminal

<!-- quick: claude --help -->

Optionen mit 2.1.311 geprüft. Verfügbare Befehle mit `claude --help` im Terminal und `/help` in der Sitzung anzeigen.

| Befehl | Aktion |
| --- | --- |
| `claude --version` | Version |
| `claude --help` | CLI-Optionen |
| `claude` | Interaktive Sitzung |
| `claude "Explain README.md"` | Mit Anfrage starten |

### Im Terminal fortsetzen

<!-- quick: claude --continue -->

| Befehl | Aktion |
| --- | --- |
| `claude --continue` | Letzte Sitzung im Verzeichnis |
| `claude --resume` | Sitzung auswählen |
| `claude --resume docs-fix` | Nach Name |

## Slash-Befehle

### Sitzungssteuerung

<!-- quick: /help -->

| Befehl | Aktion |
| --- | --- |
| `/help` | Verfügbare Befehle |
| `/rename docs-fix` | Sitzung benennen |
| `/branch` | Gespräch verzweigen |
| `/resume` | Gespräch fortsetzen |
| `/exit` | Beenden |

### Modell und Status

| Befehl | Aktion |
| --- | --- |
| `/model` | Modellwahl |
| `/status` | Konto und Verbindung |
| `/usage` | Nutzung und Limits |
| `/doctor` | Setup prüfen |

:::quiz claude-code-resume
Wie die letzte Sitzung hier ohne Namen fortsetzen?

- [ ] `claude --help`
- [x] `claude --continue`
- [ ] `claude --version`
- [ ] `claude --resume docs-fix`

`claude -c` = `claude --continue`.
:::

## Anweisungen und Rechte

### CLAUDE.md

<!-- quick: /init -->

| Befehl | Aktion |
| --- | --- |
| `/init` | Projektanweisungen anlegen |
| `/memory` | Speicherdateien prüfen |
| `/permissions` | Werkzeugrechte verwalten |

### Planung und Prüfung

<!-- quick: claude --permission-mode plan -->

| Befehl | Aktion |
| --- | --- |
| `claude --permission-mode plan` | Terminal · Planmodus |
| `/plan` | Sitzung · planen |
| `/diff` | Sitzung · Änderungen prüfen |

:::quiz claude-code-rules
Wo lassen sich Werkzeugrechte prüfen?

- [ ] `/plan`
- [ ] `/diff`
- [x] `/permissions`
- [ ] `/model`

`/permissions` -> `allow`, `ask`, `deny`.
:::

## Kontext und Ausgabe

### Gesprächskontext

<!-- quick: /context -->

| Befehl | Aktion |
| --- | --- |
| `/context` | Belegung prüfen |
| `/compact Keep test failures` | Gezielt zusammenfassen |
| `/clear` | Neues Gespräch |

### Nicht interaktive CLI

<!-- quick: claude -p "Explain git status" -->

Nur in vertrauenswürdigen Ordnern verwenden. Die interaktive Vertrauensabfrage entfällt.

| Befehl | Aktion |
| --- | --- |
| `claude -p "Explain git status"` | Ausgeben und beenden |
| `claude -p "Explain JSON" --output-format json` | JSON-Antworthülle |
| `claude -p "Explain JSON" --no-session-persistence` | Sitzung lokal nicht speichern |

:::quiz claude-code-compact
Was fasst das Gespräch zusammen und schafft Kontextplatz?

- [ ] `/clear`
- [ ] `/context`
- [ ] `/exit`
- [x] `/compact`

`/compact` fasst zusammen, `/clear` startet neu.
:::

## Weiterführende Links

[Claude Code Referenz](https://code.claude.com/docs/en/cli-reference) · [/help · Claude Code](https://code.claude.com/docs/en/commands)

- [Git Befehle Spickzettel](./git.md)
- [Markdown Spickzettel](./markdown.md)
- [Neovim Spickzettel](./neovim.md)
- [jq Spickzettel](./jq.md)
