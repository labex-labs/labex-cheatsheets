---
reference: keys
title: "tmux Cheat Sheet: Tastenkürzel und Befehle | LabEx"
description: "Teile Bereiche, wechsle Fenster und öffne deine tmux-Sitzung erneut. Drücke Ctrl+b, lass beide Tasten los und drücke die nächste. Mit PDF zum Ausdrucken."
pdfUrl: '/cheatsheets/pdf/tmux-cheatsheet.pdf'
---

# tmux Cheat Sheet

> [tmux auf LabEx üben](https://labex.io/tutorials/linux-tmux-command-with-practical-examples-422960)
>
> Lass Prozesse nach dem Trennen der SSH-Verbindung weiterlaufen.

## tmux-Tastenkürzel

### So verwendest du das Präfix

Drücke in tmux `Ctrl+b`, lass beide Tasten los und drücke dann `%` für zwei Bereiche nebeneinander. Nutze dieselbe Reihenfolge für die anderen Kürzel. Befehle mit `tmux` am Anfang gibst du in der Shell ein.

| Tastenkürzel | Aktion |
| --- | --- |
| `Ctrl+b %` | In zwei Spalten teilen |
| `Ctrl+b "` | In zwei Zeilen teilen |
| `Ctrl+b Arrow` | In Pfeilrichtung zum nächsten Bereich wechseln |
| `Ctrl+b z` | Bereich maximieren oder Layout wiederherstellen |
| `Ctrl+b c` | Fenster erstellen |
| `Ctrl+b w` | Fenster im Baum auswählen |
| `Ctrl+b d` | Sitzung verlassen und Programme weiterlaufen lassen |
| `Ctrl+b s` | Sitzung wechseln |
| `Ctrl+b [` | Zum Scrollen in den Kopiermodus wechseln |
| `Ctrl+b ]` | Letzten tmux-Puffer einfügen |
| `Ctrl+b :` | tmux-Befehlszeile öffnen |
| `Ctrl+b ?` | Tastenbelegungen anzeigen |

## Sitzungen

### Benannte Sitzung starten

<!-- quick[Neue Sitzung]: tmux new -s work -->

| Befehl | Aufgabe |
| --- | --- |
| `tmux new -s work` | Starte den Befehl außerhalb von tmux. Ersetze work durch den Projektnamen. Eine Sitzung enthält Fenster, die jeweils aus einem oder mehreren Bereichen bestehen. |

### Sitzung verlassen und Sitzungen auflisten

<!-- quick[Sitzungen auflisten]: tmux ls -->

| Befehl | Aufgabe |
| --- | --- |
| `tmux ls` | Drücke Ctrl+b und dann d. Liste die Sitzungen auf demselben Rechner mit demselben Konto auf. |

### Nach SSH-Abbruch wieder verbinden

<!-- quick[Wieder verbinden]: tmux attach -t work -->

| Befehl | Aufgabe |
| --- | --- |
| `tmux attach -t work` | Melde dich erneut per SSH an und verbinde dich auf dem entfernten Rechner mit der Sitzung. Ein Neustart beendet sie. |

### Sitzung erstellen oder fortsetzen

| Befehl | Aufgabe |
| --- | --- |
| `tmux new -As work` | Mit -A setzt tmux work fort oder erstellt die Sitzung. Innerhalb von tmux wechselst du mit Ctrl+b und dann s die Sitzung. |

### Sitzung umbenennen oder beenden

Mit `Ctrl+b` und dann `$` benennst du die Sitzung um. Speichere deine Arbeit vor `tmux kill-session -t work`. Der Befehl beendet die Sitzung und schließt alle nicht geteilten Fenster.

## Fenster

### Fenster wechseln, umbenennen und schließen

Fenster funktionieren wie Tabs. In der Statuszeile kennzeichnet `*` das aktive Fenster.

| Tastenkürzel | Aktion |
| --- | --- |
| `Ctrl+b n` | Nächstes Fenster |
| `Ctrl+b p` | Vorheriges Fenster |
| `Ctrl+b l` | Zuletzt aktives Fenster |
| `Ctrl+b 0–9` | Fenster nach Nummer auswählen |
| `Ctrl+b ,` | Fenster umbenennen |
| `Ctrl+b &` | Fenster samt Bereichen nach Bestätigung schließen |

## Bereiche teilen und anpassen

### Horizontal oder vertikal teilen

In einem Bereich öffnet `-h` rechts eine Shell. Mit `-v` teilst du anschließend die rechte Seite in zwei Zeilen.

```bash
tmux split-window -h
tmux split-window -v
```

### Bereiche wechseln, vergrößern und schließen

Drücke `Ctrl+b` und dann `:`, tippe `resize-pane -R 5` ein und bestätige mit Enter. Die Trennlinie verschiebt sich fünf Spalten nach rechts.

| Tastenkürzel | Aktion |
| --- | --- |
| `Ctrl+b o` | Zum nächsten Bereich wechseln |
| `Ctrl+b q` | Nummern einblenden und einen Bereich per Ziffer auswählen |
| `Ctrl+b Ctrl+Arrow` | Größe um eine Zeile oder Spalte ändern |
| `Ctrl+b Space` | Layouts durchschalten |
| `Ctrl+b !` | Bereich in ein neues Fenster verschieben |
| `Ctrl+b x` | Bereich nach Bestätigung schließen |

## Scrollen, suchen, kopieren und einfügen

### Im Kopiermodus zurückscrollen

| Befehl | Aufgabe |
| --- | --- |
| `tmux show-options -Awv mode-keys` | Drücke Ctrl+b und dann [. Scrolle mit den Pfeiltasten oder Bild auf und Bild ab. Mit q verlässt du den Modus. Prüfe die aktive Tastenbelegung so. |

### Mit Emacs- oder vi-Tasten kopieren

Im Kopiermodus entfällt das Präfix. Starte die Auswahl, bewege den Cursor und kopiere. Mit `Ctrl+b` und dann `]` fügst du den tmux-Puffer ein. Der Zugriff auf die Zwischenablage hängt von Terminal und Einstellungen ab.

| Aktion | Emacs | vi |
| --- | --- | --- |
| Rückwärts suchen | `Ctrl+r` | `?` |
| Auswahl starten | `Ctrl+Space` | `Space` |
| Kopieren und beenden | `Alt+w` | `Enter` |

## Konfiguration und Fehlersuche

### Maus und vi-Tasten aktivieren

Füge diese Zeilen in `~/.tmux.conf` ein, um mit der Maus zu scrollen und Bereiche auszuwählen sowie im Kopiermodus vi-Tasten zu nutzen.

```text
set -g mouse on
setw -g mode-keys vi
```

### ~/.tmux.conf neu laden

| Befehl | Aufgabe |
| --- | --- |
| `tmux source-file ~/.tmux.conf` | Führe den Befehl nach dem Speichern in einem Bereich aus, um die Änderungen ohne Neustart anzuwenden. |

### Warum reagiert Ctrl+b nicht?

Prüfe Präfix und Tastenbelegung. Gibt der erste Befehl `C-a` aus, verwende `Ctrl+a`.

```bash
tmux show-options -gv prefix
tmux list-keys -T prefix
```

:::quiz tmux-detach-1
Ein Build läuft über SSH in einem tmux-Bereich. Wie trennst du die Verbindung, ohne den Build zu stoppen?

- [ ] `Ctrl+b` `x`
- [x] `Ctrl+b` `d`
- [ ] `Ctrl+b` `&`
- [ ] `exit`

Drücke `Ctrl+b` und dann `d`. Nach der erneuten Anmeldung findest du die Sitzung mit `tmux ls`. Heißt sie `work`, setzt du sie mit `tmux attach -t work` fort.
:::

## Weiterführende Links

[tmux-Handbuch](https://man.openbsd.org/tmux.1)

- [Ubuntu Befehle Spickzettel](./linux.md)
- [Bash Befehle Spickzettel](./shell.md)
- [Vim Befehle Spickzettel](./vim.md)
- [Neovim Spickzettel](./neovim.md)
