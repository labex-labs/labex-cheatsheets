---
reference: syntax
title: 'Python Spickzettel | LabEx'
description: 'Python-Programmierung lernen mit diesem umfassenden Spickzettel. Schnelle Referenz für Python-Syntax, Datenstrukturen, Funktionen, Klassen, Bibliotheken und Best Practices für Python-Entwickler.'
pdfUrl: '/cheatsheets/pdf/python-cheatsheet.pdf'
---

# Python Spickzettel

> [Besuchen Sie Python Cheat Sheet](https://pythoncheatsheet.org/)
>
> Für umfassende Python-Referenzmaterialien, Syntaxbeispiele und detaillierte Dokumentationen besuchen Sie bitte [pythoncheatsheet.org](https://pythoncheatsheet.org/). Diese unabhängige Seite bietet umfangreiche Python-Spickzettel, die wesentliche Befehle, Konzepte und Best Practices für Python-Entwickler abdecken.

## Python-Grundlagen

### Werte und Sammlungen

| Aufgabe | Syntax |
| --- | --- |
| Ganzzahl | `age = 25` |
| Zeichenkette | `name = "Alice"` |
| Liste | `items = [1, 2, 3]` |
| Dictionary | `user = {"name": "Alice"}` |

### Häufige Aufgaben

| Aufgabe | Syntax |
| --- | --- |
| Anzahl der Elemente | `len(items)` |
| Erstes Element | `items[0]` |
| Letztes Element | `items[-1]` |
| Teilliste | `items[:2]` |
| Element anhängen | `items.append(4)` |
| Schlüssel abfragen | `user.get("name")` |
| Werte durchlaufen | `for x in items: print(x)` |
| Positive Werte filtern | `[x for x in items if x > 0]` |

### Funktionen

| Aufgabe | Syntax |
| --- | --- |
| Funktion definieren | `def square(x): return x * x` |
| Funktion aufrufen | `square(4)` |
| Anonyme Funktion | `lambda x: x * x` |
| Nach Länge sortieren | `sorted(names, key=len)` |

## Relevante Links

- [Pandas Spickzettel](./pandas.md)
- [JavaScript Spickzettel](./javascript.md)
- [Git Spickzettel](./git.md)
- [Linux Spickzettel](./linux.md)
- [Shell Spickzettel](./shell.md)
- [Webentwicklung Spickzettel](./web-development.md)
- [Data Science Spickzettel](./datascience.md)
- [Docker Spickzettel](./docker.md)
- [Regex Spickzettel](./regex.md)
