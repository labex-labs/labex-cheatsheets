---
reference: commands
title: "Conda Spickzettel – Umgebungen und Pakete | LabEx"
description: "Conda-Umgebungen anlegen, Python-Version wählen, Pakete installieren, environment.yml exportieren und Revisionen wiederherstellen."
pdfUrl: '/cheatsheets/pdf/conda-cheatsheet.pdf'
---

# Conda Spickzettel

> [LabEx-Übung · Conda](https://labex.io/tutorials/python-python-virtual-environments-633669)
>
> Conda-Umgebungen anlegen, Python-Version wählen, Pakete installieren, environment.yml exportieren und Revisionen wiederherstellen.

## Conda-Umgebungen

### Anlegen und auflisten

<!-- quick: conda create -n demo python=3.12 -->

| Befehl | Aktion |
| --- | --- |
| `conda --version` | Conda CLI |
| `conda create -n demo python=3.12` | demo + Python 3.12.x |
| `conda env list` | * = aktiv |
| `conda info` | Plattform und Pfade |

### Aktivieren oder ausführen

<!-- quick: conda activate demo -->

| Befehl | Aktion |
| --- | --- |
| `conda activate demo` | Zu demo wechseln |
| `python -c "import sys; print(sys.executable)"` | Python-Pfad |
| `conda deactivate` | Umgebung verlassen |
| `conda run -n demo python -V` | Ohne Aktivierung |

:::quiz conda-run
Wie die Python-Version in demo ohne Wechsel prüfen?

- [ ] `conda activate demo`
- [ ] `conda list -n demo`
- [x] `conda run -n demo python -V`
- [ ] `conda --version`

`conda run -n demo` + `python -V`.
:::

## Pakete und Kanäle

### Vorab prüfen

<!-- quick: conda install -n demo numpy --dry-run -->

| Befehl | Aktion |
| --- | --- |
| `conda config --show channels` | Kanalreihenfolge |
| `conda search -c conda-forge numpy` | Mit conda-forge |
| `conda install -n demo numpy --dry-run` | Änderungen anzeigen |

### Installieren und aktualisieren

<!-- quick: conda install -n demo numpy pandas -->

| Befehl | Aktion |
| --- | --- |
| `conda install -n demo numpy pandas` | Gemeinsam installieren |
| `conda list -n demo` | Installierte Pakete |
| `conda update -n demo numpy` | NumPy aktualisieren |
| `conda remove -n demo pandas --dry-run` | Entfernung simulieren |

:::quiz conda-preview
Welche Option simuliert die Installation?

- [ ] `--quiet`
- [x] `--dry-run`
- [ ] `--yes`
- [ ] `--offline`

`conda install -n demo numpy --dry-run`
:::

## Export und Neuaufbau

### environment.yml

<!-- quick: conda env export -n demo --from-history > environment.yml -->

Für andere Systeme angeforderte Pakete nutzen. Vor dem Teilen lokale Pfade und verfügbare Builds prüfen.

| Befehl | Aktion |
| --- | --- |
| `conda env export -n demo --from-history > environment.yml` | Angeforderte Pakete |
| `conda env export -n demo > full.yml` | Vollständiges YAML |
| `conda env create -n copy -f environment.yml` | copy erstellen |
| `conda env update -n copy -f environment.yml` | copy aktualisieren |

### Gleiche Plattform

<!-- quick: conda list -n demo --explicit > specs.txt -->

| Befehl | Aktion |
| --- | --- |
| `conda list -n demo --explicit > specs.txt` | Exakte Conda-Builds |
| `conda create -n replica --file specs.txt` | Pakete wiederherstellen |

Die explizite Liste enthält Conda-Builds. Reine pip-Pakete separat erfassen.

## Versionsverlauf

### Zurücksetzen

<!-- quick: conda list -n demo --revisions -->

| Befehl | Aktion |
| --- | --- |
| `conda list -n demo --revisions` | Revision suchen |
| `conda install -n demo --revision 1 --dry-run` | Revision 1 simulieren |
| `conda install -n demo --revision 1` | Falls vorhanden zurücksetzen |

:::quiz conda-share
Welche Option lässt automatische Abhängigkeiten weg?

- [ ] `--explicit`
- [ ] `--offline`
- [ ] `--revisions`
- [x] `--from-history`

Es gelten explizite Anforderungen aus dem Verlauf.
:::

## Weiterführende Links

[Conda Referenz](https://docs.conda.io/projects/conda/en/stable/user-guide/tasks/manage-environments.html)

- [Python Spickzettel](./python.md)
- [Data Science Spickzettel](./datascience.md)
- [NumPy Spickzettel](./numpy.md)
