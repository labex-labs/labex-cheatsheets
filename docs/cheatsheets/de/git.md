---
reference: commands
title: 'Git Befehle Spickzettel | LabEx'
description: 'Prüfe Änderungen vor dem Commit, vergleiche Branches und sieh dir den Verlauf an. Entferne Dateien aus der Staging Area, ohne Änderungen zu verlieren.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Git Befehle Spickzettel

> [Git-Befehle mit praktischen Labs üben](https://labex.io/de/learn/git)
>
> Nutzen Sie diesen Git Befehle Spickzettel als schnelle Referenz für tägliche Versionskontrolle. Er behandelt Repository-Setup, Staging, Commits, Branches, Merges, Rebases, Remotes, Stashes, Historie, Undo-Befehle und GitHub-Kollaboration.

## Repository-Einrichtung & Konfiguration

### Repository initialisieren: `git init`

| Befehl | Aufgabe |
| --- | --- |
| `git init` | Neues Repository initialisieren |
| `git init projekt-name` | In neuem Verzeichnis initialisieren |
| `git init --bare` | Bare Repository initialisieren (kein Arbeitsverzeichnis) |
| `git init --template=pfad` | Benutzerdefiniertes Vorlagenverzeichnis verwenden |

### Repository klonen: `git clone`

| Befehl | Aufgabe |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Klonen via HTTPS |
| `git clone git@github.com:user/repo.git` | Klonen via SSH |
| `git clone repo.git lokaler-name` | Klonen mit benutzerdefiniertem Namen |
| `git clone --depth 1 repo.git` | Flaches Klonen (nur letzter Commit) |

### Globale Konfiguration: `git config`

| Befehl | Aufgabe |
| --- | --- |
| `git config --global user.name "Ihr Name"` | Name für Commits |
| `git config --global user.email "ihre.email@example.com"` | E-Mail für Commits |
| `git config --global init.defaultBranch main` | Standardbranch |
| `git config --list` | Alle Konfigurationseinstellungen anzeigen |

### Lokale Konfiguration: `git config --local`

| Befehl | Aufgabe |
| --- | --- |
| `git config user.name "Projektname"` | Für das aktuelle Repo festlegen |
| `git config user.email "projekt@example.com"` | Projekt-spezifische E-Mail |

### Remote-Verwaltung: `git remote`

| Befehl | Aufgabe |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Remote hinzufügen |
| `git remote -v` | Alle Remotes mit URLs auflisten |
| `git remote show origin` | Detaillierte Remote-Infos anzeigen |
| `git remote rename origin upstream` | Remote umbenennen |
| `git remote remove upstream` | Remote entfernen |

### Anmeldeinformationsspeicher: `git config credential`

| Befehl | Aufgabe |
| --- | --- |
| `git config --global credential.helper cache` | Für 15 Minuten cachen |
| `git config --global credential.helper store` | Im Klartext speichern |
| `git config --global credential.helper 'cache --timeout=3600'` | Für 1 Stunde cachen |

## Repository-Informationen & Status

### Status prüfen: `git status`

<!-- quick: git status -sb -->

| Befehl | Aufgabe |
| --- | --- |
| `git status` | Vollständige Statusinformationen |
| `git status -s` | Kurzes Statusformat |
| `git status --porcelain` | Maschinenlesbares Format |
| `git status --ignored` | Ignorierte Dateien ebenfalls anzeigen |

### Unterschiede anzeigen: `git diff`

<!-- quick: git diff -->

| Befehl | Aufgabe |
| --- | --- |
| `git diff` | Änderungen im Arbeitsverzeichnis vs. Staging Area |
| `git diff --staged` | Änderungen in der Staging Area vs. letzter Commit |
| `git diff HEAD` | Alle unvermerkten Änderungen |
| `git diff datei.txt` | Änderungen in spezifischer Datei |

### Verlauf anzeigen: `git log`

<!-- quick: git log --oneline -10 -->

| Befehl | Aufgabe |
| --- | --- |
| `git log` | Voller Commit-Verlauf |
| `git log --oneline` | Kondensiertes Einzeilenformat |
| `git log -5` | Letzte 5 Commits anzeigen |
| `git log --graph --all` | Visueller Branch-Graph |

## Änderungen stagen & committen

### Dateien stagen: `git add`

| Befehl | Aufgabe |
| --- | --- |
| `git add datei.txt` | Spezifische Datei stagen |
| `git add .` | Alle Änderungen im aktuellen Verzeichnis stagen |
| `git add -A` | Alle Änderungen stagen (einschließlich Löschungen) |
| `git add *.js` | Alle JavaScript-Dateien stagen |
| `git add -p` | Interaktives Staging (Patch-Modus) |

### Änderungen committen: `git commit`

| Befehl | Aufgabe |
| --- | --- |
| `git commit -m "Füge Benutzerauthentifizierung hinzu"` | Commit mit Nachricht |
| `git commit -a -m "Dokumentation aktualisieren"` | Modifizierte Dateien stagen und committen |
| `git commit --amend` | Letzten Commit modifizieren |
| `git commit --no-edit --amend` | Amend ohne Nachrichtenänderung |

:::quiz git-commit-1
Was bewirkt `git commit -m "Nachricht"`?

- [x] Erstellt einen neuen Commit mit der angegebenen Nachricht
- [ ] Staged alle Änderungen im Arbeitsverzeichnis
- [ ] Pusht Änderungen zum Remote-Repository
- [ ] Erstellt einen neuen Branch

Der Befehl `git commit -m` erstellt einen neuen Commit mit gestagten Änderungen und speichert ihn mit der angegebenen Nachricht in der Repository-Historie. Er pusht nicht zum Remote und erstellt keine Branches.
:::

### Dateien entstagen: `git reset`

<!-- quick: git restore --staged README.md -->

| Befehl | Aufgabe |
| --- | --- |
| `git reset datei.txt` | Spezifische Datei entstagen |
| `git reset` | Alle Dateien entstagen |
| `git reset --soft HEAD~1` | Letzten Commit rückgängig machen, Änderungen gestaged behalten |
| `git reset --hard HEAD~1` | Letzten Commit rückgängig machen, Änderungen verwerfen |

### Änderungen verwerfen: `git checkout` / `git restore`

| Befehl | Aufgabe |
| --- | --- |
| `git checkout -- datei.txt` | Änderungen in Datei verwerfen (alte Syntax) |
| `git restore datei.txt` | Änderungen in Datei verwerfen (neue Syntax) |
| `git restore --staged datei.txt` | Datei entstagen (neue Syntax) |
| `git checkout .` | Alle unvermerkten Änderungen verwerfen |

## Branch-Operationen

### Branches auflisten: `git branch`

<!-- quick: git branch -a -->

| Befehl | Aufgabe |
| --- | --- |
| `git branch` | Lokale Branches auflisten |
| `git branch -a` | Alle Branches auflisten (lokal und remote) |
| `git branch -r` | Nur Remote-Branches auflisten |
| `git branch -v` | Letzten Commit auf jedem Branch anzeigen |

### Erstellen & Wechseln: `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| Befehl | Aufgabe |
| --- | --- |
| `git checkout -b feature-branch` | Neuen Branch erstellen und wechseln |
| `git switch -c feature-branch` | Neuen Branch erstellen und wechseln (neue Syntax) |
| `git checkout main` | Zu existierendem Branch wechseln |
| `git switch main` | Zu existierendem Branch wechseln (neue Syntax) |

:::quiz git-branch-1
Was bewirkt `git checkout -b feature-branch`?

- [ ] Löscht den feature-branch
- [x] Erstellt einen neuen Branch namens feature-branch und wechselt dorthin
- [ ] Führt feature-branch in den aktuellen Branch zusammen
- [ ] Zeigt die Commit-Historie von feature-branch an

Das Flag `-b` erstellt einen neuen Branch, und `checkout` wechselt dorthin. Dieser Befehl kombiniert beide Operationen: Erstellen des Branches und sofortiges Wechseln dorthin.
:::

### Branches zusammenführen: `git merge`

| Befehl | Aufgabe |
| --- | --- |
| `git merge feature-branch` | feature-branch in den aktuellen Branch mergen |
| `git merge --no-ff feature-branch` | Merge-Commit erzwingen |
| `git merge --squash feature-branch` | Commits vor dem Mergen zusammenfassen (Squash) |

### Branches löschen: `git branch -d`

| Befehl | Aufgabe |
| --- | --- |
| `git branch -d feature-branch` | Gemergten Branch löschen |
| `git branch -D feature-branch` | Nicht gemergten Branch zwangsweise löschen |
| `git push origin --delete feature-branch` | Remote-Branch löschen |

## Remote-Repository-Operationen

### Updates holen: `git fetch`

<!-- quick: git fetch origin -->

| Befehl | Aufgabe |
| --- | --- |
| `git fetch` | Vom Standard-Remote holen |
| `git fetch origin` | Von spezifischem Remote holen |
| `git fetch --all` | Von allen Remotes holen |
| `git fetch origin main` | Spezifischen Branch holen |

### Änderungen ziehen: `git pull`

| Befehl | Aufgabe |
| --- | --- |
| `git pull` | Vom verfolgten Branch ziehen |
| `git pull origin main` | Von spezifischem Remote-Branch ziehen |
| `git pull --rebase` | Mit Rebase statt Merge ziehen |
| `git pull --ff-only` | Nur Fast-Forward, keine Merge-Commits |

:::quiz git-pull-1
Was ist der Unterschied zwischen `git fetch` und `git pull`?

- [ ] Es gibt keinen Unterschied; sie tun dasselbe
- [ ] git fetch pusht Änderungen, git pull lädt Änderungen herunter
- [x] git fetch lädt Änderungen herunter, ohne sie zusammenzuführen, git pull lädt herunter und führt sie zusammen
- [ ] git fetch funktioniert mit lokalen Repos, git pull funktioniert mit Remote-Repos

`git fetch` lädt Änderungen vom Remote-Repository herunter, führt sie aber nicht in Ihren aktuellen Branch zusammen. `git pull` führt beide Operationen aus: Es holt die Änderungen und führt sie dann in Ihren aktuellen Branch zusammen.
:::

### Änderungen pushen: `git push`

| Befehl | Aufgabe |
| --- | --- |
| `git push` | Zum verfolgten Branch pushen |
| `git push origin main` | Zu spezifischem Remote-Branch pushen |
| `git push -u origin feature` | Pushen und Upstream-Tracking einrichten |
| `git push --force-with-lease` | Sicher erzwingen (Force Push) |

:::quiz git-push-1
Was bewirkt `git push -u origin feature`?

- [ ] Löscht den feature-Branch vom Remote
- [ ] Zieht Änderungen vom feature-Branch
- [ ] Führt den feature-Branch in main zusammen
- [x] Pusht den feature-Branch zu origin und richtet das Tracking ein

Das Flag `-u` (oder `--set-upstream`) pusht den Branch zum Remote-Repository und richtet das Tracking ein, sodass zukünftige `git push`- und `git pull`-Befehle wissen, welchen Remote-Branch sie verwenden sollen.
:::

### Remote-Branches verfolgen: `git branch --track`

| Befehl | Aufgabe |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Tracking einrichten |
| `git checkout -b lokaler-branch origin/remote-branch` | Remote-Branch verfolgen |

## Stashing & Temporäre Speicherung

### Änderungen stashen: `git stash`

| Befehl | Aufgabe |
| --- | --- |
| `git stash` | Aktuelle Änderungen stashen |
| `git stash save "Arbeit an Feature X in Bearbeitung"` | Stash mit Nachricht |
| `git stash -u` | Untracked Dateien einschließen |
| `git stash --keep-index` | Nur ungestagte Änderungen stashen |

### Stashes auflisten: `git stash list`

<!-- quick: git stash list -->

| Befehl | Aufgabe |
| --- | --- |
| `git stash list` | Alle Stashes anzeigen |
| `git stash show` | Änderungen im neuesten Stash anzeigen |
| `git stash show stash@{1}` | Änderungen in spezifischem Stash anzeigen |

### Stashes anwenden: `git stash apply`

| Befehl | Aufgabe |
| --- | --- |
| `git stash apply` | Neuesten Stash anwenden |
| `git stash apply stash@{1}` | Spezifischen Stash anwenden |
| `git stash pop` | Anwenden und neuesten Stash entfernen |
| `git stash drop` | Neuesten Stash löschen |
| `git stash branch neuer-branch stash@{1}` | Branch aus Stash erstellen |
| `git stash clear` | Alle Stashes löschen |

:::quiz git-stash-1
Was ist der Unterschied zwischen `git stash apply` und `git stash pop`?

- [ ] git stash apply entfernt den Stash, git stash pop behält ihn
- [x] git stash apply behält den Stash, git stash pop entfernt ihn nach dem Anwenden
- [ ] git stash apply funktioniert mit Remote-Repos, git stash pop funktioniert lokal
- [ ] Es gibt keinen Unterschied; sie tun dasselbe

`git stash apply` stellt die gestashten Änderungen wieder her, behält den Stash aber in der Stash-Liste. `git stash pop` wendet den Stash an und entfernt ihn dann aus der Stash-Liste, was nützlich ist, wenn Sie den Stash nicht mehr benötigen.
:::

## Historie & Log-Analyse

### Commit-Historie anzeigen: `git log`

| Befehl | Aufgabe |
| --- | --- |
| `git log --oneline --graph --all` | Visuelle Branch-Historie |
| `git log --author="Max Mustermann"` | Commits eines bestimmten Autors |
| `git log --since="2 weeks ago"` | Neueste Commits |
| `git log --grep="bug fix"` | Commit-Nachrichten durchsuchen |

### Blame & Annotation: `git blame`

| Befehl | Aufgabe |
| --- | --- |
| `git blame datei.txt` | Zeilenweise Autorenschaft anzeigen |
| `git blame -L 10,20 datei.txt` | Spezifische Zeilen anzeigen |
| `git annotate datei.txt` | Alternative zu blame |

### Repository durchsuchen: `git grep`

| Befehl | Aufgabe |
| --- | --- |
| `git grep "funktion"` | Nach Text in verfolgten Dateien suchen |
| `git grep -n "TODO"` | Suche mit Zeilennummern |
| `git grep --cached "bug"` | Suche in gestagten Dateien |

### Commit-Details anzeigen: `git show`

| Befehl | Aufgabe |
| --- | --- |
| `git show` | Details des neuesten Commits anzeigen |
| `git show HEAD~1` | Vorherigen Commit anzeigen |
| `git show abc123` | Spezifischen Commit anhand des Hashs anzeigen |
| `git show --stat` | Commit mit Statistik anzeigen |

## Änderungen rückgängig machen & Historie bearbeiten

### Commits rückgängig machen: `git revert`

| Befehl | Aufgabe |
| --- | --- |
| `git revert HEAD` | Letzten Commit rückgängig machen |
| `git revert abc123` | Spezifischen Commit rückgängig machen |
| `git revert HEAD~3..HEAD` | Commit-Bereich rückgängig machen |
| `git revert --no-commit abc123` | Rückgängig machen ohne automatischen Commit |

### Historie zurücksetzen: `git reset`

| Befehl | Aufgabe |
| --- | --- |
| `git reset --soft HEAD~1` | Commit rückgängig machen, Änderungen gestaged behalten |
| `git reset --mixed HEAD~1` | Commit und Staging rückgängig machen |
| `git reset --hard HEAD~1` | Commit, Staging und Arbeitsverzeichnis rückgängig machen |

### Interaktives Rebase: `git rebase -i`

| Befehl | Aufgabe |
| --- | --- |
| `git rebase -i HEAD~3` | Interaktives Rebase der letzten 3 Commits |
| `git rebase -i main` | Aktuellen Branch auf main rebasen |
| `git rebase --continue` | Nach Behebung von Konflikten fortfahren |
| `git rebase --abort` | Rebase-Vorgang abbrechen |

### Cherry-pick: `git cherry-pick`

| Befehl | Aufgabe |
| --- | --- |
| `git cherry-pick abc123` | Spezifischen Commit auf den aktuellen Branch anwenden |
| `git cherry-pick abc123..def456` | Commit-Bereich anwenden |
| `git cherry-pick -n abc123` | Cherry-pick ohne Commit |

## Konfliktlösung

### Merge-Konflikte: Lösungsprozess

| Befehl | Aufgabe |
| --- | --- |
| `git status` | Konfliktdateien prüfen |
| `git add gelöste-datei.txt` | Konflikt als gelöst markieren |
| `git commit` | Merge abschließen |
| `git merge --abort` | Merge abbrechen und zum vorherigen Zustand zurückkehren |

### Merge-Tools: `git mergetool`

| Befehl | Aufgabe |
| --- | --- |
| `git mergetool` | Standard-Merge-Tool starten |
| `git config --global merge.tool vimdiff` | Standard-Merge-Tool festlegen |
| `git mergetool --tool=meld` | Spezifisches Tool für diesen Merge verwenden |

### Konfliktmarker: Das Format verstehen

Interpretation der Konfliktmarker von Git in Dateien.

```text
<<<<<<< HEAD
Inhalt des aktuellen Branches
=======
Inhalt des eingehenden Branches
>>>>>>> feature-branch
```

Nachdem die Datei zur Lösung bearbeitet wurde:

```bash
git add konfliktbehaftete-datei.txt
git commit
```

### Diff-Tools: `git difftool`

| Befehl | Aufgabe |
| --- | --- |
| `git difftool` | Diff-Tool für Änderungen starten |
| `git config --global diff.tool vimdiff` | Standard-Diff-Tool festlegen |

## Tagging & Releases

### Tags erstellen: `git tag`

| Befehl | Aufgabe |
| --- | --- |
| `git tag v1.0` | Leichtgewichtigen Tag erstellen |
| `git tag -a v1.0 -m "Version 1.0 Release"` | Annotierten Tag erstellen |
| `git tag -a v1.0 abc123` | Spezifischen Commit taggen |
| `git tag -s v1.0` | Signierten Tag erstellen |

### Tags auflisten & anzeigen: `git tag -l`

| Befehl | Aufgabe |
| --- | --- |
| `git tag` | Alle Tags auflisten |
| `git tag -l "v1.*"` | Tags anzeigen, die einem Muster entsprechen |
| `git show v1.0` | Tag-Details anzeigen |

### Tags pushen: `git push --tags`

| Befehl | Aufgabe |
| --- | --- |
| `git push origin v1.0` | Spezifischen Tag pushen |
| `git push --tags` | Alle Tags pushen |
| `git push origin --tags` | Alle Tags zu einem spezifischen Remote pushen |

### Tags löschen: `git tag -d`

| Befehl | Aufgabe |
| --- | --- |
| `git tag -d v1.0` | Lokalen Tag löschen |
| `git push origin --delete tag v1.0` | Remote-Tag löschen |
| `git push origin :refs/tags/v1.0` | Alternative Lösch-Syntax |

## Git Konfiguration & Aliase

### Konfiguration anzeigen: `git config --list`

| Befehl | Aufgabe |
| --- | --- |
| `git config --list` | Alle Konfigurationseinstellungen anzeigen |
| `git config --global --list` | Nur globale Einstellungen anzeigen |
| `git config --local --list` | Nur Repository-spezifische Einstellungen anzeigen |
| `git config user.name` | Spezifische Einstellung anzeigen |

### Aliase erstellen: `git config alias`

| Befehl | Aufgabe |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Erweiterte Aliase: Komplexe Befehle

| Befehl | Aufgabe |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Editor-Konfiguration: `git config core.editor`

| Befehl | Aufgabe |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Performance & Optimierung

### Repository-Wartung: `git gc`

| Befehl | Aufgabe |
| --- | --- |
| `git gc` | Standard-Garbage Collection |
| `git gc --aggressive` | Gründlichere Optimierung |
| `git gc --auto` | Nur bei Bedarf ausführen |
| `git fsck` | Repository-Integrität prüfen |

### Umgang mit großen Dateien: `git lfs`

| Befehl | Aufgabe |
| --- | --- |
| `git lfs install` | LFS im Repository installieren |
| `git lfs track "*.pdf"` | PDF-Dateien mit LFS verfolgen |
| `git lfs ls-files` | Von LFS verfolgte Dateien auflisten |
| `git lfs migrate import --include="*.zip"` | Bestehende Dateien migrieren |

### Flache Klone: Reduzierung der Repository-Größe

| Befehl | Aufgabe |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Nur letzter Commit |
| `git clone --depth 10 repo.git` | Letzte 10 Commits |
| `git fetch --unshallow` | Flaches Klon in volles Klon umwandeln |

### Sparse Checkout: Arbeiten mit Unterverzeichnissen

Prüft nur bestimmte Teile großer Repositories aus.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Sparse Checkout anwenden
git read-tree -m -u HEAD
```

## Git Installation & Einrichtung

### Paketmanager: `apt`, `yum`, `brew`

| Befehl | Aufgabe |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS mit Homebrew |
| `winget install Git.Git` | Windows mit winget |

### Herunterladen & Installieren: Offizielle Installer

| Befehl | Aufgabe |
| --- | --- |
| `git --version` | Installation überprüfen |
| `which git` | Pfad zur Git-Ausführungsdatei anzeigen |

Herunterladen von [git-scm.com](https://git-scm.com/downloads)

### Ersteinrichtung: Benutzerkonfiguration

| Befehl | Aufgabe |
| --- | --- |
| `git config --global user.name "Ihr Vollständiger Name"` | Name für Commits |
| `git config --global user.email "ihre.email@example.com"` | E-Mail für Commits |
| `git config --global init.defaultBranch main` | Standardbranch |
| `git config --global pull.rebase false` | Merge-Verhalten festlegen |

## Git Workflows & Best Practices

### Feature Branch Workflow

| Befehl | Aufgabe |
| --- | --- |
| `git checkout main` | Vom main Branch starten |
| `git pull origin main` | Neueste Änderungen holen |
| `git checkout -b feature/user-auth` | Feature Branch erstellen |
| `git push -u origin feature/user-auth` | Feature Branch pushen |

### Git Flow: Strukturiertes Branching-Modell

| Befehl | Aufgabe |
| --- | --- |
| `git flow init` | Git Flow initialisieren |
| `git flow feature start neues-feature` | Feature starten |
| `git flow feature finish neues-feature` | Feature beenden |
| `git flow release start 1.0.0` | Release Branch starten |

### Commit-Nachrichten-Konventionen

| Befehl | Aufgabe |
| --- | --- |
| `git commit -m "feat(auth): Benutzer-Login-Funktionalität hinzufügen"` | feat |
| `git commit -m "fix(api): Null-Pointer-Exception beheben"` | fix |
| `git commit -m "docs(readme): Installationsanweisungen aktualisieren"` | docs |
| `git commit -m "refactor(utils): Datumsformatierung vereinfachen"` | refactor |

`<type>(<scope>): <subject>`

### Atomare Commits: Best Practices

| Befehl | Aufgabe |
| --- | --- |
| `git add -p` | Änderungen interaktiv stagen |
| `git commit -m "Validierung zum E-Mail-Feld hinzufügen"` | Spezifische Änderung |

```bash
# Vermeiden: git commit -m "Kram beheben" # Zu vage
# Gut:  git commit -m "Regex-Muster für E-Mail-Validierung korrigieren"
```

## Fehlerbehebung & Wiederherstellung

### Reflog: Wiederherstellungswerkzeug

| Befehl | Aufgabe |
| --- | --- |
| `git reflog` | Referenzprotokoll anzeigen |
| `git reflog show HEAD` | HEAD-Bewegungen anzeigen |
| `git checkout abc123` | Verlorenen Commit wiederherstellen |
| `git branch recovery-branch abc123` | Branch aus verlorenem Commit erstellen |

### Beschädigtes Repository: Reparatur

| Befehl | Aufgabe |
| --- | --- |
| `git fsck --full` | Repository-Integrität prüfen |
| `git fsck --unreachable` | Unerreichbare Objekte finden |
| `git ls-files --stage` | Index prüfen |

### Authentifizierungsprobleme

| Befehl | Aufgabe |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | HTTPS-Adresse des Remotes setzen |
| `ssh-add ~/.ssh/id_rsa` | SSH-Schlüssel zum Agenten hinzufügen |
| `git config --global credential.helper manager-core` | Windows Credential Manager |

### Performance-Probleme: Debugging

| Befehl | Aufgabe |
| --- | --- |
| `git count-objects -vH` | Repository-Größe anzeigen |
| `git log --oneline \| wc -l` | Gesamtanzahl der Commits zählen |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Anzahl der Branches zählen |

## Relevante Links

- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [DevOps Spickzettel](./devops.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Ansible Spickzettel](./ansible.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [JavaScript Spickzettel](./javascript.md)
- [Markdown Spickzettel](./markdown.md)
- [Claude Code Spickzettel](./claude-code.md)
