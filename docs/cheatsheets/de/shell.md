---
reference: commands
title: 'Bash Befehle Spickzettel | LabEx'
description: 'Wechsle Verzeichnisse und suche Dateien nach Namen oder Inhalt. Kombiniere Bash-Befehle mit Pipes und Umleitungen.'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Bash Befehle Spickzettel

> [Bash-Befehle mit praktischen Labs üben](https://labex.io/de/learn/shell)
>
> Nutzen Sie diesen Bash Befehle Spickzettel als schnelle Shell-Referenz: Dateien und Verzeichnisse, Navigation, Berechtigungen, Suche, Textverarbeitung, Pipes, Umleitung, Prozessverwaltung, Verlauf, Aliase, Variablen, Schleifen, Funktionen und Automatisierung.

## Datei- & Verzeichnisoperationen

### Dateien auflisten: `ls`

<!-- quick: ls -la -->

| Befehl | Aufgabe |
| --- | --- |
| `ls` | Dateien im aktuellen Verzeichnis auflisten |
| `ls -l` | Mit detaillierten Informationen auflisten |
| `ls -a` | Versteckte Dateien anzeigen |
| `ls -lh` | Mit menschenlesbaren Dateigrößen auflisten |
| `ls -lt` | Nach Änderungszeit sortieren |

### Dateien erstellen: `touch`

| Befehl | Aufgabe |
| --- | --- |
| `touch neue_datei.txt` | Eine neue Datei erstellen |
| `touch datei1.txt datei2.txt datei3.txt` | Mehrere Dateien erstellen |
| `touch vorhandene_datei.txt` | Zeitstempel der vorhandenen Datei aktualisieren |

### Verzeichnisse erstellen: `mkdir`

| Befehl | Aufgabe |
| --- | --- |
| `mkdir mein_verzeichnis` | Ein Verzeichnis erstellen |
| `mkdir -p eltern/kind/enkel` | Verschachtelte Verzeichnisse erstellen |
| `mkdir verz1 verz2 verz3` | Mehrere Verzeichnisse erstellen |

### Dateien kopieren: `cp`

| Befehl | Aufgabe |
| --- | --- |
| `cp quelle.txt ziel.txt` | Eine Datei kopieren |
| `cp -r quelle_verz ziel_verz` | Verzeichnis rekursiv kopieren |
| `cp -i datei1.txt datei2.txt` | Mit Bestätigungsaufforderung kopieren |
| `cp -p original.txt kopie.txt` | Dateiattribute beibehalten |

### Verschieben/Umbenennen: `mv`

| Befehl | Aufgabe |
| --- | --- |
| `mv alter_name.txt neuer_name.txt` | Eine Datei umbenennen |
| `mv datei.txt /pfad/zum/verzeichnis/` | Datei in Verzeichnis verschieben |
| `mv datei1 datei2 datei3 ziel_verzeichnis/` | Mehrere Dateien verschieben |

### Dateien löschen: `rm`

| Befehl | Aufgabe |
| --- | --- |
| `rm datei.txt` | Eine Datei löschen |
| `rm -r verzeichnis/` | Verzeichnis und Inhalt löschen |
| `rm -f datei.txt` | Ohne Bestätigung erzwingen |
| `rm -i *.txt` | Interaktives Löschen (jede bestätigen) |

## Navigation & Pfadverwaltung

### Aktuelles Verzeichnis: `pwd`

<!-- quick: pwd -->

| Befehl | Aufgabe |
| --- | --- |
| `pwd` | Den Pfad des aktuellen Arbeitsverzeichnisses ausgeben. |

```bash
# Aktuelles Verzeichnis anzeigen
pwd
# Beispielausgabe:
/home/benutzer/dokumente
```

### Verzeichnis wechseln: `cd`

<!-- quick: cd - -->

| Befehl | Aufgabe |
| --- | --- |
| `cd ~` | Zum Home-Verzeichnis wechseln |
| `cd ..` | Zum Elternverzeichnis wechseln |
| `cd -` | Zum vorherigen Verzeichnis wechseln |
| `cd /pfad/zum/verzeichnis` | Zu einem bestimmten Verzeichnis wechseln |

:::quiz shell-cd-1
Was bewirkt `cd ~`?

- [x] Wechselt in das Home-Verzeichnis
- [ ] Wechselt in das Root-Verzeichnis
- [ ] Wechselt in das Elternverzeichnis
- [ ] Erstellt ein neues Verzeichnis

Das Symbol `~` ist eine Abkürzung für das Home-Verzeichnis. `cd ~` navigiert zu Ihrem Home-Verzeichnis, was äquivalent zu `cd $HOME` oder `cd /home/benutzername` ist.
:::

### Verzeichnisstruktur: `tree`

| Befehl | Aufgabe |
| --- | --- |
| `tree` | Verzeichnisbaum anzeigen |
| `tree -L 2` | Tiefe auf 2 Ebenen begrenzen |
| `tree -d` | Nur Verzeichnisse anzeigen |

## Textverarbeitung & Suche

### Dateien anzeigen: `cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| Befehl | Aufgabe |
| --- | --- |
| `cat datei.txt` | Gesamte Datei anzeigen |
| `less datei.txt` | Datei seitenweise anzeigen |
| `head datei.txt` | Erste 10 Zeilen anzeigen |
| `tail datei.txt` | Letzte 10 Zeilen anzeigen |
| `tail -n 20 datei.txt` | Letzte 20 Zeilen anzeigen |
| `tail -f protokoll.txt` | Dateiänderungen verfolgen (nützlich für Logs) |

### In Dateien suchen: `grep`

<!-- quick: grep -n 'TODO' README.md -->

| Befehl | Aufgabe |
| --- | --- |
| `grep "muster" datei.txt` | Nach Muster in Datei suchen |
| `grep -i "muster" datei.txt` | Suche ohne Berücksichtigung der Groß-/Kleinschreibung |
| `grep -r "muster" verzeichnis/` | Rekursiv in Verzeichnissen suchen |
| `grep -n "muster" datei.txt` | Zeilennummern anzeigen |
| `grep -c "muster" datei.txt` | Übereinstimmende Zeilen zählen |

:::quiz shell-grep-1
Was bewirkt `grep -r "muster" verzeichnis/`?

- [ ] Sucht nur in der aktuellen Datei
- [x] Sucht rekursiv in allen Dateien im Verzeichnis
- [ ] Ersetzt das Muster in Dateien
- [ ] Löscht Dateien, die das Muster enthalten

Die Option `-r` bewirkt, dass grep rekursiv alle Dateien und Unterverzeichnisse durchsucht. Dies ist nützlich, um Textmuster in einer gesamten Verzeichnisstruktur zu finden.
:::

### Dateien finden: `find`

<!-- quick: find . -type f -name '*.sh' -->

| Befehl | Aufgabe |
| --- | --- |
| `find . -name "*.txt"` | Dateien nach Namen finden |
| `find . -type f -name "konfig*"` | Dateien nach Typ finden |
| `find . -type d -name "backup"` | Verzeichnisse finden |
| `find . -mtime -7` | Dateien finden, die in den letzten 7 Tagen geändert wurden |
| `find . -name "*.log" -delete` | Finden und Befehl ausführen |

### Textmanipulation: `sed` / `awk` / `sort`

| Befehl | Aufgabe |
| --- | --- |
| `sed 's/alt/neu/g' datei.txt` | Text in Datei ersetzen |
| `awk '{print $1, $3}' datei.txt` | Spezifische Spalten extrahieren |
| `sort datei.txt` | Dateiinhalt sortieren |
| `sort datei.txt \| uniq` | Doppelte Zeilen entfernen |
| `cat datei.txt \| tr ' ' '\n' \| sort \| uniq -c` | Worthäufigkeit zählen |

## Dateiberechtigungen & Eigentümerschaft

### Berechtigungen anzeigen: `ls -l`

| Befehl | Aufgabe |
| --- | --- |
| `ls -l` | Detaillierte Datei- und Eigentümerberechtigungen anzeigen. |

```bash
# Detaillierte Dateiinformationen anzeigen
ls -l
# Beispielausgabe:
# -rw-r--r-- 1 benutzer gruppe 1024 Jan 1 12:00 datei.txt
# d = Verzeichnis, r = lesen, w = schreiben, x = ausführen
```

### Berechtigungen ändern: `chmod`

| Befehl | Aufgabe |
| --- | --- |
| `chmod +x script.sh` | Ausführungsberechtigung für den Besitzer geben |
| `chmod 755 datei.txt` | Spezifische Berechtigungen setzen (755) |
| `chmod go-w datei.txt` | Schreibberechtigung für Gruppe/Andere entfernen |
| `chmod -R 644 verzeichnis/` | Rekursive Berechtigungsänderung |

:::quiz shell-chmod-1
Was setzt `chmod 755 datei.txt`?

- [ ] Lesen, Schreiben, Ausführen für alle Benutzer
- [ ] Lesen und Schreiben für den Besitzer, Lesen für andere
- [x] Lesen, Schreiben, Ausführen für den Besitzer; Lesen, Ausführen für Gruppe und andere
- [ ] Nur Lesen für alle Benutzer

`chmod 755` setzt die Berechtigungen wie folgt: Besitzer = 7 (rwx), Gruppe = 5 (r-x), andere = 5 (r-x). Dies ist eine übliche Berechtigungseinstellung für ausführbare Dateien und Verzeichnisse.
:::

### Eigentümerschaft ändern: `chown` / `chgrp`

| Befehl | Aufgabe |
| --- | --- |
| `chown neuer_eigentuemer datei.txt` | Eigentümer ändern |
| `chown neuer_eigentuemer:neue_gruppe datei.txt` | Eigentümer und Gruppe ändern |
| `chgrp neue_gruppe datei.txt` | Nur Gruppe ändern |
| `chown -R benutzer:gruppe verzeichnis/` | Rekursive Eigentümeränderung |

### Berechtigungszahlen

| Befehl | Aufgabe |
| --- | --- |
| `755 = rwxr-xr-x` | Verständnis der numerischen Berechtigungsnotation. |

```text
# Berechnungsformel:
# 4 = lesen (r), 2 = schreiben (w), 1 = ausführen (x)
# 755 = rwxr-xr-x (Besitzer: rwx, Gruppe: r-x, andere: r-x)
# 644 = rw-r--r-- (Besitzer: rw-, Gruppe: r--, andere: r--)
# 777 = rwxrwxrwx (volle Berechtigungen für alle)
# 600 = rw------- (Besitzer: rw-, Gruppe: ---, andere: ---)
```

## Prozessverwaltung

### Prozesse anzeigen: `ps` / `top` / `htop`

| Befehl | Aufgabe |
| --- | --- |
| `ps` | Prozesse für den aktuellen Benutzer anzeigen |
| `ps aux` | Alle Prozesse mit Details anzeigen |
| `ps -ef --forest` | Prozesse im Baumformat anzeigen |
| `top` | Interaktiver Prozess-Viewer |
| `htop` | Verbesserter Prozess-Viewer (falls verfügbar) |

### Hintergrundjobs: `&` / `jobs` / `fg` / `bg`

| Befehl | Aufgabe |
| --- | --- |
| `befehl &` | Befehl im Hintergrund ausführen |
| `jobs` | Aktive Jobs auflisten |
| `fg %1` | Job in den Vordergrund holen |
| `bg %1` | Job in den Hintergrund senden |
| `Ctrl+Z` | Aktuellen Prozess anhalten |

### Prozesse beenden: `kill` / `killall`

| Befehl | Aufgabe |
| --- | --- |
| `kill 1234` | Prozess nach PID beenden |
| `kill -9 1234` | Prozess erzwingen |
| `killall firefox` | Alle Prozesse mit Namen beenden |
| `kill -TERM 1234` | Spezifisches Signal senden |

### Systemüberwachung: `free` / `df` / `du`

| Befehl | Aufgabe |
| --- | --- |
| `free -h` | Speichernutzung anzeigen |
| `df -h` | Festplattenspeicher anzeigen |
| `du -sh verzeichnis/` | Verzeichnisgröße anzeigen |
| `du -h --max-depth=1 \| sort -hr` | Größte Verzeichnisse anzeigen |

## Eingabe-/Ausgabe-Umleitung

### Umleitung: `>` / `>>` / `<`

| Befehl | Aufgabe |
| --- | --- |
| `befehl > ausgabe.txt` | Ausgabe in Datei umleiten (überschreiben) |
| `befehl >> ausgabe.txt` | Ausgabe an Datei anhängen |
| `befehl > ausgabe.txt 2>&1` | Ausgabe und Fehler umleiten |
| `befehl > /dev/null` | Ausgabe verwerfen |

```bash
# Ausgabe in Datei umleiten (überschreiben)
befehl > ausgabe.txt
# Ausgabe an Datei anhängen
befehl >> ausgabe.txt
# Eingabe von Datei umleiten
befehl < eingabe.txt
# Ausgabe und Fehler umleiten
befehl > ausgabe.txt 2>&1
# Ausgabe verwerfen
befehl > /dev/null
```

:::quiz shell-redirect-1
Was ist der Unterschied zwischen `>` und `>>` bei der Shell-Umleitung?

- [ ] `>` hängt an, `>>` überschreibt
- [x] `>` überschreibt die Datei, `>>` hängt an die Datei an
- [ ] `>` leitet stdout um, `>>` leitet stderr um
- [ ] Es gibt keinen Unterschied

Der Operator `>` überschreibt die Zieldatei, falls sie existiert, während `>>` die Ausgabe am Ende der Datei anhängt. Verwenden Sie `>>`, wenn Sie vorhandene Inhalte beibehalten möchten.
:::

### Pipes: `|`

| Befehl | Aufgabe |
| --- | --- |
| `befehl1 \| befehl2` | Grundlegende Pipe-Verwendung |
| `cat datei.txt \| grep "muster" \| sort \| uniq` | Mehrere Pipes |
| `ps aux \| wc -l` | Zeilenanzahl der Ausgabe |
| `ls -la \| less` | Lange Ausgabe seitenweise anzeigen |

### Tee: `tee`

| Befehl | Aufgabe |
| --- | --- |
| `befehl \| tee ausgabe.txt` | Ausgabe speichern und anzeigen |
| `befehl \| tee -a ausgabe.txt` | An Datei anhängen |
| `befehl \| tee datei1.txt datei2.txt` | Mehrere Ausgaben |

### Here Documents: `<<`

Mehrzeilige Eingabe für Befehle bereitstellen.

```bash
# Datei mit Here Document erstellen
cat << EOF > datei.txt
Zeile 1
Zeile 2
Zeile 3
EOF
# E-Mail mit Here Document senden
mail benutzer@beispiel.com << EOF
Betreff: Test
Dies ist eine Testnachricht.
EOF
```

## Variablen & Umgebung

### Variablen: Zuweisung & Verwendung

| Befehl | Aufgabe |
| --- | --- |
| `name="Alice"` | Shell-Variablen erstellen und verwenden. |

```bash
# Variablen zuweisen (keine Leerzeichen um =)
name="John"
anzahl=42
# Variablen verwenden
echo $name
echo "Hallo, $name"
echo "Anzahl: ${anzahl}"
# Befehlssubstitution
aktuelles_verzeichnis=$(pwd)
heutiges_datum=$(date +%Y-%m-%d)
```

### Umgebungsvariablen: `export` / `env`

| Befehl | Aufgabe |
| --- | --- |
| `env` | Alle Umgebungsvariablen anzeigen |
| `unset MEINE_VAR` | Variable entfernen |

```bash
# Variable in die Umgebung exportieren
export PATH="/neu/pfad:$PATH"
export MEINE_VAR="wert"
# Alle Umgebungsvariablen anzeigen
env
# Spezifische Variable anzeigen
echo $HOME
echo $PATH
# Variable entfernen
unset MEINE_VAR
```

### Spezielle Variablen

| Befehl | Aufgabe |
| --- | --- |
| `$0` | Skriptname |
| `$1, $2, $3...` | Erstes, zweites, drittes Argument |
| `$#` | Anzahl der Argumente |
| `$@` | Alle Argumente als separate Wörter |
| `$*` | Alle Argumente als ein Wort |
| `$?` | Exit-Status des letzten Befehls |
| `$$` | Aktuelle Shell-PID |
| `$!` | PID des letzten Hintergrundbefehls |

### Parameter-Expansion

| Befehl | Aufgabe |
| --- | --- |
| `${name:-Guest}` | Fortgeschrittene Techniken zur Variablenmanipulation. |

```bash
# Standardwerte
${var:-standard}  # Standardwert verwenden, wenn var leer ist
${var:=standard}  # var auf Standardwert setzen, wenn leer
# String-Manipulation
${var#muster}   # Kürzeste Übereinstimmung vom Anfang entfernen
${var##muster}  # Längste Übereinstimmung vom Anfang entfernen
${var%muster}   # Kürzeste Übereinstimmung vom Ende entfernen
${var%%muster}  # Längste Übereinstimmung vom Ende entfernen
```

## Skripting-Grundlagen

### Skriptstruktur

| Befehl | Aufgabe |
| --- | --- |
| `chmod +x script.sh` | Skript ausführbar machen |
| `./script.sh` | Skript ausführen |

```bash
#!/bin/bash
# Dies ist ein Kommentar
# Variablen
begruessung="Hallo, Welt!"
benutzer=$(whoami)
# Ausgabe
echo $begruessung
echo "Aktueller Benutzer: $benutzer"
# Skript ausführbar machen:
chmod +x script.sh
# Skript ausführen:
./script.sh
```

### Bedingte Anweisungen: `if`

| Befehl | Aufgabe |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | Steuerung des Skriptflusses mit Bedingungen. |

```bash
#!/bin/bash
if [ -f "datei.txt" ]; then
    echo "Datei existiert"
elif [ -d "verzeichnis" ]; then
    echo "Verzeichnis existiert"
else
    echo "Keines von beiden existiert"
fi
# String-Vergleich
if [ "$USER" = "root" ]; then
    echo "Als Root ausgeführt"
fi
# Numerischer Vergleich
if [ $anzahl -gt 10 ]; then
    echo "Anzahl ist größer als 10"
fi
```

### Schleifen: `for` / `while`

| Befehl | Aufgabe |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | Befehle mithilfe von Schleifen wiederholen. |

```bash
#!/bin/bash
# For-Schleife mit Bereich
for i in {1..5}; do
    echo "Zahl: $i"
done
# For-Schleife mit Dateien
for datei in *.txt; do
    echo "Verarbeite: $datei"
done
# While-Schleife
anzahl=1
while [ $anzahl -le 5 ]; do
    echo "Anzahl: $anzahl"
    anzahl=$((anzahl + 1))
done
```

### Funktionen

| Befehl | Aufgabe |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | Wiederverwendbare Codeblöcke erstellen. |

```bash
#!/bin/bash
# Funktion definieren
begruessen() {
    local name=$1
    echo "Hallo, $name!"
}
# Funktion mit Rückgabewert
addiere_zahlen() {
    local summe=$(($1 + $2))
    echo $summe
}
# Funktionen aufrufen
begruessen "Alice"
ergebnis=$(addiere_zahlen 5 3)
echo "Summe: $ergebnis"
```

## Netzwerk- & Systembefehle

### Netzwerkbefehle

| Befehl | Aufgabe |
| --- | --- |
| `ping -c 4 google.com` | Nur 4 Pakete senden |
| `dig google.com` | Netzwerkkonfiguration |
| `ip addr show` | IP-Adressen anzeigen |
| `ip route show` | Routing-Tabelle anzeigen |

```bash
# Netzwerkverbindung testen
ping google.com
ping -c 4 google.com  # Nur 4 Pakete senden
# DNS-Abfrage
nslookup google.com
dig google.com
# Netzwerkkonfiguration
ip addr show  # IP-Adressen anzeigen
ip route show # Routing-Tabelle anzeigen
# Dateien herunterladen
wget https://example.com/datei.txt
curl -O https://example.com/datei.txt
```

### Systeminformationen: `uname` / `whoami` / `date`

| Befehl | Aufgabe |
| --- | --- |
| `uname -a` | Alle Systeminfos |
| `uname -r` | Kernel-Version |
| `hostname` | Computername |
| `whoami` | Aktueller Benutzername |
| `id` | Benutzer-ID und Gruppen |
| `date` | Aktuelles Datum/Uhrzeit |
| `date +%Y-%m-%d` | Benutzerdefiniertes Format |
| `uptime` | Systemlaufzeit |

### Archiv & Komprimierung: `tar` / `zip`

| Befehl | Aufgabe |
| --- | --- |
| `tar -czf archiv.tar.gz verzeichnis/` | Tar-Archiv erstellen |
| `tar -xzf archiv.tar.gz` | Tar-Archiv extrahieren |
| `zip -r archiv.zip verzeichnis/` | Zip-Archiv erstellen |
| `unzip archiv.zip` | Zip-Archiv extrahieren |

```bash
# Tar-Archiv erstellen
tar -czf archiv.tar.gz verzeichnis/
# Tar-Archiv extrahieren
tar -xzf archiv.tar.gz
# Zip-Archiv erstellen
zip -r archiv.zip verzeichnis/
# Zip-Archiv extrahieren
unzip archiv.zip
# Archivinhalt anzeigen
tar -tzf archiv.tar.gz
unzip -l archiv.zip
```

### Dateiübertragung: `scp` / `rsync`

| Befehl | Aufgabe |
| --- | --- |
| `scp datei.txt benutzer@server:/pfad/zum/ziel` | Datei auf entfernten Server kopieren |
| `scp benutzer@server:/pfad/zur/datei.txt .` | Von entferntem Server kopieren |
| `rsync -avz lokales_verz/ benutzer@server:/entferntes_verz/` | Verzeichnisse synchronisieren (lokal zu remote) |
| `rsync -avz --delete lokales_verz/ benutzer@server:/entferntes_verz/` | Synchronisieren mit Löschen (Spiegeln) |

## Befehlshistorie & Tastenkürzel

### Befehlshistorie: `history`

| Befehl | Aufgabe |
| --- | --- |
| `history` | Befehlshistorie anzeigen |
| `history 10` | Letzte 10 Befehle anzeigen |
| `!!` | Vorherigen Befehl ausführen |
| `!123` | Befehl nach Nummer ausführen |
| `!ls` | Letzten Befehl ausführen, der mit 'ls' beginnt |
| `Ctrl+R` | Interaktive Suche in der Historie |

### Historie-Expansion

| Befehl | Aufgabe |
| --- | --- |
| `!$` | Letztes Argument des vorherigen Befehls |
| `!^` | Erstes Argument des vorherigen Befehls |
| `!*` | Alle Argumente des vorherigen Befehls |
| `cd !$` | Wechselt zu /sehr/langer/pfad/zur/datei.txt |

```bash
# Argumente des letzten Befehls
!$    # Letztes Argument des vorherigen Befehls
!^    # Erstes Argument des vorherigen Befehls
!*    # Alle Argumente des vorherigen Befehls
# Beispielverwendung:
ls /sehr/langer/pfad/zur/datei.txt
cd !$  # Wechselt zu /sehr/langer/pfad/zur/datei.txt
```

### Tastenkürzel

| Befehl | Aufgabe |
| --- | --- |
| `Ctrl+A` | Zum Zeilenanfang bewegen |
| `Ctrl+E` | Zum Zeilenende bewegen |
| `Ctrl+F` | Ein Zeichen vorwärts bewegen |
| `Ctrl+B` | Ein Zeichen rückwärts bewegen |
| `Alt+F` | Ein Wort vorwärts bewegen |
| `Alt+B` | Ein Wort rückwärts bewegen |
| `Ctrl+U` | Zeile vor dem Cursor löschen |
| `Ctrl+K` | Zeile nach dem Cursor löschen |
| `Ctrl+W` | Wort vor dem Cursor löschen |
| `Ctrl+Y` | Zuletzt gelöschten Text einfügen |
| `Ctrl+C` | Aktuellen Befehl unterbrechen |
| `Ctrl+Z` | Aktuellen Befehl suspendieren |
| `Ctrl+D` | Shell beenden oder EOF |

## Befehlskombinationen & Tipps

### Nützliche Befehlskombinationen

| Befehl | Aufgabe |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/alt/neu/g' {} \;` | Text in mehreren Dateien finden und ersetzen |
| `du -ah . \| sort -rh \| head -10` | Größte Dateien im aktuellen Verzeichnis finden |
| `tail -f /var/log/syslog \| grep "FEHLER"` | Log-Datei auf bestimmtes Muster überwachen |
| `ls -1 \| wc -l` | Dateien in einem Verzeichnis zählen |
| `cp datei.txt datei.txt.backup.$(date +%Y%m%d-%H%M%S)` | Backup mit Zeitstempel erstellen |

### Aliase & Funktionen

| Befehl | Aufgabe |
| --- | --- |
| `alias ll='ls -la'` | Verknüpfungen für häufig verwendete Befehle erstellen. |

```bash
# Aliase erstellen (zu ~/.bashrc hinzufügen)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# Alle Aliase anzeigen
alias
# Persistente Aliase in ~/.bashrc erstellen:
echo "alias meinbefehl='langer befehl hier'" >>
~/.bashrc
source ~/.bashrc
```

### Jobsteuerung & Screen-Sitzungen

| Befehl | Aufgabe |
| --- | --- |
| `nohup langlaufender_befehl &` | Befehl im Hintergrund starten |
| `screen -S meine_sitzung` | Screen-Sitzung starten |
| `screen -r meine_sitzung` | Erneut mit Screen verbinden |
| `screen -ls` | Screen-Sitzungen auflisten |
| `tmux new -s meine_sitzung` | Alternative: tmux |

```bash
# Befehl im Hintergrund starten
nohup langlaufender_befehl &
# Screen-Sitzung starten
screen -S meine_sitzung
# Von Screen trennen: Strg+A dann D
# Erneut mit Screen verbinden
screen -r meine_sitzung
# Screen-Sitzungen auflisten
screen -ls
# Alternative: tmux
tmux new -s meine_sitzung
# Trennen: Strg+B dann D
tmux attach -t meine_sitzung
```

### Systemwartung

| Befehl | Aufgabe |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | Paketlisten aktualisieren (Ubuntu/Debian) |
| `dpkg -l \| grep paket_name` | Nach installierten Paketen suchen |

```bash
# Festplattennutzung prüfen
df -h
du -sh /*
# Speichernutzung prüfen
free -h
cat /proc/meminfo
# Laufende Dienste prüfen
systemctl status dienst_name
systemctl list-units --type=service
# Paketlisten aktualisieren (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# Nach installierten Paketen suchen
dpkg -l | grep paket_name
```

## Relevante Links

- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [tmux Cheat Sheet](./tmux.md)
- [Red Hat Enterprise Linux Spickzettel](./rhel.md)
- [Git Spickzettel](./git.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Ansible Spickzettel](./ansible.md)
- [DevOps Spickzettel](./devops.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
- [PowerShell-Befehle Spickzettel](./powershell.md)
- [jq Spickzettel](./jq.md)
