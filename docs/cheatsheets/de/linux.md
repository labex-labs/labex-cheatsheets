---
reference: commands
title: 'Ubuntu Befehle Spickzettel | LabEx'
description: 'Finde Dateien unter Ubuntu, prüfe die Festplatten- und Speicherauslastung und sieh dir laufende Prozesse und Systemprotokolle an.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Ubuntu Befehle Spickzettel

> [Weitere Ubuntu- und Linux-Befehle erkunden](https://linux-commands.labex.io/)
>
> Nutzen Sie diesen Ubuntu Befehle Spickzettel als praktische Referenz für Linux-Administration. Er behandelt Systeminformationen, Dateien, Berechtigungen, Benutzer, apt-Pakete, systemd-Dienste, Prozesse, Netzwerk, Speicher, Logs, Firewall-Grundlagen und Sicherheitsupdates.

## Systeminformationen & Status

### Systeminformationen: `uname`

<!-- quick: uname -a -->

| Befehl | Aufgabe |
| --- | --- |
| `uname` | Kernelnamen anzeigen |
| `uname -a` | Alle Systeminformationen anzeigen |
| `uname -r` | Kernelversion anzeigen |
| `uname -m` | Architektur anzeigen |
| `uname -o` | Betriebssystem anzeigen |

### Hardwareinformationen: `lscpu`, `lsblk`

| Befehl | Aufgabe |
| --- | --- |
| `lscpu` | CPU-Informationen |
| `lsblk` | Blockgeräte (Festplatten, Partitionen) |
| `free -h` | Speicherinformationen |
| `df -h` | Festplattennutzung nach Dateisystem |

### Systemlaufzeit: `uptime`

<!-- quick: uptime -->

| Befehl | Aufgabe |
| --- | --- |
| `uptime` | Systemlaufzeit und Last |
| `uptime -p` | Detailliertere Laufzeitanzeige |
| `uptime -s` | Laufzeit seit einem bestimmten Datum anzeigen |

### Aktuelle Benutzer: `who`, `w`

| Befehl | Aufgabe |
| --- | --- |
| `who` | Angemeldete Benutzer anzeigen |
| `w` | Detaillierte Benutzerinformationen mit Aktivitäten |
| `whoami` | Aktuellen Benutzernamen anzeigen |
| `last` | Anmeldehistorie anzeigen |

### Umgebungsvariablen: `env`

| Befehl | Aufgabe |
| --- | --- |
| `env` | Alle Umgebungsvariablen anzeigen |
| `echo $HOME` | Spezifische Variable anzeigen |
| `export PATH=$PATH:/new/path` | Umgebungsvariable setzen |
| `echo $PATH` | PATH-Variable anzeigen |

### Datum & Uhrzeit: `date`, `timedatectl`

| Befehl | Aufgabe |
| --- | --- |
| `date` | Aktuelles Datum und Uhrzeit |
| `date MMddhhmmyyyy` | Systemzeit einstellen (als root) |
| `timedatectl` | Zeitzoneninformationen |
| `timedatectl set-timezone America/New_York` | Zeitzone einstellen |

## Datei- & Verzeichnisoperationen

### Dateien auflisten: `ls`

<!-- quick: ls -lah -->

| Befehl | Aufgabe |
| --- | --- |
| `ls` | Dateien im aktuellen Verzeichnis auflisten |
| `ls -l` | Detaillierte Auflistung mit Berechtigungen |
| `ls -la` | Versteckte Dateien anzeigen |
| `ls -lh` | Dateigrößen in menschenlesbarem Format |
| `ls -lt` | Nach Änderungszeit sortieren |

### Verzeichnisse navigieren: `cd`, `pwd`

| Befehl | Aufgabe |
| --- | --- |
| `cd` | Zum Home-Verzeichnis wechseln |
| `cd /path/to/directory` | Zu einem bestimmten Verzeichnis wechseln |
| `cd ..` | Eine Ebene nach oben wechseln |
| `pwd` | Aktuelles Verzeichnis anzeigen |
| `cd -` | Zum vorherigen Verzeichnis wechseln |

:::quiz linux-cd-pwd-1
Welcher Befehl zeigt das aktuelle Arbeitsverzeichnis an?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

Der Befehl `pwd` (print working directory) zeigt den vollständigen Pfad des aktuellen Verzeichnisses an, in dem Sie sich befinden.
:::

### Erstellen & Entfernen: `mkdir`, `rmdir`, `rm`

| Befehl | Aufgabe |
| --- | --- |
| `mkdir newdir` | Verzeichnis erstellen |
| `mkdir -p path/to/nested/dir` | Verschachtelte Verzeichnisse erstellen |
| `rmdir dirname` | Leeres Verzeichnis entfernen |
| `rm filename` | Datei entfernen |
| `rm -rf dirname` | Verzeichnis rekursiv entfernen |

### Dateiinhalt anzeigen: `cat`, `less`, `head`, `tail`

| Befehl | Aufgabe |
| --- | --- |
| `cat filename` | Gesamte Datei anzeigen |
| `less filename` | Datei mit Paginierung anzeigen |
| `head filename` | Erste 10 Zeilen anzeigen |
| `tail filename` | Letzte 10 Zeilen anzeigen |
| `tail -f logfile` | Dateiänderungen in Echtzeit verfolgen |

### Kopieren & Verschieben: `cp`, `mv`

| Befehl | Aufgabe |
| --- | --- |
| `cp source.txt destination.txt` | Datei kopieren |
| `cp -r sourcedir/ destdir/` | Verzeichnis rekursiv kopieren |
| `mv oldname.txt newname.txt` | Datei verschieben/umbenennen |
| `mv file.txt /path/to/destination/` | In ein anderes Verzeichnis verschieben |
| `cp -p file.txt backup.txt` | Kopieren mit Beibehaltung von Attributen |

### Dateien finden: `find`, `locate`

<!-- quick: find . -name '*.log' -->

| Befehl | Aufgabe |
| --- | --- |
| `find /path -name "filename"` | Nach Namen suchen |
| `find /path -mtime -7` | Dateien finden, die in den letzten 7 Tagen geändert wurden |
| `find /path -type f -name "*.txt"` | Nach Dateityp suchen |
| `locate filename` | Dateien schnell lokalisieren (erfordert aktualisierte Datenbank) |
| `find /path -name "*.log" -exec rm {} \;` | Finden und Befehl ausführen |

### Dateiberechtigungen: `chmod`, `chown`

| Befehl | Aufgabe |
| --- | --- |
| `chmod 755 filename` | Berechtigungen ändern (numerisch) |
| `chmod +x script.sh` | Ausführungsberechtigung hinzufügen |
| `chown user:group filename` | Besitzverhältnis ändern |
| `chown -R user:group directory/` | Besitzverhältnis rekursiv ändern |
| `ls -l filename` | Dateiberechtigungen anzeigen |

:::quiz linux-chmod-1
Was bewirkt `chmod 755 filename` für Berechtigungen?

- [ ] Lesen, Schreiben, Ausführen für den Besitzer; Lesen für Gruppe und andere
- [ ] Lesen, Schreiben für den Besitzer; Lesen, Ausführen für Gruppe und andere
- [x] Lesen, Schreiben, Ausführen für den Besitzer; Lesen, Ausführen für Gruppe und andere
- [ ] Lesen, Schreiben für den Besitzer; Lesen für Gruppe und andere

`chmod 755` setzt: Besitzer = 7 (rwx), Gruppe = 5 (r-x), andere = 5 (r-x). Dies ist eine übliche Berechtigungseinstellung für ausführbare Dateien und Verzeichnisse.
:::

## Prozessverwaltung

### Prozessauflistung: `ps`

<!-- quick: ps aux -->

| Befehl | Aufgabe |
| --- | --- |
| `ps` | Benutzerprozesse anzeigen |
| `ps aux` | Alle Prozesse mit Details anzeigen |
| `ps -ef --forest` | Prozessbaum anzeigen |
| `ps -u username` | Prozesse nach Benutzer anzeigen |

### Prozesse beenden: `kill`, `killall`

| Befehl | Aufgabe |
| --- | --- |
| `top` | Prozessüberwachung in Echtzeit |
| `kill 1234` | Prozess nach PID beenden |
| `kill -9 1234` | Prozess erzwingen |
| `killall processname` | Nach Prozessnamen beenden |
| `kill -l` | Alle Signale auflisten |
| `kill -HUP 1234` | Spezifisches Signal senden |

:::quiz linux-kill-1
Welches Signal sendet `kill -9` an einen Prozess?

- [ ] SIGTERM (sanftes Beenden)
- [ ] SIGHUP (Auflegen)
- [ ] SIGINT (Unterbrechung)
- [x] SIGKILL (erzwungenes Beenden, kann nicht ignoriert werden)

`kill -9` sendet SIGKILL, das einen Prozess sofort und zwangsweise beendet. Dieses Signal kann vom Prozess nicht abgefangen oder ignoriert werden, was es nützlich für das Beenden nicht reagierender Prozesse macht.
:::

### Hintergrundjobs: `jobs`, `bg`, `fg`

| Befehl | Aufgabe |
| --- | --- |
| `jobs` | Aktive Jobs auflisten |
| `bg %1` | Job in den Hintergrund senden |
| `fg %1` | Job in den Vordergrund bringen |
| `command &` | Befehl im Hintergrund ausführen |
| `nohup command &` | Vom Terminal trennen |

### Systemmonitor: `htop`, `systemctl`

| Befehl | Aufgabe |
| --- | --- |
| `htop` | Verbesserte Prozessanzeige (falls installiert) |
| `systemctl status servicename` | Dienststatus prüfen |
| `systemctl start servicename` | Dienst starten |
| `systemctl enable servicename` | Dienst beim Booten aktivieren |
| `journalctl -f` | Systemprotokolle anzeigen |

## Netzwerkoperationen

### Netzwerkkonfiguration: `ip`, `ifconfig`

| Befehl | Aufgabe |
| --- | --- |
| `ip addr show` | Netzwerkschnittstellen anzeigen |
| `ip route show` | Routing-Tabelle anzeigen |
| `ip addr add 192.168.1.10/24 dev eth0` | Schnittstelle konfigurieren (temporär) |
| `ip link set eth0 up` | Schnittstelle aktivieren/deaktivieren |
| `ifconfig` | Veraltete Schnittstellenkonfiguration |

### Netzwerktests: `ping`, `traceroute`

| Befehl | Aufgabe |
| --- | --- |
| `ping google.com` | Konnektivität testen |
| `ping -c 4 192.168.1.1` | Ping mit begrenzter Anzahl |
| `traceroute google.com` | Route zum Ziel verfolgen |
| `mtr google.com` | MTR - Netzwerkdiagnosewerkzeug |

:::quiz linux-ping-1
Was bewirkt der Befehl `ping -c 4`?

- [ ] Ping mit 4 Sekunden Timeout
- [x] Sendet 4 Ping-Pakete und stoppt
- [ ] Pingt 4 verschiedene Hosts
- [ ] Wartet 4 Sekunden zwischen den Pings

Die Option `-c` gibt die Anzahl der zu sendenden Pakete an. `ping -c 4` sendet genau 4 ICMP-Echo-Anforderungspakete und stoppt dann, um die Ergebnisse anzuzeigen.
:::

### Port- & Verbindungsanalyse: `netstat`, `ss`

| Befehl | Aufgabe |
| --- | --- |
| `netstat -tuln` | Alle Verbindungen anzeigen |
| `netstat -tuln \| grep LISTEN` | Lauschende Ports anzeigen |
| `ss -tuln` | Moderner Ersatz für netstat |
| `netstat -tulnp` | Prozesse anzeigen, die Ports verwenden |
| `netstat -tuln \| grep :80` | Spezifischen Port prüfen |

### Dateiübertragung: `scp`, `rsync`

| Befehl | Aufgabe |
| --- | --- |
| `scp file.txt user@host:/path/` | Datei auf einen Remote-Host kopieren |
| `scp user@host:/path/file.txt ./` | Von einem Remote-Host kopieren |
| `rsync -avz localdir/ user@host:/remotedir/` | Verzeichnisse synchronisieren |
| `rsync -avz --progress src/ dest/` | Rsync mit Fortschrittsanzeige |

## Textverarbeitung & Suche

### Textsuche: `grep`

| Befehl | Aufgabe |
| --- | --- |
| `grep "pattern" filename` | Nach Muster in Datei suchen |
| `grep -i "pattern" filename` | Suche ohne Berücksichtigung der Groß-/Kleinschreibung |
| `grep -r "pattern" /path/` | Rekursive Suche in Verzeichnissen |
| `grep -n "pattern" filename` | Zeilennummern anzeigen |
| `grep -c "pattern" filename` | Übereinstimmende Zeilen zählen |

:::quiz linux-grep-1
Welche `grep`-Option führt eine Suche durch, die die Groß-/Kleinschreibung ignoriert?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

Die Option `-i` macht grep unabhängig von Groß- und Kleinschreibung, sodass sowohl Groß- als auch Kleinbuchstaben gefunden werden. Zum Beispiel findet `grep -i "error" file.txt` sowohl "Error", "ERROR" als auch "error".
:::

### Textmanipulation: `sed`, `awk`

| Befehl | Aufgabe |
| --- | --- |
| `sed 's/old/new/g' filename` | Text in Datei ersetzen |
| `sed '/pattern/d' filename` | Zeilen löschen, die Muster enthalten |
| `awk '{print $1, $3}' filename` | Spezifische Felder ausgeben |
| `awk '{sum += $1} END {print sum}' filename` | Werte in Spalte summieren |

### Sortieren & Zählen: `sort`, `uniq`, `wc`

| Befehl | Aufgabe |
| --- | --- |
| `sort filename` | Dateiinhalt sortieren |
| `sort -n numbers.txt` | Numerisch sortieren |
| `uniq filename` | Duplizierte Zeilen entfernen |
| `sort filename \| uniq` | Sortieren und Duplikate entfernen |
| `wc filename` | Zeilen, Wörter, Zeichen zählen |
| `wc -l filename` | Nur Zeilen zählen |

### Ausschneiden & Einfügen: `cut`, `paste`

| Befehl | Aufgabe |
| --- | --- |
| `cut -d',' -f1 file.csv` | Erste Spalte extrahieren |
| `cut -c1-10 filename` | Zeichenbereich extrahieren |
| `paste file1.txt file2.txt` | Dateien nebeneinander zusammenfügen |
| `cut -d':' -f1,3 /etc/passwd` | Benutzerdefinierten Trennzeichen verwenden |

## Archivierung & Komprimierung

### Archive erstellen: `tar`

| Befehl | Aufgabe |
| --- | --- |
| `tar -cf archive.tar files/` | Tar-Archiv erstellen |
| `tar -czf archive.tar.gz files/` | Komprimiertes Archiv erstellen |
| `tar -xf archive.tar` | Archiv extrahieren |
| `tar -xzf archive.tar.gz` | Komprimiertes Archiv extrahieren |
| `tar -tf archive.tar` | Archivinhalt auflisten |

### Komprimierung: `gzip`, `zip`

| Befehl | Aufgabe |
| --- | --- |
| `gzip filename` | Datei mit gzip komprimieren |
| `gunzip filename.gz` | Gzip-Datei dekomprimieren |
| `zip archive.zip file1 file2` | Zip-Archiv erstellen |
| `unzip archive.zip` | Zip-Archiv extrahieren |
| `unzip -l archive.zip` | Zip-Inhalt auflisten |

### Erweiterte Archive: `tar` Optionen

| Befehl | Aufgabe |
| --- | --- |
| `tar -czvf backup.tar.gz /home/user/` | Archiv mit Komprimierung erstellen |
| `tar -xzf archive.tar.gz -C /destination/` | In ein bestimmtes Verzeichnis extrahieren |
| `tar -rf archive.tar newfile.txt` | Dateien zu bestehendem Archiv hinzufügen |
| `tar -uf archive.tar files/` | Archiv mit neueren Dateien aktualisieren |

### Speicherplatz: `du`

<!-- quick: df -h -->

| Befehl | Aufgabe |
| --- | --- |
| `du -h /path/` | Verzeichnisgrößen anzeigen |
| `du -sh /path/` | Zusammenfassung der Gesamtgröße |
| `du -h --max-depth=1 /path/` | Größen aller Unterverzeichnisse anzeigen |
| `du -h \| sort -hr \| head -10` | Größte Verzeichnisse zuerst |

## Systemüberwachung & Leistung

### Speichernutzung: `free`, `vmstat`

<!-- quick: free -h -->

| Befehl | Aufgabe |
| --- | --- |
| `free -h` | Zusammenfassung der Speichernutzung |
| `cat /proc/meminfo` | Detaillierte Speicherstatistiken |
| `vmstat` | Virtuelle Speicherstatistiken |
| `vmstat 2` | Speichernutzung alle 2 Sekunden |
| `swapon --show` | Swap-Nutzung anzeigen |

### Festplatten-I/O: `iostat`, `iotop`

| Befehl | Aufgabe |
| --- | --- |
| `iostat` | E/A-Statistiken (erfordert sysstat) |
| `iostat 2` | E/A-Statistiken alle 2 Sekunden |
| `iotop` | Festplatten-E/A nach Prozess überwachen |
| `iostat -x /dev/sda` | E/A-Nutzung für bestimmtes Gerät anzeigen |

### Systemlast: `top`, `htop`

| Befehl | Aufgabe |
| --- | --- |
| `top` | Prozessüberwachung in Echtzeit |
| `htop` | Verbesserte Prozessanzeige |
| `uptime` | Lastdurchschnitte anzeigen |
| `lscpu` | CPU-Informationen anzeigen |
| `top -p PID` | Prozess überwachen |

### Protokolldateien: `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| Befehl | Aufgabe |
| --- | --- |
| `journalctl` | Systemprotokolle anzeigen |
| `journalctl -f` | Protokolle in Echtzeit verfolgen |
| `journalctl -u servicename` | Protokolle für einen bestimmten Dienst anzeigen |
| `dmesg` | Kernelmeldungen |
| `dmesg \| tail` | Meldungen des letzten Bootvorgangs |

## Benutzer- & Berechtigungsverwaltung

### Benutzeroperationen: `useradd`, `usermod`, `userdel`

| Befehl | Aufgabe |
| --- | --- |
| `useradd username` | Neuen Benutzer hinzufügen |
| `useradd -m username` | Benutzer mit Home-Verzeichnis hinzufügen |
| `usermod -aG groupname username` | Benutzerkonto ändern |
| `userdel username` | Benutzerkonto löschen |
| `userdel -r username` | Benutzerkonto mit Home-Verzeichnis löschen |

### Gruppenverwaltung: `groupadd`, `groups`

| Befehl | Aufgabe |
| --- | --- |
| `groupadd groupname` | Neue Gruppe erstellen |
| `groups username` | Gruppen des Benutzers anzeigen |
| `cat /etc/group` | Alle Gruppen anzeigen |
| `usermod -aG groupname username` | Benutzer zur Gruppe hinzufügen |
| `usermod -g groupname username` | Primäre Gruppe des Benutzers ändern |

### Benutzer wechseln: `su`, `sudo`

| Befehl | Aufgabe |
| --- | --- |
| `su -` | Zu Root-Benutzer wechseln |
| `su - username` | Zu einem bestimmten Benutzer wechseln |
| `sudo command` | Befehl als Root ausführen |
| `sudo -u username command` | Befehl als bestimmter Benutzer ausführen |
| `visudo` | Sudoers-Datei bearbeiten |

### Passwortverwaltung: `passwd`, `chage`

| Befehl | Aufgabe |
| --- | --- |
| `passwd` | Passwort ändern |
| `passwd username` | Passwort eines anderen Benutzers ändern (als root) |
| `chage -l username` | Passwortalterungsinformationen anzeigen |
| `chage -M 90 username` | Passwortablauf auf 90 Tage festlegen |
| `passwd -e username` | Passwortwechsel beim nächsten Login erzwingen |

## Paketverwaltung

### APT (Debian/Ubuntu): `apt`, `apt-get`

| Befehl | Aufgabe |
| --- | --- |
| `apt update` | Paketliste aktualisieren |
| `apt upgrade` | Alle Pakete aktualisieren |
| `apt install packagename` | Paket installieren |
| `apt remove packagename` | Paket entfernen |
| `apt search packagename` | Nach Paketen suchen |
| `apt show packagename` | Paketinformationen anzeigen |

### YUM/DNF (RHEL/Fedora): `yum`, `dnf`

| Befehl | Aufgabe |
| --- | --- |
| `yum install packagename` | Paket installieren |
| `yum update` | Alle Pakete aktualisieren |
| `yum remove packagename` | Paket entfernen |
| `yum search packagename` | Nach Paketen suchen |
| `yum list installed` | Installierte Pakete auflisten |

### Snap-Pakete: `snap`

| Befehl | Aufgabe |
| --- | --- |
| `snap install packagename` | Snap-Paket installieren |
| `snap list` | Installierte Snaps auflisten |
| `snap refresh` | Snap-Pakete aktualisieren |
| `snap remove packagename` | Snap-Paket entfernen |
| `snap find packagename` | Nach Snap-Paketen suchen |

### Flatpak-Pakete: `flatpak`

| Befehl | Aufgabe |
| --- | --- |
| `flatpak install packagename` | Flatpak installieren |
| `flatpak list` | Installierte Flatpaks auflisten |
| `flatpak update` | Flatpak-Pakete aktualisieren |
| `flatpak uninstall packagename` | Flatpak deinstallieren |
| `flatpak search packagename` | Nach Flatpak-Paketen suchen |

## Shell & Scripting

### Befehlshistorie: `history`

| Befehl | Aufgabe |
| --- | --- |
| `history` | Befehlshistorie anzeigen |
| `history 10` | Letzte 10 Befehle anzeigen |
| `!!` | Vorherigen Befehl ausführen |
| `!123` | Befehl nach Nummer ausführen |
| `Ctrl+R` | Interaktiv in der Historie suchen |

### Aliase & Funktionen: `alias`

| Befehl | Aufgabe |
| --- | --- |
| `alias ll='ls -la'` | Alias erstellen |
| `alias` | Alle Aliase anzeigen |
| `unalias ll` | Alias entfernen |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | Alias permanent machen (zu .bashrc hinzufügen) |

### Eingabe-/Ausgabe-Umleitung

| Befehl | Aufgabe |
| --- | --- |
| `command > output.txt` | Ausgabe in Datei umleiten |
| `command >> output.txt` | Ausgabe an Datei anhängen |
| `command &> output.txt` | Sowohl stdout als auch stderr umleiten |
| `command1 \| command2` | Ausgabe an einen anderen Befehl weiterleiten (Pipe) |

```bash
# Ausgabe in Datei umleiten
command > output.txt
# Ausgabe an Datei anhängen
command >> output.txt
# Eingabe von Datei umleiten
command < input.txt
# Sowohl stdout als auch stderr umleiten
command &> output.txt
# Ausgabe an einen anderen Befehl weiterleiten (Pipe)
command1 | command2
```

### Umgebungseinrichtung: `.bashrc`, `.profile`

| Befehl | Aufgabe |
| --- | --- |
| `nano ~/.bashrc` | Bash-Konfiguration bearbeiten |
| `source ~/.bashrc` | Konfiguration neu laden |
| `export VARIABLE=value` | Umgebungsvariable setzen |
| `export PATH=$PATH:/new/path` | Zu PATH hinzufügen |
| `printenv` | Umgebungsvariablen anzeigen |

## Systeminstallation & Einrichtung

### Distributionsoptionen: Ubuntu, CentOS, Debian

| Befehl | Aufgabe |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Stable |
| `sha256sum linux.iso` | ISO-Integrität überprüfen |

### Boot & Installation: USB, Netzwerk

| Befehl | Aufgabe |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | Bootfähiges USB erstellen (Linux) |

```bash
# Bootfähiges USB erstellen (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# Bootfähiges USB erstellen (plattformübergreifend)
# Tools wie Rufus, Etcher oder UNetbootin verwenden
# Netzwerkinstallation
# PXE-Boot für Netzwerkinstallationen konfigurieren
```

### Erste Konfiguration: Benutzer, Netzwerk, SSH

| Befehl | Aufgabe |
| --- | --- |
| `hostnamectl set-hostname newname` | Hostnamen festlegen |

```bash
# Hostnamen festlegen
hostnamectl set-hostname newname
# Statische IP konfigurieren
# /etc/netplan/ (Ubuntu) oder /etc/network/interfaces bearbeiten
# SSH-Dienst aktivieren
systemctl enable ssh
systemctl start ssh
# Firewall konfigurieren
ufw enable
ufw allow ssh
```

## Sicherheit & Best Practices

### Firewall-Konfiguration: `ufw`, `iptables`

| Befehl | Aufgabe |
| --- | --- |
| `ufw enable` | UFW-Firewall aktivieren |
| `ufw allow 22/tcp` | Bestimmten Port zulassen |
| `ufw allow ssh` | Dienst nach Namen zulassen |
| `ufw deny 23` | Zugriff verweigern |
| `ufw status verbose` | Firewall-Status anzeigen |
| `iptables -L` | Erweiterte Regeln mit iptables |

### Dateiintegrität: `checksums`

| Befehl | Aufgabe |
| --- | --- |
| `md5sum filename` | MD5-Prüfsumme generieren |
| `sha256sum filename` | SHA256-Prüfsumme generieren |
| `sha256sum -c checksums.txt` | Prüfsumme verifizieren |
| `sha256sum *.txt > checksums.txt` | Prüfsummen-Datei erstellen |

### System-Updates: Sicherheitspatches

| Befehl | Aufgabe |
| --- | --- |
| `apt update && apt upgrade` | Ubuntu Sicherheitsupdates |
| `unattended-upgrades` | Automatische Sicherheitsupdates |
| `yum update --security` | CentOS/RHEL Updates |
| `apt list --upgradable` | Verfügbare Updates auflisten |

### Protokollüberwachung: Sicherheitsereignisse

| Befehl | Aufgabe |
| --- | --- |
| `tail -f /var/log/auth.log` | Authentifizierungs-Protokolle überwachen |
| `grep "Failed password" /var/log/auth.log` | Fehlgeschlagene Anmeldeversuche prüfen |
| `tail -f /var/log/syslog` | Systemprotokolle überwachen |
| `last` | Anmeldehistorie prüfen |
| `journalctl -p err` | Nach verdächtigen Aktivitäten suchen |

## Fehlerbehebung & Wiederherstellung

### Boot-Probleme: GRUB-Wiederherstellung

| Befehl | Aufgabe |
| --- | --- |
| `mount /dev/sda1 /mnt` | Root-Dateisystem einbinden |
| `chroot /mnt` | In das System wechseln (chroot) |
| `grub-install /dev/sda` | GRUB neu installieren |
| `update-grub` | GRUB-Konfiguration aktualisieren |

```bash
# Im Rettungsmodus booten
# GRUB-Menü beim Booten aufrufen
# Root-Dateisystem einbinden
mount /dev/sda1 /mnt
# In das System wechseln (chroot)
chroot /mnt
# GRUB neu installieren
grub-install /dev/sda
# GRUB-Konfiguration aktualisieren
update-grub
```

### Dateisystemreparatur: `fsck`

| Befehl | Aufgabe |
| --- | --- |
| `fsck /dev/sda1` | Dateisystem prüfen |
| `fsck -f /dev/sda1` | Dateisystemprüfung erzwingen |
| `fsck -y /dev/sda1` | Automatische Reparatur |
| `fsck -A` | Alle gemounteten Dateisysteme prüfen |

### Dienstprobleme: `systemctl`

| Befehl | Aufgabe |
| --- | --- |
| `systemctl status servicename` | Dienststatus prüfen |
| `journalctl -u servicename` | Dienstprotokolle anzeigen |
| `systemctl restart servicename` | Fehlgeschlagenen Dienst neu starten |
| `systemctl enable servicename` | Dienst beim Booten aktivieren |
| `systemctl --failed` | Fehlgeschlagene Dienste auflisten |

### Leistungsprobleme: Ressourcenanalyse

| Befehl | Aufgabe |
| --- | --- |
| `df -h` | Speicherplatz prüfen |
| `iotop` | E/A-Nutzung überwachen |
| `free -h` | Speichernutzung prüfen |
| `top` | CPU-Auslastung identifizieren |
| `lsof` | Geöffnete Dateien auflisten |

## Relevante Links

- [Shell Spickzettel](./shell.md)
- [tmux Cheat Sheet](./tmux.md)
- [Red Hat Enterprise Linux Spickzettel](./rhel.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Git Spickzettel](./git.md)
- [Ansible Spickzettel](./ansible.md)
- [DevOps Spickzettel](./devops.md)
- [Cybersicherheit Spickzettel](./cybersecurity.md)
- [OpenSSL Spickzettel](./openssl.md)
