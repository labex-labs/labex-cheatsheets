---
reference: commands
title: "Spickzettel für Ubuntu-Befehle | LabEx"
description: "Ubuntu-Version prüfen, APT-Upgrades simulieren, Snap-Pakete verwalten und Fehler bei systemd, Netplan, SSH und UFW im Terminal eingrenzen."
pdfUrl: '/cheatsheets/pdf/de/ubuntu-cheatsheet.pdf'
---

# Spickzettel für Ubuntu-Befehle

> [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
>
> Ubuntu-Version prüfen, APT-Upgrades simulieren, Snap-Pakete verwalten und Fehler bei systemd, Netplan, SSH und UFW im Terminal eingrenzen.

## Ubuntu-Version und Upgrades

<!-- anchors: systeminformationen-status systeminstallation-einrichtung distributionsoptionen-ubuntu-centos-debian -->

### Version und Kernel

<!-- quick[Ubuntu-Version]: cat /etc/os-release -->

<!-- anchors: systeminformationen-uname hardwareinformationen-lscpu-lsblk systemlaufzeit-uptime datum-uhrzeit-date-timedatectl -->

| Befehl | Aufgabe |
| --- | --- |
| `cat /etc/os-release` | Version und Codename |
| `uname -a` | Aktiver Kernel und Architektur |
| `dpkg --print-architecture` | Native Paketarchitektur |
| `uptime -s` | Letzter Systemstart |

### Vor dem Versionswechsel

<!-- anchors: system-updates-sicherheitspatches -->

| Befehl | Aufgabe |
| --- | --- |
| `sudo apt update` | Paketindex aktualisieren |
| `apt list --upgradable` | Verfügbare Updates anzeigen |
| `sudo apt -s full-upgrade` | Auch Entfernungen simulieren |
| `sudo apt full-upgrade` | Vorher Löschungen prüfen |
| `sudo do-release-upgrade -c` | Nach neuer Ubuntu-Version suchen |
| `sudo do-release-upgrade` | Nach Updates und Sicherung starten |

:::quiz ubuntu-release-1
Welcher Befehl prüft auf eine neue Ubuntu-Version, ohne das Upgrade zu starten?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

Mit -c wird nur geprüft. APT verwaltet Pakete der aktuellen Version.
:::

## Pakete und Paketquellen

<!-- anchors: paketverwaltung yumdnf-rhelfedora-yum-dnf -->

### APT-Versionen und Quellen

<!-- quick[APT-Kandidat]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Befehl | Aufgabe |
| --- | --- |
| `apt-cache policy curl` | Installierte und verfügbare Version |
| `apt show curl` | Abhängigkeiten und Beschreibung |
| `sudo apt install curl` | curl installieren oder aktualisieren |
| `apt-mark showhold` | Zurückgehaltene Pakete |
| `ls /etc/apt/sources.list.d/` | .sources und .list finden |

### Installierte Dateien mit dpkg finden

| Befehl | Aufgabe |
| --- | --- |
| `dpkg -S /usr/bin/apt` | Welches Paket liefert die Datei? |
| `dpkg -L coreutils` | Dateien von coreutils auflisten |
| `dpkg -s openssh-server` | Lokalen Paketstatus prüfen |

### Snap-Pakete

<!-- quick[Snap-Updates]: snap refresh --list -->

<!-- anchors: snap-pakete-snap flatpak-pakete-flatpak -->

| Befehl | Aufgabe |
| --- | --- |
| `snap list` | Installierte Snaps und Kanäle |
| `snap refresh --list` | Snap-Updates prüfen |
| `sudo snap refresh firefox` | Firefox-Snap aktualisieren |
| `snap changes` | Letzte Vorgänge anzeigen |

:::quiz ubuntu-dpkg-1
Welcher Befehl findet das installierte Paket zu einer Datei?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

Mit -S sucht man nach Pfad, mit -L listet man die Dateien eines Pakets auf.
:::

## Benutzer, sudo und SSH

<!-- anchors: benutzer-berechtigungsverwaltung erste-konfiguration-benutzer-netzwerk-ssh -->

### Konten und Rechte

<!-- anchors: aktuelle-benutzer-who-w benutzeroperationen-useradd-usermod-userdel gruppenverwaltung-groupadd-groups benutzer-wechseln-su-sudo passwortverwaltung-passwd-chage -->

| Befehl | Aufgabe |
| --- | --- |
| `id` | Eigene UID und Gruppen |
| `getent group sudo` | Eintrag der Gruppe sudo |
| `sudo -l` | Erlaubte Befehle auflisten |
| `sudo adduser devuser` | Konto devuser anlegen |

### SSH-Schlüssel und Dateirechte

<!-- anchors: datei-verzeichnisoperationen dateien-auflisten-ls verzeichnisse-navigieren-cd-pwd erstellen-entfernen-mkdir-rmdir-rm dateiinhalt-anzeigen-cat-less-head-tail kopieren-verschieben-cp-mv dateien-finden-find-locate dateiberechtigungen-chmod-chown dateiubertragung-scp-rsync shell-scripting befehlshistorie-history aliase-funktionen-alias eingabe-ausgabe-umleitung umgebungseinrichtung-bashrc-profile umgebungsvariablen-env -->

| Befehl | Aufgabe |
| --- | --- |
| `pwd` | Arbeitsverzeichnis prüfen |
| `ls -ld ~/.ssh` | Besitzer und Rechte prüfen |
| `chmod 700 ~/.ssh` | Zugriff nur für den Besitzer |
| `chmod 600 ~/.ssh/authorized_keys` | Nur Besitzer darf lesen und schreiben |

:::quiz linux-cd-pwd-1
Welcher Befehl zeigt das aktuelle Arbeitsverzeichnis an?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

Der Befehl `pwd` (print working directory) zeigt den vollständigen Pfad des aktuellen Verzeichnisses an, in dem Sie sich befinden.
:::

:::quiz linux-chmod-1
Was bewirkt `chmod 755 filename` für Berechtigungen?

- [ ] Lesen, Schreiben, Ausführen für den Besitzer; Lesen für Gruppe und andere
- [ ] Lesen, Schreiben für den Besitzer; Lesen, Ausführen für Gruppe und andere
- [x] Lesen, Schreiben, Ausführen für den Besitzer; Lesen, Ausführen für Gruppe und andere
- [ ] Lesen, Schreiben für den Besitzer; Lesen für Gruppe und andere

`chmod 755` setzt: Besitzer = 7 (rwx), Gruppe = 5 (r-x), andere = 5 (r-x). Dies ist eine übliche Berechtigungseinstellung für ausführbare Dateien und Verzeichnisse.
:::

### OpenSSH vor dem Neuladen prüfen

| Befehl | Aufgabe |
| --- | --- |
| `sudo sshd -t` | Syntax und Hostschlüssel prüfen |
| `sudo sshd -T` | Wirksame Konfiguration anzeigen |
| `sudo sshd -t && sudo systemctl reload ssh` | Sitzung offen lassen, zweite Anmeldung testen |

## Dienste und Prozesse

<!-- anchors: prozessverwaltung systemmonitor-htop-systemctl dienstprobleme-systemctl -->

### Fehlgeschlagene systemd-Units

<!-- quick[Fehlgeschlagene Units]: systemctl --failed -->

| Befehl | Aufgabe |
| --- | --- |
| `systemctl --failed` | Fehlerhafte Units anzeigen |
| `systemctl status cron` | Status und letzte Meldungen |
| `systemctl is-enabled cron` | Autostart aktiviert? |
| `systemctl cat cron` | Unit und Ergänzungen anzeigen |

### Änderungen übernehmen

| Befehl | Aufgabe |
| --- | --- |
| `sudo systemctl daemon-reload` | Unit-Dateien neu einlesen |
| `sudo systemctl restart cron` | Zeitplaner neu starten |
| `sudo systemctl enable --now cron` | Jetzt starten und Autostart aktivieren |
| `systemctl list-timers --all` | Geplante APT-Läufe prüfen |

### Prozess untersuchen

<!-- anchors: prozessauflistung-ps prozesse-beenden-kill-killall hintergrundjobs-jobs-bg-fg systemlast-top-htop -->

| Befehl | Aufgabe |
| --- | --- |
| `pgrep -a -x cron` | Exakt nach cron suchen |
| `ps -C cron -o pid,user,etime,cmd` | Besitzer und Laufzeit prüfen |
| `kill -l 9` | Signal 9 nur nachschlagen |

:::quiz linux-kill-1
Welches Signal sendet `kill -9` an einen Prozess?

- [ ] SIGTERM (sanftes Beenden)
- [ ] SIGHUP (Auflegen)
- [ ] SIGINT (Unterbrechung)
- [x] SIGKILL (erzwungenes Beenden, kann nicht ignoriert werden)

`kill -9` sendet SIGKILL, das einen Prozess sofort und zwangsweise beendet. Dieses Signal kann vom Prozess nicht abgefangen oder ignoriert werden, was es nützlich für das Beenden nicht reagierender Prozesse macht.
:::

## Netplan, IP und DNS

<!-- anchors: netzwerkoperationen -->

### Netplan-Konfiguration

<!-- anchors: netzwerkkonfiguration-ip-ifconfig -->

| Befehl | Aufgabe |
| --- | --- |
| `ls /etc/netplan/` | Lokale YAML-Dateien finden |
| `sudo netplan get ethernets` | Zusammengeführte LAN-Konfiguration |
| `sudo netplan generate` | Dateien ohne Aktivierung erzeugen |
| `sudo netplan try --timeout 120` | An der Konsole Verbindung prüfen, dann binnen 120 s bestätigen |

### Routen und DNS-Auflösung

<!-- quick[IP-Adressen]: ip -br addr -->

<!-- anchors: netzwerktests-ping-traceroute -->

| Befehl | Aufgabe |
| --- | --- |
| `ip -br addr` | Adressen je Schnittstelle |
| `ip route show default` | IPv4-Standardroute |
| `resolvectl status` | DNS-Server je Schnittstelle |
| `resolvectl query ubuntu.com` | Namensauflösung testen |
| `ping -c 4 127.0.0.1` | Nur Loopback testen |

:::quiz linux-ping-1
Was bewirkt der Befehl `ping -c 4`?

- [ ] Ping mit 4 Sekunden Timeout
- [x] Sendet 4 Ping-Pakete und stoppt
- [ ] Pingt 4 verschiedene Hosts
- [ ] Wartet 4 Sekunden zwischen den Pings

Die Option `-c` gibt die Anzahl der zu sendenden Pakete an. `ping -c 4` sendet genau 4 ICMP-Echo-Anforderungspakete und stoppt dann, um die Ergebnisse anzuzeigen.
:::

## UFW-Firewall

<!-- anchors: sicherheit-best-practices firewall-konfiguration-ufw-iptables -->

### Ports und Regeln prüfen

<!-- quick[UFW-Status]: sudo ufw status verbose -->

<!-- anchors: port-verbindungsanalyse-netstat-ss -->

| Befehl | Aufgabe |
| --- | --- |
| `sudo ss -lntp` | Lauschende TCP-Sockets und Prozesse |
| `sudo ufw status verbose` | Status und aktive Standardregeln |
| `sudo ufw status numbered` | Aktive Regeln mit Nummern |

### SSH-Freigabe vorbereiten

| Befehl | Aufgabe |
| --- | --- |
| `sudo ufw app info OpenSSH` | Port des Profils prüfen |
| `sudo ufw --dry-run allow OpenSSH` | Nur Vorschau. Echten Port prüfen |
| `sudo ufw show added` | Gespeicherte Regeln auch bei inaktiver Firewall |

:::quiz ubuntu-ufw-1
Welche Option zeigt eine UFW-Änderung, ohne sie anzuwenden?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

Der Probelauf zeigt die Änderungen und lässt die Firewall unverändert.
:::

## Protokolle und Wiederherstellung

<!-- anchors: textverarbeitung-suche protokolldateien-journalctl-dmesg protokolluberwachung-sicherheitsereignisse -->

### Start- und SSH-Protokolle

<!-- quick[Fehler seit dem Start]: sudo journalctl -b -p err -->

<!-- anchors: boot-installation-usb-netzwerk boot-probleme-grub-wiederherstellung -->

| Befehl | Aufgabe |
| --- | --- |
| `sudo journalctl -b -p err` | Fehler und schwerere Meldungen |
| `sudo journalctl --list-boots` | Gespeicherte Starts anzeigen |
| `sudo journalctl -b -1 -e` | Letzte Zeilen des vorigen Starts |
| `sudo journalctl -u ssh -n 50 --no-pager` | Letzte 50 SSH-Meldungen |

### APT-Verlauf und Reparatur

<!-- anchors: textsuche-grep textmanipulation-sed-awk sortieren-zahlen-sort-uniq-wc ausschneiden-einfugen-cut-paste -->

| Befehl | Aufgabe |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Upgrades im aktuellen Log suchen |
| `sudo dpkg --audit` | Unvollständige Installationen finden |
| `sudo dpkg --configure -a` | Bei inaktivem APT Konfiguration fortsetzen |
| `sudo apt-get -s --fix-broken install` | Reparatur der Abhängigkeiten simulieren |

:::quiz linux-grep-1
Welche `grep`-Option führt eine Suche durch, die die Groß-/Kleinschreibung ignoriert?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

Die Option `-i` macht grep unabhängig von Groß- und Kleinschreibung, sodass sowohl Groß- als auch Kleinbuchstaben gefunden werden. Zum Beispiel findet `grep -i "error" file.txt` sowohl "Error", "ERROR" als auch "error".
:::

## Speicherplatz und RAM

<!-- anchors: systemuberwachung-leistung fehlerbehebung-wiederherstellung leistungsprobleme-ressourcenanalyse -->

### Speicherengpässe prüfen

<!-- quick[Freier Speicherplatz]: df -h / /boot -->

<!-- anchors: speicherplatz-du speichernutzung-free-vmstat festplatten-io-iostat-iotop dateisystemreparatur-fsck -->

| Befehl | Aufgabe |
| --- | --- |
| `df -h / /boot` | Platz vor Kernel-Updates prüfen |
| `df -i /` | Freie Inodes prüfen |
| `sudo du -xhd1 /var` | Verzeichnisse im selben Dateisystem vergleichen |
| `sudo journalctl --disk-usage` | Platzbedarf des Journals |
| `free -h` | Verfügbaren RAM und Swap prüfen |

### APT-Konfiguration sichern

<!-- anchors: archivierung-komprimierung archive-erstellen-tar komprimierung-gzip-zip erweiterte-archive-tar-optionen dateiintegritat-checksums -->

| Befehl | Aufgabe |
| --- | --- |
| `umask 077` | Neue Dateien dieser Shell nur für Besitzer |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Privat unter neuem Namen sichern |
| `tar -tzf apt.tgz` | Anzeigen ohne Entpacken |

## Relevante Links

- [Shell Spickzettel](./shell.md)
- [tmux Cheat Sheet](./tmux.md)
- [Docker Spickzettel](./docker.md)
- [Ansible Spickzettel](./ansible.md)
- [DevOps Spickzettel](./devops.md)
