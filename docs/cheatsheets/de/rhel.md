---
reference: commands
title: 'Red Hat Enterprise Linux Spickzettel | LabEx'
description: 'Lernen Sie die Administration von Red Hat Enterprise Linux (RHEL) mit diesem umfassenden Spickzettel. Schnelle Referenz für RHEL-Befehle, Systemverwaltung, SELinux, Paketverwaltung und Enterprise-Linux-Administration.'
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Red Hat Enterprise Linux Spickzettel

> [Lernen Sie Red Hat Enterprise Linux mit praktischen Labs](https://labex.io/de/learn/rhel)
>
> Lernen Sie Red Hat Enterprise Linux durch praktische Labs und reale Szenarien. LabEx bietet umfassende RHEL-Kurse, die wesentliche Systemadministration, Paketverwaltung, Dienstverwaltung, Netzwerkkonfiguration, Speicherverwaltung und Sicherheit abdecken. Meistern Sie Enterprise-Linux-Operationen und Techniken zur Systemverwaltung.

## Systeminformationen & Überwachung

### Systemversion: `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Befehl | Aufgabe |
| --- | --- |
| `cat /etc/redhat-release` | RHEL-Version anzeigen |
| `cat /etc/os-release` | Alternative Methode |
| `uname -r` | Kernel-Version anzeigen |
| `uname -m` | Systemarchitektur anzeigen |

### Systemleistung: `top` / `htop`

| Befehl | Aufgabe |
| --- | --- |
| `top` | Echtzeit-Prozessmonitor |
| `htop` | Verbesserter Prozess-Viewer (falls installiert) |
| `pstree` | Prozessbaum anzeigen |
| `ps aux` | Alle Prozesse anzeigen |

### Speicherinformationen: `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Befehl | Aufgabe |
| --- | --- |
| `free -h` | Speichernutzung im menschenlesbaren Format anzeigen |
| `cat /proc/meminfo` | Detaillierte Speicherinformationen anzeigen |
| `swapon --show` | Swap-Nutzung anzeigen |

### Festplattennutzung: `df` / `du`

<!-- quick: df -h -->

| Befehl | Aufgabe |
| --- | --- |
| `df -h` | Dateisystemnutzung anzeigen |
| `du -sh /var/log/*` | Verzeichnisgrößen anzeigen |
| `du -h --max-depth=1 / \| sort -hr` | Größte Verzeichnisse anzeigen |

### System-Uptime: `uptime` / `who`

| Befehl | Aufgabe |
| --- | --- |
| `uptime` | System-Uptime und Last anzeigen |
| `who` | Angemeldete Benutzer anzeigen |
| `whoami` | Aktuellen Benutzer anzeigen |
| `last` | Letzte Logins anzeigen |

### Hardwareinformationen: `lscpu` / `lsblk`

| Befehl | Aufgabe |
| --- | --- |
| `lscpu` | CPU-Informationen anzeigen |
| `lsblk` | Blockgeräte anzeigen |
| `lspci` | PCI-Geräte anzeigen |
| `lsusb` | USB-Geräte anzeigen |

## Paketverwaltung

### Paketinstallation: `dnf install` / `yum install`

| Befehl | Aufgabe |
| --- | --- |
| `sudo dnf install package-name` | Ein Paket installieren (RHEL 8+) |
| `sudo yum install package-name` | Ein Paket installieren (RHEL 7) |
| `sudo rpm -i package.rpm` | Lokale RPM-Datei installieren |

```bash
# Ein Paket installieren (RHEL 8+)
sudo dnf install package-name
# Ein Paket installieren (RHEL 7)
sudo yum install package-name
# Lokale RPM-Datei installieren
sudo rpm -i package.rpm
# Aus spezifischem Repository installieren
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
Was ist der Unterschied zwischen `dnf` und `yum` in RHEL?

- [x] dnf ist der neuere Paketmanager für RHEL 8+, yum wird in RHEL 7 verwendet
- [ ] dnf ist für Entwicklungspakete, yum ist für Produktion
- [ ] Es gibt keinen Unterschied, sie sind dasselbe
- [ ] dnf ist veraltet, yum sollte immer verwendet werden

DNF (Dandified YUM) ist die nächste Generation von YUM und der Standard-Paketmanager in RHEL 8 und neuer. YUM wird weiterhin in RHEL 7 verwendet. DNF bietet bessere Leistung und Abhängigkeitsauflösung.
:::

### Paketaktualisierungen: `dnf update` / `yum update`

| Befehl | Aufgabe |
| --- | --- |
| `sudo dnf update` | Alle Pakete aktualisieren |
| `sudo dnf update package-name` | Spezifisches Paket aktualisieren |
| `dnf check-update` | Nach verfügbaren Updates suchen |
| `sudo dnf update --security` | Nur Sicherheitspatches aktualisieren |

### Paketinformationen: `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Befehl | Aufgabe |
| --- | --- |
| `dnf info package-name` | Paketinformationen anzeigen |
| `rpm -qa` | Installierte Pakete auflisten |
| `dnf search keyword` | Nach Paketen suchen |
| `dnf deplist package-name` | Paketabhängigkeiten anzeigen |

## Datei- & Verzeichnisoperationen

### Navigation: `cd` / `pwd` / `ls`

| Befehl | Aufgabe |
| --- | --- |
| `cd /path/to/directory` | Verzeichnis wechseln |
| `pwd` | Aktuelles Verzeichnis anzeigen |
| `ls -la` | Dateien und Verzeichnisse auflisten |
| `ls -lh` | Auflisten mit Dateigrößen |
| `ls -a` | Versteckte Dateien anzeigen |

### Dateioperationen: `cp` / `mv` / `rm`

| Befehl | Aufgabe |
| --- | --- |
| `cp source.txt destination.txt` | Datei kopieren |
| `cp -r /source/dir/ /dest/dir/` | Verzeichnis rekursiv kopieren |
| `mv oldname.txt newname.txt` | Datei verschieben/umbenennen |
| `rm filename.txt` | Datei entfernen |
| `rm -rf directory/` | Verzeichnis rekursiv entfernen |

:::quiz rhel-file-ops-1
Was bewirkt `cp -r`?

- [ ] Kopiert nur Dateien
- [x] Kopiert Verzeichnisse rekursiv, einschließlich aller Unterverzeichnisse und Dateien
- [ ] Entfernt Dateien
- [ ] Benennt Dateien um

Das Flag `-r` (rekursiv) ermöglicht es `cp`, Verzeichnisse und deren Inhalte zu kopieren, einschließlich aller Unterverzeichnisse und Dateien darin. Ohne `-r` kann `cp` keine Verzeichnisse kopieren.
:::

### Dateiinhalt: `cat` / `less` / `head` / `tail`

| Befehl | Aufgabe |
| --- | --- |
| `cat filename.txt` | Dateiinhalt anzeigen |
| `less filename.txt` | Datei seitenweise anzeigen |
| `head filename.txt` | Erste 10 Zeilen anzeigen |
| `tail filename.txt` | Letzte 10 Zeilen anzeigen |
| `tail -f /var/log/messages` | Logdatei in Echtzeit verfolgen |

:::quiz rhel-tail-1
Was bewirkt `tail -f /var/log/messages`?

- [ ] Zeigt nur die ersten 10 Zeilen an
- [ ] Löscht die Logdatei
- [x] Zeigt die letzten 10 Zeilen an und verfolgt neue Einträge in Echtzeit
- [ ] Archiviert die Logdatei

Das Flag `-f` bewirkt, dass `tail` der Datei folgt und neue Logeinträge anzeigt, sobald sie geschrieben werden. Dies ist für die Echtzeit-Protokollüberwachung und Fehlerbehebung unerlässlich.
:::

### Dateiberechtigungen: `chmod` / `chown` / `chgrp`

| Befehl | Aufgabe |
| --- | --- |
| `chmod 755 script.sh` | Dateiberechtigungen ändern |
| `sudo chown user:group filename.txt` | Dateieigentümerschaft ändern |
| `sudo chgrp newgroup filename.txt` | Gruppen-Eigentümerschaft ändern |
| `sudo chmod -R 644 /path/to/directory/` | Rekursive Berechtigungsänderung |

### Dateisuche: `find` / `locate` / `grep`

| Befehl | Aufgabe |
| --- | --- |
| `find /path -name "*.txt"` | Dateien nach Namen suchen |
| `find /path -size +100M` | Dateien nach Größe suchen |
| `grep "pattern" filename.txt` | Text in Dateien suchen |
| `grep -r "pattern" /path/to/directory/` | Rekursive Textsuche |

### Archivierung & Komprimierung: `tar` / `gzip`

| Befehl | Aufgabe |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Tar-Archiv erstellen |
| `tar -xzf archive.tar.gz` | Tar-Archiv extrahieren |
| `zip -r archive.zip /path/to/directory/` | Zip-Archiv erstellen |
| `unzip archive.zip` | Zip-Archiv extrahieren |

## Dienstverwaltung

### Dienststeuerung: `systemctl`

| Befehl | Aufgabe |
| --- | --- |
| `sudo systemctl start service-name` | Einen Dienst starten |
| `sudo systemctl stop service-name` | Einen Dienst stoppen |
| `sudo systemctl restart service-name` | Einen Dienst neu starten |
| `systemctl status service-name` | Dienststatus prüfen |
| `sudo systemctl enable service-name` | Dienst beim Booten aktivieren |
| `sudo systemctl disable service-name` | Dienst beim Booten deaktivieren |

### Dienstinformationen: `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Befehl | Aufgabe |
| --- | --- |
| `systemctl list-units --type=service` | Alle aktiven Dienste auflisten |
| `systemctl list-unit-files --type=service --state=enabled` | Alle aktivierten Dienste auflisten |
| `systemctl list-dependencies service-name` | Abhängigkeiten des Dienstes anzeigen |

### Systemprotokolle: `journalctl`

<!-- quick: journalctl -b -p err -->

| Befehl | Aufgabe |
| --- | --- |
| `journalctl` | Alle Protokolle anzeigen |
| `journalctl -u service-name` | Protokolle für einen bestimmten Dienst anzeigen |
| `journalctl -f` | Protokolle in Echtzeit verfolgen |
| `journalctl -b` | Protokolle vom letzten Bootvorgang anzeigen |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | Protokolle nach Zeitbereich anzeigen |

### Prozessverwaltung: `ps` / `kill` / `killall`

| Befehl | Aufgabe |
| --- | --- |
| `ps aux` | Laufende Prozesse anzeigen |
| `kill 1234` | Prozess nach PID beenden |
| `killall process-name` | Prozess nach Namen beenden |
| `kill -9 1234` | Prozess zwangsweise beenden |
| `pstree` | Prozesshierarchie anzeigen |

## Benutzer- & Gruppenverwaltung

### Benutzerverwaltung: `useradd` / `usermod` / `userdel`

| Befehl | Aufgabe |
| --- | --- |
| `sudo useradd -m username` | Neuen Benutzer hinzufügen |
| `sudo passwd username` | Benutzerpasswort festlegen |
| `sudo userdel -r username` | Benutzerkonto löschen |
| `sudo usermod -L username` | Benutzerkonto sperren |

```bash
# Neuen Benutzer hinzufügen
sudo useradd -m username
# Benutzerpasswort festlegen
sudo passwd username
# Benutzerkonto modifizieren
sudo usermod -aG groupname
username
# Benutzerkonto löschen
sudo userdel -r username
# Benutzerkonto sperren
sudo usermod -L username
```

### Gruppenverwaltung: `groupadd` / `groupmod` / `groupdel`

| Befehl | Aufgabe |
| --- | --- |
| `sudo groupadd groupname` | Neue Gruppe hinzufügen |
| `sudo groupdel groupname` | Gruppe löschen |
| `groups username` | Benutzergruppen auflisten |

```bash
# Neue Gruppe hinzufügen
sudo groupadd groupname
# Benutzer zur Gruppe hinzufügen
sudo usermod -aG groupname
username
# Benutzer aus Gruppe entfernen
sudo gpasswd -d username
groupname
# Gruppe löschen
sudo groupdel groupname
# Benutzergruppen auflisten
groups username
```

### Zugriffskontrolle: `su` / `sudo`

| Befehl | Aufgabe |
| --- | --- |
| `su -` | Zu Root-Benutzer wechseln |
| `su - username` | Zu spezifischem Benutzer wechseln |
| `sudo command` | Befehl als Root ausführen |
| `sudo visudo` | sudoers-Datei bearbeiten |
| `sudo -l` | Sudo-Berechtigungen prüfen |

## Netzwerkkonfiguration

### Netzwerkinformationen: `ip` / `nmcli`

| Befehl | Aufgabe |
| --- | --- |
| `ip addr show` | Netzwerkschnittstellen anzeigen |
| `ip route show` | Routing-Tabelle anzeigen |
| `nmcli connection show` | NetworkManager-Verbindungen anzeigen |
| `nmcli device status` | Gerätestatus anzeigen |

### Netzwerkkonfiguration: `nmtui` / `nmcli`

| Befehl | Aufgabe |
| --- | --- |
| `sudo nmtui` | Textbasierte Netzwerkkonfiguration |
| `sudo nmcli connection up "eth0"` | Verbindung aktivieren |

```bash
# Textbasierte Netzwerkkonfiguration
sudo nmtui
# Neue Verbindung hinzufügen
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Verbindung modifizieren
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Verbindung aktivieren
sudo nmcli connection up "eth0"
```

### Netzwerktests: `ping` / `curl` / `wget`

| Befehl | Aufgabe |
| --- | --- |
| `ping google.com` | Konnektivität testen |
| `telnet hostname 80` | Spezifischen Port testen |
| `wget http://example.com/file.txt` | Datei herunterladen |
| `curl -I http://example.com` | HTTP-Anfragen testen |

### Firewall-Verwaltung: `firewall-cmd`

| Befehl | Aufgabe |
| --- | --- |
| `sudo firewall-cmd --state` | Firewall-Status anzeigen |
| `sudo firewall-cmd --get-active-zones` | Aktive Zonen auflisten |
| `sudo firewall-cmd --permanent --add-service=http` | Dienst zur Firewall hinzufügen |
| `sudo firewall-cmd --reload` | Firewall-Regeln neu laden |

## Speicherverwaltung

### Festplattenverwaltung: `fdisk` / `parted`

| Befehl | Aufgabe |
| --- | --- |
| `sudo fdisk -l` | Festplattenpartitionen auflisten |
| `sudo fdisk /dev/sda` | Interaktiver Partitioneneditor |
| `sudo parted /dev/sda mklabel gpt` | Partitionstabelle erstellen |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Neue Partition erstellen |

### Dateisystemverwaltung: `mkfs` / `mount`

| Befehl | Aufgabe |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Ext4-Dateisystem erstellen |
| `sudo mount /dev/sda1 /mnt/data` | Dateisystem einbinden |
| `sudo umount /mnt/data` | Dateisystem aushängen |
| `sudo fsck /dev/sda1` | Dateisystem prüfen |

### LVM-Verwaltung: `pvcreate` / `vgcreate` / `lvcreate`

| Befehl | Aufgabe |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Physisches Volume erstellen |
| `sudo vgcreate vg_data /dev/sdb` | Volume Group erstellen |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Logisches Volume erstellen |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Logisches Volume erweitern |

### Mount-Konfiguration: `/etc/fstab`

| Befehl | Aufgabe |
| --- | --- |
| `sudo vi /etc/fstab` | fstab-Datei bearbeiten |
| `sudo mount -a` | fstab-Einträge testen |
| `mount \| column -t` | Eingebundene Dateisysteme anzeigen |

## Sicherheit & SELinux

### SELinux-Verwaltung: `getenforce` / `setenforce`

| Befehl | Aufgabe |
| --- | --- |
| `getenforce` | SELinux-Status prüfen |
| `sudo setenforce 0` | SELinux auf permissiv setzen |
| `sudo setenforce 1` | SELinux auf enforcing setzen |
| `ls -Z filename` | SELinux-Kontext prüfen |
| `sudo chcon -t httpd_exec_t /path/to/file` | SELinux-Kontext ändern |

### SELinux-Tools: `sealert` / `ausearch`

| Befehl | Aufgabe |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | SELinux-Warnungen prüfen |
| `sudo ausearch -m avc -ts recent` | Audit-Protokolle durchsuchen |

```bash
# SELinux-Warnungen prüfen
sudo sealert -a /var/log/audit/audit.log
# Audit-Protokolle durchsuchen
sudo ausearch -m avc -ts recent
# SELinux-Richtlinie generieren
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### SSH-Konfiguration: `/etc/ssh/sshd_config`

| Befehl | Aufgabe |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | SSH-Konfiguration bearbeiten |
| `sudo systemctl restart sshd` | SSH-Dienst neu starten |
| `ssh user@hostname` | SSH-Verbindung testen |
| `ssh-copy-id user@hostname` | SSH-Schlüssel kopieren |

### Systemaktualisierungen: `dnf update`

| Befehl | Aufgabe |
| --- | --- |
| `sudo dnf update` | Alle Pakete aktualisieren |
| `sudo dnf update --security` | Nur Sicherheitspatches aktualisieren |
| `dnf check-update --security` | Nach verfügbaren Updates suchen |
| `sudo systemctl enable dnf-automatic.timer` | Automatische Updates aktivieren |

## Leistungsüberwachung

### Systemüberwachung: `iostat` / `vmstat`

| Befehl | Aufgabe |
| --- | --- |
| `iostat -x 1` | E/A-Statistiken anzeigen |
| `vmstat 1` | Virtuelle Speicherstatistiken anzeigen |
| `ss -tuln` | Netzwerkstatistiken anzeigen |
| `iotop` | Festplatten-E/A anzeigen |

### Ressourcennutzung: `sar` / `top`

| Befehl | Aufgabe |
| --- | --- |
| `sar -u 1 3` | Systemaktivitätsbericht |
| `sar -r` | Speichernutzungsbericht |
| `sar -n DEV` | Netzwerkaktivitätsbericht |
| `uptime` | Lastdurchschnitt überwachen |

### Prozessanalyse: `strace` / `lsof`

| Befehl | Aufgabe |
| --- | --- |
| `strace -p 1234` | Systemaufrufe verfolgen |
| `lsof` | Geöffnete Dateien auflisten |
| `lsof -p 1234` | Von Prozess geöffnete Dateien anzeigen |
| `lsof -i` | Netzwerkverbindungen anzeigen |

### Leistungsoptimierung: `tuned`

| Befehl | Aufgabe |
| --- | --- |
| `tuned-adm list` | Verfügbare Profile auflisten |
| `tuned-adm active` | Aktives Profil anzeigen |
| `sudo tuned-adm profile throughput-performance` | Leistungsprofil einstellen |
| `sudo tuned-adm profile_mode` | Benutzerdefiniertes Profil erstellen |

## RHEL Installation & Einrichtung

### Systemregistrierung: `subscription-manager`

| Befehl | Aufgabe |
| --- | --- |
| `subscription-manager status` | Registriert das System beim Red Hat Customer Portal. |

```bash
# System registrieren
sudo subscription-manager
register --username
your_username
# Abonnements automatisch anhängen
sudo subscription-manager
attach --auto
# Verfügbare Abonnements auflisten
subscription-manager list --
available
# Systemstatus anzeigen
subscription-manager status
```

### Repository-Verwaltung: `dnf config-manager`

| Befehl | Aufgabe |
| --- | --- |
| `dnf repolist` | Verwaltet Software-Repositories. |

```bash
# Aktivierte Repositories auflisten
dnf repolist
# Repository aktivieren
sudo dnf config-manager --
enable repository-name
# Repository deaktivieren
sudo dnf config-manager --
disable repository-name
# Neues Repository hinzufügen
sudo dnf config-manager --add-
repo https://example.com/repo
```

### Systemkonfiguration: `hostnamectl` / `timedatectl`

| Befehl | Aufgabe |
| --- | --- |
| `hostnamectl` | Systeminformationen anzeigen |
| `timedatectl` | Zeiteinstellungen anzeigen |

```bash
# Hostname festlegen
sudo hostnamectl set-hostname
new-hostname
# Systeminformationen anzeigen
hostnamectl
# Zeitzone festlegen
sudo timedatectl set-timezone
America/New_York
# Zeiteinstellungen anzeigen
timedatectl
```

## Fehlerbehebung & Diagnose

### Systemprotokolle: `/var/log/`

| Befehl | Aufgabe |
| --- | --- |
| `sudo tail -f /var/log/messages` | Systemmeldungen anzeigen |
| `sudo tail -f /var/log/secure` | Authentifizierungsprotokolle anzeigen |
| `sudo journalctl -b` | Boot-Protokolle anzeigen |
| `dmesg \| tail` | Kernel-Meldungen anzeigen |

### Hardware-Diagnose: `dmidecode` / `lshw`

| Befehl | Aufgabe |
| --- | --- |
| `sudo dmidecode -t system` | Hardwareinformationen anzeigen |
| `sudo lshw -short` | Hardwarekomponenten auflisten |
| `sudo dmidecode -t memory` | Speicherinformationen prüfen |
| `lscpu` | CPU-Informationen anzeigen |

### Netzwerk-Fehlerbehebung: `netstat` / `ss`

| Befehl | Aufgabe |
| --- | --- |
| `ss -tuln` | Netzwerkverbindungen anzeigen |
| `ip route show` | Routing-Tabelle anzeigen |
| `nslookup google.com` | DNS-Auflösung testen |
| `traceroute google.com` | Netzwerkpfad verfolgen |

### Wiederherstellung & Rettung: `systemctl rescue`

| Befehl | Aufgabe |
| --- | --- |
| `sudo systemctl rescue` | In den Rettungsmodus wechseln |
| `sudo systemctl emergency` | In den Notfallmodus wechseln |
| `sudo systemctl reset-failed` | Fehlgeschlagene Dienste zurücksetzen |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Bootloader neu konfigurieren |

## Automatisierung & Skripterstellung

### Cron-Jobs: `crontab`

| Befehl | Aufgabe |
| --- | --- |
| `crontab -e` | Benutzer-Crontab bearbeiten |
| `crontab -l` | Benutzer-Crontab auflisten |
| `crontab -r` | Benutzer-Crontab entfernen |
| `0 2 * * * /path/to/script.sh` | Beispiel: Skript täglich um 2 Uhr morgens ausführen |

### Shell-Skripterstellung: `bash`

| Befehl | Aufgabe |
| --- | --- |
| `bash -n script.sh` | Erstellt und führt Shell-Skripte zur Automatisierung aus. |

```bash
#!/bin/bash
# Einfaches Backup-Skript
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Backup abgeschlossen: backup_$DATE.tar.gz"
```

### Umgebungsvariablen: `export` / `env`

| Befehl | Aufgabe |
| --- | --- |
| `export MY_VAR="value"` | Umgebungsvariable setzen |
| `env` | Alle Umgebungsvariablen anzeigen |
| `echo $PATH` | Spezifische Variable anzeigen |
| `export PATH=$PATH:/new/directory` | Zu PATH hinzufügen |

### Systemautomatisierung: `systemd timers`

| Befehl | Aufgabe |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Timer-Unit-Datei erstellen |
| `systemctl list-timers` | Aktive Timer auflisten |

```bash
# Timer-Unit-Datei erstellen
sudo vi /etc/systemd/system/backup.timer
# Timer aktivieren und starten
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# Aktive Timer auflisten
systemctl list-timers
```

## Relevante Links

- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [Git Spickzettel](./git.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Ansible Spickzettel](./ansible.md)
- [DevOps Spickzettel](./devops.md)
- [Cybersicherheit Spickzettel](./cybersecurity.md)
