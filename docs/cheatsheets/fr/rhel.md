---
reference: commands
title: 'Fiche Mémo Red Hat Enterprise Linux | LabEx'
description: "Apprenez l'administration de Red Hat Enterprise Linux (RHEL) avec cette fiche mémo complète. Référence rapide pour les commandes RHEL, la gestion système, SELinux, la gestion des paquets et l'administration Linux d'entreprise."
pdfUrl: '/cheatsheets/pdf/red-hat-linux-cheatsheet.pdf'
---

# Feuille de triche Red Hat Enterprise Linux

> [Apprenez Red Hat Enterprise Linux avec des Labs Pratiques](https://labex.io/fr/learn/rhel)
>
> Apprenez Red Hat Enterprise Linux grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours RHEL complets couvrant l'administration système essentielle, la gestion des paquets, la gestion des services, la configuration réseau, la gestion du stockage et la sécurité. Maîtrisez les opérations Linux d'entreprise et les techniques de gestion de système.

## Informations Système et Surveillance

### Version du Système : `cat /etc/redhat-release`

<!-- quick: cat /etc/redhat-release -->

| Commande | Action |
| --- | --- |
| `cat /etc/redhat-release` | Afficher la version RHEL |
| `cat /etc/os-release` | Méthode alternative |
| `uname -r` | Afficher la version du noyau |
| `uname -m` | Afficher l'architecture du système |

### Performance du Système : `top` / `htop`

| Commande | Action |
| --- | --- |
| `top` | Moniteur de processus en temps réel |
| `htop` | Visionneuse de processus améliorée (si installée) |
| `pstree` | Afficher l'arborescence des processus |
| `ps aux` | Afficher tous les processus |

### Informations Mémoire : `free` / `cat /proc/meminfo`

<!-- quick: free -h -->

| Commande | Action |
| --- | --- |
| `free -h` | Afficher l'utilisation de la mémoire en format lisible par l'homme |
| `cat /proc/meminfo` | Afficher les informations détaillées sur la mémoire |
| `swapon --show` | Afficher l'utilisation du swap |

### Utilisation du Disque : `df` / `du`

<!-- quick: df -h -->

| Commande | Action |
| --- | --- |
| `df -h` | Afficher l'utilisation du système de fichiers |
| `du -sh /var/log/*` | Afficher les tailles des répertoires |
| `du -h --max-depth=1 / \| sort -hr` | Afficher les plus grands répertoires |

### Temps de Fonctionnement du Système : `uptime` / `who`

| Commande | Action |
| --- | --- |
| `uptime` | Afficher le temps de fonctionnement et la charge du système |
| `who` | Afficher les utilisateurs connectés |
| `whoami` | Afficher l'utilisateur actuel |
| `last` | Afficher les dernières connexions |

### Informations Matérielles : `lscpu` / `lsblk`

| Commande | Action |
| --- | --- |
| `lscpu` | Afficher les informations du CPU |
| `lsblk` | Afficher les périphériques de bloc |
| `lspci` | Afficher les périphériques PCI |
| `lsusb` | Afficher les périphériques USB |

## Gestion des Paquets

### Installation de Paquets : `dnf install` / `yum install`

| Commande | Action |
| --- | --- |
| `sudo dnf install package-name` | Installer un paquet (RHEL 8+) |
| `sudo yum install package-name` | Installer un paquet (RHEL 7) |
| `sudo rpm -i package.rpm` | Installer un fichier RPM local |

```bash
# Installer un paquet (RHEL 8+)
sudo dnf install package-name
# Installer un paquet (RHEL 7)
sudo yum install package-name
# Installer un fichier RPM local
sudo rpm -i package.rpm
# Installer depuis un dépôt spécifique
sudo dnf install --enablerepo=repo-
name package
```

:::quiz rhel-package-1
Quelle est la différence entre `dnf` et `yum` dans RHEL ?

- [x] dnf est le gestionnaire de paquets plus récent pour RHEL 8+, yum est utilisé dans RHEL 7
- [ ] dnf est pour les paquets de développement, yum est pour la production
- [ ] Il n'y a pas de différence, ils sont identiques
- [ ] dnf est obsolète, yum doit toujours être utilisé

DNF (Dandified YUM) est la version de nouvelle génération de YUM et est le gestionnaire de paquets par défaut dans RHEL 8 et versions ultérieures. YUM est toujours utilisé dans RHEL 7. DNF offre de meilleures performances et une meilleure résolution des dépendances.
:::

### Mises à Jour de Paquets : `dnf update` / `yum update`

| Commande | Action |
| --- | --- |
| `sudo dnf update` | Mettre à jour tous les paquets |
| `sudo dnf update package-name` | Mettre à jour un paquet spécifique |
| `dnf check-update` | Vérifier les mises à jour disponibles |
| `sudo dnf update --security` | Mettre à jour uniquement les correctifs de sécurité |

### Informations sur les Paquets : `dnf info` / `rpm -q`

<!-- quick: dnf info bash -->

| Commande | Action |
| --- | --- |
| `dnf info package-name` | Afficher les informations sur le paquet |
| `rpm -qa` | Lister les paquets installés |
| `dnf search keyword` | Rechercher des paquets |
| `dnf deplist package-name` | Afficher les dépendances du paquet |

## Opérations sur les Fichiers et Répertoires

### Navigation : `cd` / `pwd` / `ls`

| Commande | Action |
| --- | --- |
| `cd /path/to/directory` | Changer de répertoire |
| `pwd` | Afficher le répertoire courant |
| `ls -la` | Lister les fichiers et répertoires |
| `ls -lh` | Lister avec les tailles de fichiers |
| `ls -a` | Afficher les fichiers cachés |

### Opérations sur les Fichiers : `cp` / `mv` / `rm`

| Commande | Action |
| --- | --- |
| `cp source.txt destination.txt` | Copier un fichier |
| `cp -r /source/dir/ /dest/dir/` | Copier un répertoire récursivement |
| `mv oldname.txt newname.txt` | Déplacer/renommer un fichier |
| `rm filename.txt` | Supprimer un fichier |
| `rm -rf directory/` | Supprimer un répertoire récursivement |

:::quiz rhel-file-ops-1
Que fait `cp -r` ?

- [ ] Copie uniquement les fichiers
- [x] Copie les répertoires récursivement, y compris tous les sous-répertoires et fichiers
- [ ] Supprime les fichiers
- [ ] Renomme les fichiers

L'option `-r` (récursif) permet à `cp` de copier les répertoires et leur contenu, y compris tous les sous-répertoires et fichiers qu'ils contiennent. Sans `-r`, `cp` ne peut pas copier les répertoires.
:::

### Contenu des Fichiers : `cat` / `less` / `head` / `tail`

| Commande | Action |
| --- | --- |
| `cat filename.txt` | Afficher le contenu du fichier |
| `less filename.txt` | Visualiser le fichier page par page |
| `head filename.txt` | Afficher les 10 premières lignes |
| `tail filename.txt` | Afficher les 10 dernières lignes |
| `tail -f /var/log/messages` | Suivre un fichier journal en temps réel |

:::quiz rhel-tail-1
Que fait `tail -f /var/log/messages` ?

- [ ] Affiche uniquement les 10 premières lignes
- [ ] Supprime le fichier journal
- [x] Affiche les 10 dernières lignes et suit les nouvelles entrées en temps réel
- [ ] Archive le fichier journal

L'option `-f` (follow) fait suivre le fichier à `tail`, affichant les nouvelles entrées de journal au fur et à mesure qu'elles sont écrites. Ceci est essentiel pour la surveillance des journaux en temps réel et le dépannage.
:::

### Permissions des Fichiers : `chmod` / `chown` / `chgrp`

| Commande | Action |
| --- | --- |
| `chmod 755 script.sh` | Changer les permissions d'un fichier |
| `sudo chown user:group filename.txt` | Changer la propriété d'un fichier |
| `sudo chgrp newgroup filename.txt` | Changer la propriété du groupe |
| `sudo chmod -R 644 /path/to/directory/` | Changement de permission récursif |

### Recherche de Fichiers : `find` / `locate` / `grep`

| Commande | Action |
| --- | --- |
| `find /path -name "*.txt"` | Trouver des fichiers par nom |
| `find /path -size +100M` | Trouver des fichiers par taille |
| `grep "pattern" filename.txt` | Rechercher du texte dans les fichiers |
| `grep -r "pattern" /path/to/directory/` | Recherche de texte récursive |

### Archive et Compression : `tar` / `gzip`

| Commande | Action |
| --- | --- |
| `tar -czf archive.tar.gz /path/to/directory/` | Créer une archive tar |
| `tar -xzf archive.tar.gz` | Extraire une archive tar |
| `zip -r archive.zip /path/to/directory/` | Créer une archive zip |
| `unzip archive.zip` | Extraire une archive zip |

## Gestion des Services

### Contrôle des Services : `systemctl`

| Commande | Action |
| --- | --- |
| `sudo systemctl start service-name` | Démarrer un service |
| `sudo systemctl stop service-name` | Arrêter un service |
| `sudo systemctl restart service-name` | Redémarrer un service |
| `systemctl status service-name` | Vérifier l'état du service |
| `sudo systemctl enable service-name` | Activer le service au démarrage |
| `sudo systemctl disable service-name` | Désactiver le service au démarrage |

### Informations sur les Services : `systemctl list-units`

<!-- quick: systemctl status sshd -->

| Commande | Action |
| --- | --- |
| `systemctl list-units --type=service` | Lister tous les services actifs |
| `systemctl list-unit-files --type=service --state=enabled` | Lister tous les services activés |
| `systemctl list-dependencies service-name` | Afficher les dépendances du service |

### Journaux Système : `journalctl`

<!-- quick: journalctl -b -p err -->

| Commande | Action |
| --- | --- |
| `journalctl` | Voir tous les journaux |
| `journalctl -u service-name` | Voir les journaux pour un service spécifique |
| `journalctl -f` | Suivre les journaux en temps réel |
| `journalctl -b` | Voir les journaux du dernier démarrage |
| `journalctl --since "2024-01-01" --until "2024-01-31"` | Voir les journaux par plage horaire |

### Gestion des Processus : `ps` / `kill` / `killall`

| Commande | Action |
| --- | --- |
| `ps aux` | Afficher les processus en cours d'exécution |
| `kill 1234` | Tuer un processus par PID |
| `killall process-name` | Tuer un processus par nom |
| `kill -9 1234` | Tuer un processus de force |
| `pstree` | Afficher la hiérarchie des processus |

## Gestion des Utilisateurs et Groupes

### Gestion des Utilisateurs : `useradd` / `usermod` / `userdel`

| Commande | Action |
| --- | --- |
| `sudo useradd -m username` | Ajouter un nouvel utilisateur |
| `sudo passwd username` | Définir le mot de passe de l'utilisateur |
| `sudo userdel -r username` | Supprimer un compte utilisateur |
| `sudo usermod -L username` | Verrouiller un compte utilisateur |

```bash
# Ajouter un nouvel utilisateur
sudo useradd -m username
# Définir le mot de passe de l'utilisateur
sudo passwd username
# Modifier le compte utilisateur
sudo usermod -aG groupname
username
# Supprimer un compte utilisateur
sudo userdel -r username
# Verrouiller un compte utilisateur
sudo usermod -L username
```

### Gestion des Groupes : `groupadd` / `groupmod` / `groupdel`

| Commande | Action |
| --- | --- |
| `sudo groupadd groupname` | Ajouter un nouveau groupe |
| `sudo groupdel groupname` | Supprimer un groupe |
| `groups username` | Lister les groupes d'un utilisateur |

```bash
# Ajouter un nouveau groupe
sudo groupadd groupname
# Ajouter un utilisateur à un groupe
sudo usermod -aG groupname
username
# Supprimer un utilisateur d'un groupe
sudo gpasswd -d username
groupname
# Supprimer un groupe
sudo groupdel groupname
# Lister les groupes d'un utilisateur
groups username
```

### Contrôle d'Accès : `su` / `sudo`

| Commande | Action |
| --- | --- |
| `su -` | Passer à l'utilisateur root |
| `su - username` | Passer à un utilisateur spécifique |
| `sudo command` | Exécuter une commande en tant que root |
| `sudo visudo` | Éditer le fichier sudoers |
| `sudo -l` | Vérifier les permissions sudo |

## Configuration Réseau

### Informations Réseau : `ip` / `nmcli`

| Commande | Action |
| --- | --- |
| `ip addr show` | Afficher les interfaces réseau |
| `ip route show` | Afficher la table de routage |
| `nmcli connection show` | Afficher les connexions du gestionnaire de réseau |
| `nmcli device status` | Afficher l'état du périphérique |

### Configuration Réseau : `nmtui` / `nmcli`

| Commande | Action |
| --- | --- |
| `sudo nmtui` | Configuration réseau textuelle |
| `sudo nmcli connection up "eth0"` | Activer la connexion |

```bash
# Configuration réseau textuelle
sudo nmtui
# Ajouter une nouvelle connexion
sudo nmcli connection add type ethernet con-name
"eth0" ifname eth0
# Modifier la connexion
sudo nmcli connection modify "eth0" ipv4.addresses
192.168.1.100/24
# Activer la connexion
sudo nmcli connection up "eth0"
```

### Test Réseau : `ping` / `curl` / `wget`

| Commande | Action |
| --- | --- |
| `ping google.com` | Tester la connectivité |
| `telnet hostname 80` | Tester un port spécifique |
| `wget http://example.com/file.txt` | Télécharger un fichier |
| `curl -I http://example.com` | Tester les requêtes HTTP |

### Gestion du Pare-feu : `firewall-cmd`

| Commande | Action |
| --- | --- |
| `sudo firewall-cmd --state` | Afficher l'état du pare-feu |
| `sudo firewall-cmd --get-active-zones` | Lister les zones actives |
| `sudo firewall-cmd --permanent --add-service=http` | Ajouter un service au pare-feu |
| `sudo firewall-cmd --reload` | Recharger les règles du pare-feu |

## Gestion du Stockage

### Gestion des Disques : `fdisk` / `parted`

| Commande | Action |
| --- | --- |
| `sudo fdisk -l` | Lister les partitions de disque |
| `sudo fdisk /dev/sda` | Éditeur de partition interactif |
| `sudo parted /dev/sda mklabel gpt` | Créer une table de partition |
| `sudo parted /dev/sda mkpart primary ext4 1MiB 100GiB` | Créer une nouvelle partition |

### Gestion des Systèmes de Fichiers : `mkfs` / `mount`

| Commande | Action |
| --- | --- |
| `sudo mkfs.ext4 /dev/sda1` | Créer un système de fichiers ext4 |
| `sudo mount /dev/sda1 /mnt/data` | Monter un système de fichiers |
| `sudo umount /mnt/data` | Démonter un système de fichiers |
| `sudo fsck /dev/sda1` | Vérifier le système de fichiers |

### Gestion LVM : `pvcreate` / `vgcreate` / `lvcreate`

| Commande | Action |
| --- | --- |
| `sudo pvcreate /dev/sdb` | Créer un volume physique |
| `sudo vgcreate vg_data /dev/sdb` | Créer un groupe de volumes |
| `sudo lvcreate -L 10G -n lv_data vg_data` | Créer un volume logique |
| `sudo lvextend -L +5G /dev/vg_data/lv_data` | Étendre un volume logique |

### Configuration de Montage : `/etc/fstab`

| Commande | Action |
| --- | --- |
| `sudo vi /etc/fstab` | Éditer le fichier fstab |
| `sudo mount -a` | Tester les entrées fstab |
| `mount \| column -t` | Afficher les systèmes de fichiers montés |

## Sécurité et SELinux

### Gestion SELinux : `getenforce` / `setenforce`

| Commande | Action |
| --- | --- |
| `getenforce` | Vérifier l'état SELinux |
| `sudo setenforce 0` | Définir SELinux en mode permissif |
| `sudo setenforce 1` | Définir SELinux en mode enforcing |
| `ls -Z filename` | Vérifier le contexte SELinux |
| `sudo chcon -t httpd_exec_t /path/to/file` | Changer le contexte SELinux |

### Outils SELinux : `sealert` / `ausearch`

| Commande | Action |
| --- | --- |
| `sudo sealert -a /var/log/audit/audit.log` | Vérifier les alertes SELinux |
| `sudo ausearch -m avc -ts recent` | Rechercher dans les journaux d'audit |

```bash
# Vérifier les alertes SELinux
sudo sealert -a /var/log/audit/audit.log
# Rechercher dans les journaux d'audit
sudo ausearch -m avc -ts recent
# Générer une politique SELinux
sudo audit2allow -M mypolicy < /var/log/audit/audit.log
```

### Configuration SSH : `/etc/ssh/sshd_config`

| Commande | Action |
| --- | --- |
| `sudo vi /etc/ssh/sshd_config` | Éditer la configuration SSH |
| `sudo systemctl restart sshd` | Redémarrer le service SSH |
| `ssh user@hostname` | Tester la connexion SSH |
| `ssh-copy-id user@hostname` | Copier la clé SSH |

### Mises à Jour du Système : `dnf update`

| Commande | Action |
| --- | --- |
| `sudo dnf update` | Mettre à jour tous les paquets |
| `sudo dnf update --security` | Mettre à jour uniquement les correctifs de sécurité |
| `dnf check-update --security` | Vérifier les mises à jour disponibles |
| `sudo systemctl enable dnf-automatic.timer` | Activer les mises à jour automatiques |

## Surveillance des Performances

### Surveillance du Système : `iostat` / `vmstat`

| Commande | Action |
| --- | --- |
| `iostat -x 1` | Afficher les statistiques d'E/S |
| `vmstat 1` | Afficher les statistiques de mémoire virtuelle |
| `ss -tuln` | Afficher les statistiques réseau |
| `iotop` | Afficher les E/S disque |

### Utilisation des Ressources : `sar` / `top`

| Commande | Action |
| --- | --- |
| `sar -u 1 3` | Rapport d'activité système |
| `sar -r` | Rapport d'utilisation de la mémoire |
| `sar -n DEV` | Rapport d'activité réseau |
| `uptime` | Surveillance de la charge moyenne |

### Analyse des Processus : `strace` / `lsof`

| Commande | Action |
| --- | --- |
| `strace -p 1234` | Tracer les appels système |
| `lsof` | Lister les fichiers ouverts |
| `lsof -p 1234` | Afficher les fichiers ouverts par un processus |
| `lsof -i` | Afficher les connexions réseau |

### Optimisation des Performances : `tuned`

| Commande | Action |
| --- | --- |
| `tuned-adm list` | Lister les profils disponibles |
| `tuned-adm active` | Afficher le profil actif |
| `sudo tuned-adm profile throughput-performance` | Définir le profil de performance |
| `sudo tuned-adm profile_mode` | Créer un profil personnalisé |

## Installation et Configuration RHEL

### Enregistrement du Système : `subscription-manager`

| Commande | Action |
| --- | --- |
| `subscription-manager status` | Enregistrer le système auprès du Portail Client Red Hat. |

```bash
# Enregistrer le système
sudo subscription-manager
register --username
your_username
# Attacher automatiquement les abonnements
sudo subscription-manager
attach --auto
# Lister les abonnements disponibles
subscription-manager list --
available
# Afficher l'état du système
subscription-manager status
```

### Gestion des Dépôts : `dnf config-manager`

| Commande | Action |
| --- | --- |
| `dnf repolist` | Gérer les dépôts de logiciels. |

```bash
# Lister les dépôts activés
dnf repolist
# Activer un dépôt
sudo dnf config-manager --
enable repository-name
# Désactiver un dépôt
sudo dnf config-manager --
disable repository-name
# Ajouter un nouveau dépôt
sudo dnf config-manager --add-
repo https://example.com/repo
```

### Configuration Système : `hostnamectl` / `timedatectl`

| Commande | Action |
| --- | --- |
| `hostnamectl` | Afficher les informations système |
| `timedatectl` | Afficher les paramètres d'heure |

```bash
# Définir le nom d'hôte
sudo hostnamectl set-hostname
new-hostname
# Afficher les informations système
hostnamectl
# Définir le fuseau horaire
sudo timedatectl set-timezone
America/New_York
# Afficher les paramètres d'heure
timedatectl
```

## Dépannage et Diagnostic

### Journaux Système : `/var/log/`

| Commande | Action |
| --- | --- |
| `sudo tail -f /var/log/messages` | Voir les messages système |
| `sudo tail -f /var/log/secure` | Voir les journaux d'authentification |
| `sudo journalctl -b` | Voir les journaux de démarrage |
| `dmesg \| tail` | Voir les messages du noyau |

### Diagnostic Matériel : `dmidecode` / `lshw`

| Commande | Action |
| --- | --- |
| `sudo dmidecode -t system` | Afficher les informations matérielles |
| `sudo lshw -short` | Lister les composants matériels |
| `sudo dmidecode -t memory` | Vérifier les informations mémoire |
| `lscpu` | Afficher les informations CPU |

### Dépannage Réseau : `netstat` / `ss`

| Commande | Action |
| --- | --- |
| `ss -tuln` | Afficher les connexions réseau |
| `ip route show` | Afficher la table de routage |
| `nslookup google.com` | Tester la résolution DNS |
| `traceroute google.com` | Tracer le chemin réseau |

### Récupération et Secours : `systemctl rescue`

| Commande | Action |
| --- | --- |
| `sudo systemctl rescue` | Entrer en mode secours |
| `sudo systemctl emergency` | Entrer en mode urgence |
| `sudo systemctl reset-failed` | Réinitialiser les services échoués |
| `sudo grub2-mkconfig -o /boot/grub2/grub.cfg` | Reconfigurer le chargeur de démarrage |

## Automatisation et Scripting

### Tâches Cron : `crontab`

| Commande | Action |
| --- | --- |
| `crontab -e` | Éditer la crontab de l'utilisateur |
| `crontab -l` | Lister la crontab de l'utilisateur |
| `crontab -r` | Supprimer la crontab de l'utilisateur |
| `0 2 * * * /path/to/script.sh` | Exemple : Exécuter un script tous les jours à 2h du matin |

### Scripting Shell : `bash`

| Commande | Action |
| --- | --- |
| `bash -n script.sh` | Créer et exécuter des scripts shell pour l'automatisation. |

```bash
#!/bin/bash
# Script de sauvegarde simple
DATE=$(date +%Y%m%d)
tar -czf backup_$DATE.tar.gz /home/user/documents
echo "Sauvegarde terminée : backup_$DATE.tar.gz"
```

### Variables d'Environnement : `export` / `env`

| Commande | Action |
| --- | --- |
| `export MY_VAR="value"` | Définir une variable d'environnement |
| `env` | Afficher toutes les variables d'environnement |
| `echo $PATH` | Afficher une variable spécifique |
| `export PATH=$PATH:/new/directory` | Ajouter à PATH |

### Automatisation Système : `systemd timers`

| Commande | Action |
| --- | --- |
| `sudo vi /etc/systemd/system/backup.timer` | Créer un fichier d'unité timer |
| `systemctl list-timers` | Lister les timers actifs |

```bash
# Créer un fichier d'unité timer
sudo vi /etc/systemd/system/backup.timer
# Activer et démarrer le timer
sudo systemctl enable backup.timer
sudo systemctl start backup.timer
# Lister les timers actifs
systemctl list-timers
```

## Liens Pertinents

- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Cybersécurité](./cybersecurity.md)
