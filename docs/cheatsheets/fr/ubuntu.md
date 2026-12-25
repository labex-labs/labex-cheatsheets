---
reference: commands
title: "Aide-mémoire des commandes Ubuntu | LabEx"
description: "Vérifiez la version d’Ubuntu, simulez les mises à niveau avec APT, gérez les paquets Snap et dépannez systemd, Netplan, SSH et UFW."
pdfUrl: '/cheatsheets/pdf/fr/ubuntu-cheatsheet.pdf'
---

# Aide-mémoire des commandes Ubuntu

> [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
>
> Vérifiez la version d’Ubuntu, simulez les mises à niveau avec APT, gérez les paquets Snap et dépannez systemd, Netplan, SSH et UFW.

## Version et mise à niveau d’Ubuntu

<!-- anchors: informations-et-etat-du-systeme installation-et-configuration-du-systeme options-de-distribution-ubuntu-centos-debian -->

### Version et noyau

<!-- quick[Version d’Ubuntu]: cat /etc/os-release -->

<!-- anchors: informations-systeme-uname informations-materielles-lscpu-lsblk temps-de-fonctionnement-du-systeme-uptime date-et-heure-date-timedatectl -->

| Commande | Action |
| --- | --- |
| `cat /etc/os-release` | Version et nom de code |
| `uname -a` | Noyau actif et architecture |
| `dpkg --print-architecture` | Architecture native des paquets |
| `uptime -s` | Dernier démarrage |

### Avant de changer de version

<!-- anchors: mises-a-jour-du-systeme-correctifs-de-securite -->

| Commande | Action |
| --- | --- |
| `sudo apt update` | Actualiser l’index des paquets |
| `apt list --upgradable` | Lister les mises à jour |
| `sudo apt -s full-upgrade` | Simuler aussi les suppressions |
| `sudo apt full-upgrade` | Vérifier les retraits avant validation |
| `sudo do-release-upgrade -c` | Chercher une version d’Ubuntu |
| `sudo do-release-upgrade` | Démarrer après mise à jour et sauvegarde |

:::quiz ubuntu-release-1
Quelle commande vérifie si une nouvelle version d’Ubuntu existe sans lancer la mise à niveau ?

- [ ] `apt list --upgradable`
- [x] `do-release-upgrade -c`
- [ ] `uname -a`
- [ ] `apt update`

L’option -c vérifie seulement la disponibilité d’une version. APT gère les paquets de la version actuelle.
:::

## Paquets et dépôts

<!-- anchors: gestion-des-paquets yumdnf-rhelfedora-yum-dnf -->

### Versions et sources APT

<!-- quick[Version candidate APT]: apt-cache policy curl -->

<!-- anchors: apt-debianubuntu-apt-apt-get -->

| Commande | Action |
| --- | --- |
| `apt-cache policy curl` | Version installée et candidate |
| `apt show curl` | Dépendances et description |
| `sudo apt install curl` | Installer ou mettre à jour curl |
| `apt-mark showhold` | Lister les paquets bloqués |
| `ls /etc/apt/sources.list.d/` | Repérer les fichiers .sources et .list |

### Retrouver les fichiers avec dpkg

| Commande | Action |
| --- | --- |
| `dpkg -S /usr/bin/apt` | Quel paquet fournit ce fichier ? |
| `dpkg -L coreutils` | Fichiers fournis par coreutils |
| `dpkg -s openssh-server` | État de l’installation locale |

### Paquets Snap

<!-- quick[Mises à jour Snap]: snap refresh --list -->

<!-- anchors: paquets-snap-snap paquets-flatpak-flatpak -->

| Commande | Action |
| --- | --- |
| `snap list` | Snaps installés et canaux |
| `snap refresh --list` | Voir les mises à jour en attente |
| `sudo snap refresh firefox` | Mettre à jour le snap Firefox |
| `snap changes` | Consulter les opérations récentes |

:::quiz ubuntu-dpkg-1
Quelle commande identifie le paquet installé qui fournit un fichier ?

- [ ] `dpkg -L coreutils`
- [ ] `apt list --upgradable`
- [x] `dpkg -S /usr/bin/apt`
- [ ] `snap changes`

L’option -S recherche par chemin et -L liste les fichiers du paquet.
:::

## Utilisateurs, sudo et SSH

<!-- anchors: gestion-des-utilisateurs-et-des-permissions configuration-initiale-utilisateurs-reseau-ssh -->

### Comptes et droits

<!-- anchors: utilisateurs-actuels-who-w operations-utilisateur-useradd-usermod-userdel gestion-des-groupes-groupadd-groups changer-dutilisateur-su-sudo gestion-des-mots-de-passe-passwd-chage -->

| Commande | Action |
| --- | --- |
| `id` | UID et groupes actuels |
| `getent group sudo` | Consulter le groupe sudo |
| `sudo -l` | Lister les commandes autorisées |
| `sudo adduser devuser` | Créer le compte devuser |

### Clés SSH et permissions

<!-- anchors: operations-sur-les-fichiers-et-repertoires lister-les-fichiers-ls naviguer-dans-les-repertoires-cd-pwd creer-et-supprimer-mkdir-rmdir-rm voir-le-contenu-des-fichiers-cat-less-head-tail copier-et-deplacer-cp-mv trouver-des-fichiers-find-locate permissions-des-fichiers-chmod-chown transfert-de-fichiers-scp-rsync shell-et-scripting historique-des-commandes-history alias-et-fonctions-alias redirection-dentreesortie configuration-de-lenvironnement-bashrc-profile variables-denvironnement-env -->

| Commande | Action |
| --- | --- |
| `pwd` | Vérifier le répertoire courant |
| `ls -ld ~/.ssh` | Vérifier propriétaire et droits |
| `chmod 700 ~/.ssh` | Réserver le dossier au propriétaire |
| `chmod 600 ~/.ssh/authorized_keys` | Lecture et écriture pour le seul propriétaire |

:::quiz linux-cd-pwd-1
Quelle commande affiche le répertoire de travail actuel ?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

La commande `pwd` (print working directory) affiche le chemin complet du répertoire courant dans lequel vous vous trouvez.
:::

:::quiz linux-chmod-1
Que définit `chmod 755 nom_fichier` comme permissions ?

- [ ] Lecture, écriture, exécution pour le propriétaire ; lecture pour le groupe et les autres
- [ ] Lecture, écriture pour le propriétaire ; lecture, exécution pour le groupe et les autres
- [x] Lecture, écriture, exécution pour le propriétaire ; lecture, exécution pour le groupe et les autres
- [ ] Lecture, écriture pour le propriétaire ; lecture pour le groupe et les autres

`chmod 755` définit : propriétaire = 7 (rwx), groupe = 5 (r-x), autres = 5 (r-x). C'est un ensemble de permissions courant pour les fichiers exécutables et les répertoires.
:::

### Valider OpenSSH avant rechargement

| Commande | Action |
| --- | --- |
| `sudo sshd -t` | Vérifier la syntaxe et les clés hôte |
| `sudo sshd -T` | Afficher la configuration effective |
| `sudo sshd -t && sudo systemctl reload ssh` | Gardez la session et testez une autre connexion |

## Services et processus

<!-- anchors: gestion-des-processus moniteur-systeme-htop-systemctl problemes-de-service-systemctl -->

### Unités systemd en échec

<!-- quick[Unités en échec]: systemctl --failed -->

| Commande | Action |
| --- | --- |
| `systemctl --failed` | Lister les échecs |
| `systemctl status cron` | État et derniers messages |
| `systemctl is-enabled cron` | Démarrage automatique activé ? |
| `systemctl cat cron` | Voir l’unité et ses surcharges |

### Appliquer les changements

| Commande | Action |
| --- | --- |
| `sudo systemctl daemon-reload` | Relire les fichiers d’unité |
| `sudo systemctl restart cron` | Redémarrer le planificateur |
| `sudo systemctl enable --now cron` | Démarrer et activer au démarrage |
| `systemctl list-timers --all` | Voir les tâches planifiées dont APT |

### Examiner un processus

<!-- anchors: liste-des-processus-ps tuer-les-processus-kill-killall taches-darriere-plan-jobs-bg-fg charge-systeme-top-htop -->

| Commande | Action |
| --- | --- |
| `pgrep -a -x cron` | Chercher le nom exact cron |
| `ps -C cron -o pid,user,etime,cmd` | Propriétaire et durée d’exécution |
| `kill -l 9` | Identifier le signal 9 sans l’envoyer |

:::quiz linux-kill-1
Quel signal `kill -9` envoie-t-il à un processus ?

- [ ] SIGTERM (terminer gracieusement)
- [ ] SIGHUP (raccrocher)
- [ ] SIGINT (interruption)
- [x] SIGKILL (tuer de force, ne peut être ignoré)

`kill -9` envoie SIGKILL, qui termine un processus de force immédiatement. Ce signal ne peut être intercepté ou ignoré par le processus, ce qui le rend utile pour tuer les processus qui ne répondent pas.
:::

## Netplan, IP et DNS

<!-- anchors: operations-reseau -->

### Configuration de Netplan

<!-- anchors: configuration-reseau-ip-ifconfig -->

| Commande | Action |
| --- | --- |
| `ls /etc/netplan/` | Repérer les fichiers YAML |
| `sudo netplan get ethernets` | Lire les réglages Ethernet fusionnés |
| `sudo netplan generate` | Générer les fichiers sans les appliquer |
| `sudo netplan try --timeout 120` | En console, vérifier le réseau avant de confirmer sous 120 s |

### Routes et résolution DNS

<!-- quick[Adresses IP]: ip -br addr -->

<!-- anchors: test-reseau-ping-traceroute -->

| Commande | Action |
| --- | --- |
| `ip -br addr` | Adresses par interface |
| `ip route show default` | Route IPv4 par défaut |
| `resolvectl status` | Serveurs DNS par interface |
| `resolvectl query ubuntu.com` | Tester la résolution |
| `ping -c 4 127.0.0.1` | Tester la boucle locale uniquement |

:::quiz linux-ping-1
Que fait la commande `ping -c 4` ?

- [ ] Ping avec un délai d'attente de 4 secondes
- [x] Envoie 4 paquets ping et s'arrête
- [ ] Ping 4 hôtes différents
- [ ] Attend 4 secondes entre les pings

L'option `-c` spécifie le nombre de paquets à envoyer. `ping -c 4` enverra exactement 4 paquets de requête ICMP et s'arrêtera ensuite, affichant les résultats.
:::

## Pare-feu UFW

<!-- anchors: securite-et-bonnes-pratiques configuration-du-pare-feu-ufw-iptables -->

### Vérifier les ports et les règles

<!-- quick[État du pare-feu UFW]: sudo ufw status verbose -->

<!-- anchors: analyse-des-ports-et-connexions-netstat-ss -->

| Commande | Action |
| --- | --- |
| `sudo ss -lntp` | Écoutes TCP et processus |
| `sudo ufw status verbose` | État et politiques si actif |
| `sudo ufw status numbered` | Numéroter les règles actives |

### Avant d’autoriser SSH

| Commande | Action |
| --- | --- |
| `sudo ufw app info OpenSSH` | Vérifier le port du profil installé |
| `sudo ufw --dry-run allow OpenSSH` | Simulation seule. Vérifier le port réel |
| `sudo ufw show added` | Voir les règles même si UFW est inactif |

:::quiz ubuntu-ufw-1
Quelle option permet de simuler une modification UFW sans l’appliquer ?

- [x] `--dry-run`
- [ ] `--force`
- [ ] `--version`
- [ ] `--help`

La simulation affiche les changements sans modifier le pare-feu.
:::

## Journaux et récupération

<!-- anchors: traitement-de-texte-et-recherche fichiers-journaux-journalctl-dmesg surveillance-des-journaux-evenements-de-securite -->

### Journaux de démarrage et SSH

<!-- quick[Erreurs depuis le démarrage]: sudo journalctl -b -p err -->

<!-- anchors: demarrage-et-installation-usb-reseau problemes-de-demarrage-recuperation-grub -->

| Commande | Action |
| --- | --- |
| `sudo journalctl -b -p err` | Erreurs et niveaux plus graves depuis le démarrage |
| `sudo journalctl --list-boots` | Lister les démarrages conservés |
| `sudo journalctl -b -1 -e` | Fin du démarrage précédent si conservé |
| `sudo journalctl -u ssh -n 50 --no-pager` | 50 derniers messages SSH |

### Historique et réparation APT

<!-- anchors: recherche-de-texte-grep manipulation-de-texte-sed-awk trier-et-compter-sort-uniq-wc couper-et-coller-cut-paste -->

| Commande | Action |
| --- | --- |
| `grep -i 'upgrade:' /var/log/apt/history.log` | Retrouver les mises à niveau du journal actuel |
| `sudo dpkg --audit` | Repérer les installations incomplètes |
| `sudo dpkg --configure -a` | Reprendre la configuration quand APT est libre |
| `sudo apt-get -s --fix-broken install` | Simuler la réparation des dépendances |

:::quiz linux-grep-1
Quelle option `grep` effectue une recherche insensible à la casse ?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

L'option `-i` rend grep insensible à la casse, il correspondra donc aux lettres majuscules et minuscules. Par exemple, `grep -i "erreur" fichier.txt` correspondra à "Erreur", "ERREUR" et "erreur".
:::

## Stockage et mémoire

<!-- anchors: surveillance-et-performance-du-systeme depannage-et-recuperation problemes-de-performance-analyse-des-ressources -->

### Manque d’espace ou de mémoire

<!-- quick[Espace disque libre]: df -h / /boot -->

<!-- anchors: espace-disque-du utilisation-de-la-memoire-free-vmstat es-disque-iostat-iotop reparation-du-systeme-de-fichiers-fsck -->

| Commande | Action |
| --- | --- |
| `df -h / /boot` | Espace avant mise à jour du noyau |
| `df -i /` | Contrôler les inodes disponibles |
| `sudo du -xhd1 /var` | Comparer les dossiers du même système de fichiers |
| `sudo journalctl --disk-usage` | Place occupée par le journal |
| `free -h` | Vérifier la RAM disponible et le swap |

### Sauvegarde des réglages APT

<!-- anchors: archive-et-compression creer-des-archives-tar compression-gzip-zip archives-avancees-options-tar integrite-des-fichiers-checksums -->

| Commande | Action |
| --- | --- |
| `umask 077` | Réserver les nouveaux fichiers au propriétaire dans ce shell |
| `test ! -e apt.tgz && tar -C /etc/apt -czf apt.tgz sources.list.d` | Garder privé et choisir un nom inédit |
| `tar -tzf apt.tgz` | Inspecter sans extraire |

## Liens Pertinents

- [Feuille de triche Shell](./shell.md)
- [Aide-mémoire tmux](./tmux.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche DevOps](./devops.md)
