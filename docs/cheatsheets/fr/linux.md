---
reference: commands
title: 'Aide-mémoire des commandes Ubuntu | LabEx'
description: 'Trouvez des fichiers sous Ubuntu, vérifiez l’espace disque et la mémoire, puis consultez les processus actifs et les journaux système.'
pdfUrl: '/cheatsheets/pdf/linux-cheatsheet.pdf'
---

# Aide-mémoire des commandes Ubuntu

> [Explorer plus de commandes Ubuntu et Linux](https://linux-commands.labex.io/)
>
> Utilisez cet aide-mémoire des commandes Ubuntu comme référence pratique d’administration Linux. Il couvre informations système, fichiers, permissions, utilisateurs, paquets apt, services systemd, processus, réseau, stockage, logs, bases du pare-feu et mises à jour de sécurité.

## Informations et État du Système

### Informations Système : `uname`

<!-- quick: uname -a -->

| Commande | Action |
| --- | --- |
| `uname` | Afficher le nom du noyau |
| `uname -a` | Afficher toutes les informations système |
| `uname -r` | Afficher la version du noyau |
| `uname -m` | Afficher l'architecture |
| `uname -o` | Afficher le système d'exploitation |

### Informations Matérielles : `lscpu`, `lsblk`

| Commande | Action |
| --- | --- |
| `lscpu` | Informations CPU |
| `lsblk` | Périphériques de bloc (disques, partitions) |
| `free -h` | Informations mémoire |
| `df -h` | Utilisation du disque par système de fichiers |

### Temps de Fonctionnement du Système : `uptime`

<!-- quick: uptime -->

| Commande | Action |
| --- | --- |
| `uptime` | Temps de fonctionnement et charges du système |
| `uptime -p` | Informations de temps de fonctionnement plus détaillées |
| `uptime -s` | Afficher le temps de fonctionnement depuis une date spécifique |

### Utilisateurs Actuels : `who`, `w`

| Commande | Action |
| --- | --- |
| `who` | Afficher les utilisateurs connectés |
| `w` | Informations détaillées sur l'utilisateur avec activités |
| `whoami` | Afficher le nom d'utilisateur actuel |
| `last` | Afficher l'historique de connexion |

### Variables d'Environnement : `env`

| Commande | Action |
| --- | --- |
| `env` | Afficher toutes les variables d'environnement |
| `echo $HOME` | Afficher une variable spécifique |
| `export PATH=$PATH:/nouveau/chemin` | Définir une variable d'environnement |
| `echo $PATH` | Afficher la variable PATH |

### Date et Heure : `date`, `timedatectl`

| Commande | Action |
| --- | --- |
| `date` | Date et heure actuelles |
| `date MMddhhmmyyyy` | Définir l'heure du système (en tant que root) |
| `timedatectl` | Informations sur le fuseau horaire |
| `timedatectl set-timezone America/New_York` | Définir le fuseau horaire |

## Opérations sur les Fichiers et Répertoires

### Lister les Fichiers : `ls`

<!-- quick: ls -lah -->

| Commande | Action |
| --- | --- |
| `ls` | Lister les fichiers dans le répertoire courant |
| `ls -l` | Liste détaillée avec permissions |
| `ls -la` | Afficher les fichiers cachés |
| `ls -lh` | Tailles de fichiers lisibles par l'homme |
| `ls -lt` | Trier par heure de modification |

### Naviguer dans les Répertoires : `cd`, `pwd`

| Commande | Action |
| --- | --- |
| `cd` | Aller au répertoire personnel |
| `cd /chemin/vers/repertoire` | Aller à un répertoire spécifique |
| `cd ..` | Monter d'un niveau |
| `pwd` | Afficher le répertoire courant |
| `cd -` | Aller au répertoire précédent |

:::quiz linux-cd-pwd-1
Quelle commande affiche le répertoire de travail actuel ?

- [ ] cd
- [x] pwd
- [ ] ls
- [ ] whoami

La commande `pwd` (print working directory) affiche le chemin complet du répertoire courant dans lequel vous vous trouvez.
:::

### Créer et Supprimer : `mkdir`, `rmdir`, `rm`

| Commande | Action |
| --- | --- |
| `mkdir nouveau_rep` | Créer un répertoire |
| `mkdir -p chemin/vers/rep/imbrique` | Créer des répertoires imbriqués |
| `rmdir nom_rep` | Supprimer un répertoire vide |
| `rm nom_fichier` | Supprimer un fichier |
| `rm -rf nom_rep` | Supprimer un répertoire récursivement |

### Voir le Contenu des Fichiers : `cat`, `less`, `head`, `tail`

| Commande | Action |
| --- | --- |
| `cat nom_fichier` | Afficher le fichier entier |
| `less nom_fichier` | Voir le fichier avec pagination |
| `head nom_fichier` | Afficher les 10 premières lignes |
| `tail nom_fichier` | Afficher les 10 dernières lignes |
| `tail -f journal.log` | Suivre les changements de fichier en temps réel |

### Copier et Déplacer : `cp`, `mv`

| Commande | Action |
| --- | --- |
| `cp source.txt destination.txt` | Copier un fichier |
| `cp -r repertoire_source/ repertoire_destination/` | Copier un répertoire récursivement |
| `mv ancien_nom.txt nouveau_nom.txt` | Déplacer/renommer un fichier |
| `mv fichier.txt /chemin/vers/destination/` | Déplacer vers un répertoire différent |
| `cp -p fichier.txt sauvegarde.txt` | Copier en préservant les attributs |

### Trouver des Fichiers : `find`, `locate`

<!-- quick: find . -name '*.log' -->

| Commande | Action |
| --- | --- |
| `find /chemin -name "nom_fichier"` | Trouver par nom |
| `find /chemin -mtime -7` | Trouver les fichiers modifiés dans les 7 derniers jours |
| `find /chemin -type f -name "*.txt"` | Trouver par type de fichier |
| `locate nom_fichier` | Localiser les fichiers rapidement (nécessite updatedb) |
| `find /chemin -name "*.log" -exec rm {} \;` | Trouver et exécuter une commande |

### Permissions des Fichiers : `chmod`, `chown`

| Commande | Action |
| --- | --- |
| `chmod 755 nom_fichier` | Changer les permissions (numérique) |
| `chmod +x script.sh` | Ajouter la permission d'exécution |
| `chown utilisateur:groupe nom_fichier` | Changer la propriété |
| `chown -R utilisateur:groupe repertoire/` | Changer la propriété récursivement |
| `ls -l nom_fichier` | Voir les permissions du fichier |

:::quiz linux-chmod-1
Que définit `chmod 755 nom_fichier` comme permissions ?

- [ ] Lecture, écriture, exécution pour le propriétaire ; lecture pour le groupe et les autres
- [ ] Lecture, écriture pour le propriétaire ; lecture, exécution pour le groupe et les autres
- [x] Lecture, écriture, exécution pour le propriétaire ; lecture, exécution pour le groupe et les autres
- [ ] Lecture, écriture pour le propriétaire ; lecture pour le groupe et les autres

`chmod 755` définit : propriétaire = 7 (rwx), groupe = 5 (r-x), autres = 5 (r-x). C'est un ensemble de permissions courant pour les fichiers exécutables et les répertoires.
:::

## Gestion des Processus

### Liste des Processus : `ps`

<!-- quick: ps aux -->

| Commande | Action |
| --- | --- |
| `ps` | Afficher les processus utilisateur |
| `ps aux` | Afficher tous les processus avec détails |
| `ps -ef --forest` | Afficher l'arborescence des processus |
| `ps -u nom_utilisateur` | Afficher les processus par utilisateur |

### Tuer les Processus : `kill`, `killall`

| Commande | Action |
| --- | --- |
| `top` | Moniteur de processus en temps réel |
| `kill 1234` | Tuer le processus par PID |
| `kill -9 1234` | Tuer le processus de force |
| `killall nom_processus` | Tuer par nom de processus |
| `kill -l` | Lister tous les signaux |
| `kill -HUP 1234` | Envoyer un signal spécifique |

:::quiz linux-kill-1
Quel signal `kill -9` envoie-t-il à un processus ?

- [ ] SIGTERM (terminer gracieusement)
- [ ] SIGHUP (raccrocher)
- [ ] SIGINT (interruption)
- [x] SIGKILL (tuer de force, ne peut être ignoré)

`kill -9` envoie SIGKILL, qui termine un processus de force immédiatement. Ce signal ne peut être intercepté ou ignoré par le processus, ce qui le rend utile pour tuer les processus qui ne répondent pas.
:::

### Tâches d'Arrière-plan : `jobs`, `bg`, `fg`

| Commande | Action |
| --- | --- |
| `jobs` | Lister les tâches actives |
| `bg %1` | Envoyer la tâche à l'arrière-plan |
| `fg %1` | Ramener la tâche au premier plan |
| `commande &` | Exécuter la commande en arrière-plan |
| `nohup commande &` | Détacher du terminal |

### Moniteur Système : `htop`, `systemctl`

| Commande | Action |
| --- | --- |
| `htop` | Visionneuse de processus améliorée (si installée) |
| `systemctl status nom_service` | Vérifier l'état du service |
| `systemctl start nom_service` | Démarrer le service |
| `systemctl enable nom_service` | Activer le service au démarrage |
| `journalctl -f` | Voir les journaux système |

## Opérations Réseau

### Configuration Réseau : `ip`, `ifconfig`

| Commande | Action |
| --- | --- |
| `ip addr show` | Afficher les interfaces réseau |
| `ip route show` | Afficher la table de routage |
| `ip addr add 192.168.1.10/24 dev eth0` | Configurer l'interface (temporaire) |
| `ip link set eth0 up` | Mettre l'interface en marche/arrêt |
| `ifconfig` | Configuration d'interface héritée |

### Test Réseau : `ping`, `traceroute`

| Commande | Action |
| --- | --- |
| `ping google.com` | Tester la connectivité |
| `ping -c 4 192.168.1.1` | Ping avec limite de compte |
| `traceroute google.com` | Tracer la route vers la destination |
| `mtr google.com` | MTR - outil de diagnostic réseau |

:::quiz linux-ping-1
Que fait la commande `ping -c 4` ?

- [ ] Ping avec un délai d'attente de 4 secondes
- [x] Envoie 4 paquets ping et s'arrête
- [ ] Ping 4 hôtes différents
- [ ] Attend 4 secondes entre les pings

L'option `-c` spécifie le nombre de paquets à envoyer. `ping -c 4` enverra exactement 4 paquets de requête ICMP et s'arrêtera ensuite, affichant les résultats.
:::

### Analyse des Ports et Connexions : `netstat`, `ss`

| Commande | Action |
| --- | --- |
| `netstat -tuln` | Afficher toutes les connexions |
| `netstat -tuln \| grep LISTEN` | Afficher les ports en écoute |
| `ss -tuln` | Remplacement moderne de netstat |
| `netstat -tulnp` | Afficher les processus utilisant les ports |
| `netstat -tuln \| grep :80` | Vérifier un port spécifique |

### Transfert de Fichiers : `scp`, `rsync`

| Commande | Action |
| --- | --- |
| `scp fichier.txt utilisateur@hote:/chemin/` | Copier un fichier vers un hôte distant |
| `scp utilisateur@hote:/chemin/fichier.txt ./` | Copier depuis un hôte distant |
| `rsync -avz repertoire_local/ utilisateur@hote:/repertoire_distant/` | Synchroniser les répertoires |
| `rsync -avz --progress src/ dest/` | Rsync avec progression |

## Traitement de Texte et Recherche

### Recherche de Texte : `grep`

| Commande | Action |
| --- | --- |
| `grep "motif" nom_fichier` | Rechercher un motif dans un fichier |
| `grep -i "motif" nom_fichier` | Recherche insensible à la casse |
| `grep -r "motif" /chemin/` | Recherche récursive dans les répertoires |
| `grep -n "motif" nom_fichier` | Afficher les numéros de ligne |
| `grep -c "motif" nom_fichier` | Compter les lignes correspondantes |

:::quiz linux-grep-1
Quelle option `grep` effectue une recherche insensible à la casse ?

- [x] -i
- [ ] -c
- [ ] -n
- [ ] -r

L'option `-i` rend grep insensible à la casse, il correspondra donc aux lettres majuscules et minuscules. Par exemple, `grep -i "erreur" fichier.txt` correspondra à "Erreur", "ERREUR" et "erreur".
:::

### Manipulation de Texte : `sed`, `awk`

| Commande | Action |
| --- | --- |
| `sed 's/ancien/nouveau/g' nom_fichier` | Remplacer le texte dans le fichier |
| `sed '/motif/d' nom_fichier` | Supprimer les lignes contenant un motif |
| `awk '{print $1, $3}' nom_fichier` | Afficher des champs spécifiques |
| `awk '{sum += $1} END {print sum}' nom_fichier` | Sommer les valeurs dans une colonne |

### Trier et Compter : `sort`, `uniq`, `wc`

| Commande | Action |
| --- | --- |
| `sort nom_fichier` | Trier le contenu du fichier |
| `sort -n nombres.txt` | Trier numériquement |
| `uniq nom_fichier` | Supprimer les lignes dupliquées |
| `sort nom_fichier \| uniq` | Trier et supprimer les doublons |
| `wc nom_fichier` | Compter les lignes, les mots, les caractères |
| `wc -l nom_fichier` | Compter uniquement les lignes |

### Couper et Coller : `cut`, `paste`

| Commande | Action |
| --- | --- |
| `cut -d',' -f1 fichier.csv` | Extraire la première colonne |
| `cut -c1-10 nom_fichier` | Extraire une plage de caractères |
| `paste fichier1.txt fichier2.txt` | Combiner les fichiers côte à côte |
| `cut -d':' -f1,3 /etc/passwd` | Utiliser un délimiteur personnalisé |

## Archive et Compression

### Créer des Archives : `tar`

| Commande | Action |
| --- | --- |
| `tar -cf archive.tar fichiers/` | Créer une archive tar |
| `tar -czf archive.tar.gz fichiers/` | Créer une archive compressée |
| `tar -xf archive.tar` | Extraire l'archive |
| `tar -xzf archive.tar.gz` | Extraire l'archive compressée |
| `tar -tf archive.tar` | Lister le contenu de l'archive |

### Compression : `gzip`, `zip`

| Commande | Action |
| --- | --- |
| `gzip nom_fichier` | Compresser un fichier avec gzip |
| `gunzip nom_fichier.gz` | Décompresser un fichier gzip |
| `zip archive.zip fichier1 fichier2` | Créer une archive zip |
| `unzip archive.zip` | Extraire une archive zip |
| `unzip -l archive.zip` | Lister le contenu zip |

### Archives Avancées : Options `tar`

| Commande | Action |
| --- | --- |
| `tar -czvf sauvegarde.tar.gz /home/utilisateur/` | Créer une archive avec compression |
| `tar -xzf archive.tar.gz -C /destination/` | Extraire vers un répertoire spécifique |
| `tar -rf archive.tar nouveau_fichier.txt` | Ajouter des fichiers à une archive existante |
| `tar -uf archive.tar fichiers/` | Mettre à jour l'archive avec des fichiers plus récents |

### Espace Disque : `du`

<!-- quick: df -h -->

| Commande | Action |
| --- | --- |
| `du -h /chemin/` | Afficher les tailles des répertoires |
| `du -sh /chemin/` | Résumé de la taille totale |
| `du -h --max-depth=1 /chemin/` | Afficher les tailles de tous les sous-répertoires |
| `du -h \| sort -hr \| head -10` | Répertoires les plus volumineux en premier |

## Surveillance et Performance du Système

### Utilisation de la Mémoire : `free`, `vmstat`

<!-- quick: free -h -->

| Commande | Action |
| --- | --- |
| `free -h` | Résumé de l'utilisation de la mémoire |
| `cat /proc/meminfo` | Statistiques mémoire détaillées |
| `vmstat` | Statistiques de mémoire virtuelle |
| `vmstat 2` | Utilisation de la mémoire toutes les 2 secondes |
| `swapon --show` | Afficher l'utilisation de l'espace d'échange (swap) |

### E/S Disque : `iostat`, `iotop`

| Commande | Action |
| --- | --- |
| `iostat` | Statistiques d'E/S (nécessite sysstat) |
| `iostat 2` | Statistiques d'E/S toutes les 2 secondes |
| `iotop` | Surveiller les E/S de disque par processus |
| `iostat -x /dev/sda` | Afficher l'utilisation des E/S pour un périphérique spécifique |

### Charge Système : `top`, `htop`

| Commande | Action |
| --- | --- |
| `top` | Moniteur de processus en temps réel |
| `htop` | Visionneuse de processus améliorée |
| `uptime` | Afficher les moyennes de charge |
| `lscpu` | Afficher les informations CPU |
| `top -p PID` | Surveiller un processus spécifique |

### Fichiers Journaux : `journalctl`, `dmesg`

<!-- quick: journalctl -n 50 -->

| Commande | Action |
| --- | --- |
| `journalctl` | Voir les journaux système |
| `journalctl -f` | Suivre les journaux en temps réel |
| `journalctl -u nom_service` | Voir les journaux pour un service spécifique |
| `dmesg` | Messages du noyau |
| `dmesg \| tail` | Messages du dernier démarrage |

## Gestion des Utilisateurs et des Permissions

### Opérations Utilisateur : `useradd`, `usermod`, `userdel`

| Commande | Action |
| --- | --- |
| `useradd nom_utilisateur` | Ajouter un nouvel utilisateur |
| `useradd -m nom_utilisateur` | Ajouter un utilisateur avec répertoire personnel |
| `usermod -aG groupe_nom nom_utilisateur` | Modifier le compte utilisateur |
| `userdel nom_utilisateur` | Supprimer un compte utilisateur |
| `userdel -r nom_utilisateur` | Supprimer un utilisateur avec son répertoire personnel |

### Gestion des Groupes : `groupadd`, `groups`

| Commande | Action |
| --- | --- |
| `groupadd nom_groupe` | Créer un nouveau groupe |
| `groups nom_utilisateur` | Afficher les groupes de l'utilisateur |
| `cat /etc/group` | Afficher tous les groupes |
| `usermod -aG groupe_nom nom_utilisateur` | Ajouter un utilisateur à un groupe |
| `usermod -g groupe_nom nom_utilisateur` | Changer le groupe principal de l'utilisateur |

### Changer d'Utilisateur : `su`, `sudo`

| Commande | Action |
| --- | --- |
| `su -` | Changer pour l'utilisateur root |
| `su - nom_utilisateur` | Changer pour un utilisateur spécifique |
| `sudo commande` | Exécuter une commande en tant que root |
| `sudo -u nom_utilisateur commande` | Exécuter une commande en tant qu'utilisateur spécifique |
| `visudo` | Éditer le fichier sudoers |

### Gestion des Mots de Passe : `passwd`, `chage`

| Commande | Action |
| --- | --- |
| `passwd` | Changer son propre mot de passe |
| `passwd nom_utilisateur` | Changer le mot de passe d'un autre utilisateur (en tant que root) |
| `chage -l nom_utilisateur` | Afficher les informations d'expiration du mot de passe |
| `chage -M 90 nom_utilisateur` | Définir l'expiration du mot de passe à 90 jours |
| `passwd -e nom_utilisateur` | Forcer le changement de mot de passe à la prochaine connexion |

## Gestion des Paquets

### APT (Debian/Ubuntu) : `apt`, `apt-get`

| Commande | Action |
| --- | --- |
| `apt update` | Mettre à jour la liste des paquets |
| `apt upgrade` | Mettre à niveau tous les paquets |
| `apt install nom_paquet` | Installer un paquet |
| `apt remove nom_paquet` | Supprimer un paquet |
| `apt search nom_paquet` | Rechercher des paquets |
| `apt show nom_paquet` | Afficher les informations sur le paquet |

### YUM/DNF (RHEL/Fedora) : `yum`, `dnf`

| Commande | Action |
| --- | --- |
| `yum install nom_paquet` | Installer un paquet |
| `yum update` | Mettre à jour tous les paquets |
| `yum remove nom_paquet` | Supprimer un paquet |
| `yum search nom_paquet` | Rechercher des paquets |
| `yum list installed` | Lister les paquets installés |

### Paquets Snap : `snap`

| Commande | Action |
| --- | --- |
| `snap install nom_paquet` | Installer un paquet snap |
| `snap list` | Lister les snaps installés |
| `snap refresh` | Mettre à jour les paquets snap |
| `snap remove nom_paquet` | Supprimer un paquet snap |
| `snap find nom_paquet` | Rechercher des paquets snap |

### Paquets Flatpak : `flatpak`

| Commande | Action |
| --- | --- |
| `flatpak install nom_paquet` | Installer flatpak |
| `flatpak list` | Lister les flatpaks installés |
| `flatpak update` | Mettre à jour les paquets flatpak |
| `flatpak uninstall nom_paquet` | Désinstaller flatpak |
| `flatpak search nom_paquet` | Rechercher des paquets flatpak |

## Shell et Scripting

### Historique des Commandes : `history`

| Commande | Action |
| --- | --- |
| `history` | Afficher l'historique des commandes |
| `history 10` | Afficher les 10 dernières commandes |
| `!!` | Exécuter la commande précédente |
| `!123` | Exécuter une commande par son numéro |
| `Ctrl+R` | Rechercher dans l'historique interactivement |

### Alias et Fonctions : `alias`

| Commande | Action |
| --- | --- |
| `alias ll='ls -la'` | Créer un alias |
| `alias` | Afficher tous les alias |
| `unalias ll` | Supprimer un alias |
| `echo "alias ll='ls -la'" >> ~/.bashrc` | Rendre l'alias permanent (ajouter à .bashrc) |

### Redirection d'Entrée/Sortie

| Commande | Action |
| --- | --- |
| `commande > sortie.txt` | Rediriger la sortie vers un fichier |
| `commande >> sortie.txt` | Ajouter la sortie à un fichier |
| `commande &> sortie.txt` | Rediriger stdout et stderr |
| `commande1 \| commande2` | Transmettre la sortie à une autre commande |

```bash
# Rediriger la sortie vers un fichier
commande > sortie.txt
# Ajouter la sortie à un fichier
commande >> sortie.txt
# Rediriger l'entrée depuis un fichier
commande < entree.txt
# Rediriger stdout et stderr
commande &> sortie.txt
# Transmettre la sortie à une autre commande
commande1 | commande2
```

### Configuration de l'Environnement : `.bashrc`, `.profile`

| Commande | Action |
| --- | --- |
| `nano ~/.bashrc` | Éditer la configuration bash |
| `source ~/.bashrc` | Recharger la configuration |
| `export VARIABLE=valeur` | Définir une variable d'environnement |
| `export PATH=$PATH:/nouveau/chemin` | Ajouter au PATH |
| `printenv` | Afficher les variables d'environnement |

## Installation et Configuration du Système

### Options de Distribution : Ubuntu, CentOS, Debian

| Commande | Action |
| --- | --- |
| `wget ubuntu-server.iso` | Ubuntu Server |
| `wget centos-stream.iso` | CentOS Stream |
| `wget debian.iso` | Debian Stable |
| `sha256sum linux.iso` | Vérifier l'intégrité de l'ISO |

### Démarrage et Installation : USB, Réseau

| Commande | Action |
| --- | --- |
| `dd if=linux.iso of=/dev/sdX bs=4M` | Créer une clé USB amorçable (Linux) |

```bash
# Créer une clé USB amorçable (Linux)
dd if=linux.iso of=/dev/sdX bs=4M
# Créer une clé USB amorçable (multiplateforme)
# Utiliser des outils comme Rufus, Etcher ou UNetbootin
# Installation réseau
# Configurer le démarrage PXE pour les installations réseau
```

### Configuration Initiale : Utilisateurs, Réseau, SSH

| Commande | Action |
| --- | --- |
| `hostnamectl set-hostname nouveau_nom` | Définir le nom d'hôte |

```bash
# Définir le nom d'hôte
hostnamectl set-hostname nouveau_nom
# Configurer l'IP statique
# Éditer /etc/netplan/ (Ubuntu) ou /etc/network/interfaces
# Activer le service SSH
systemctl enable ssh
systemctl start ssh
# Configurer le pare-feu
ufw enable
ufw allow ssh
```

## Sécurité et Bonnes Pratiques

### Configuration du Pare-feu : `ufw`, `iptables`

| Commande | Action |
| --- | --- |
| `ufw enable` | Activer le pare-feu UFW |
| `ufw allow 22/tcp` | Autoriser un port spécifique |
| `ufw allow ssh` | Autoriser un service par son nom |
| `ufw deny 23` | Refuser l'accès |
| `ufw status verbose` | Afficher l'état du pare-feu |
| `iptables -L` | Règles avancées avec iptables |

### Intégrité des Fichiers : `checksums`

| Commande | Action |
| --- | --- |
| `md5sum nom_fichier` | Générer un checksum MD5 |
| `sha256sum nom_fichier` | Générer un checksum SHA256 |
| `sha256sum -c checksums.txt` | Vérifier le checksum |
| `sha256sum *.txt > checksums.txt` | Créer un fichier de checksum |

### Mises à Jour du Système : Correctifs de Sécurité

| Commande | Action |
| --- | --- |
| `apt update && apt upgrade` | Mises à jour de sécurité Ubuntu |
| `unattended-upgrades` | Mises à jour de sécurité automatiques |
| `yum update --security` | Mises à jour CentOS/RHEL |
| `apt list --upgradable` | Lister les mises à jour disponibles |

### Surveillance des Journaux : Événements de Sécurité

| Commande | Action |
| --- | --- |
| `tail -f /var/log/auth.log` | Surveiller les journaux d'authentification |
| `grep "Failed password" /var/log/auth.log` | Vérifier les tentatives de connexion échouées |
| `tail -f /var/log/syslog` | Surveiller les journaux système |
| `last` | Voir l'historique de connexion |
| `journalctl -p err` | Vérifier les activités suspectes |

## Dépannage et Récupération

### Problèmes de Démarrage : Récupération GRUB

| Commande | Action |
| --- | --- |
| `mount /dev/sda1 /mnt` | Monter le système de fichiers racine |
| `chroot /mnt` | Chroot dans le système |
| `grub-install /dev/sda` | Réinstaller GRUB |
| `update-grub` | Mettre à jour la configuration GRUB |

```bash
# Démarrer en mode de secours
# Accéder au menu GRUB pendant le démarrage
# Monter le système de fichiers racine
mount /dev/sda1 /mnt
# Chroot dans le système
chroot /mnt
# Réinstaller GRUB
grub-install /dev/sda
# Mettre à jour la configuration GRUB
update-grub
```

### Réparation du Système de Fichiers : `fsck`

| Commande | Action |
| --- | --- |
| `fsck /dev/sda1` | Vérifier le système de fichiers |
| `fsck -f /dev/sda1` | Vérification forcée du système de fichiers |
| `fsck -y /dev/sda1` | Réparation automatique |
| `fsck -A` | Vérifier tous les systèmes de fichiers montés |

### Problèmes de Service : `systemctl`

| Commande | Action |
| --- | --- |
| `systemctl status nom_service` | Vérifier l'état du service |
| `journalctl -u nom_service` | Voir les journaux du service |
| `systemctl restart nom_service` | Redémarrer le service en échec |
| `systemctl enable nom_service` | Activer le service au démarrage |
| `systemctl --failed` | Lister les services en échec |

### Problèmes de Performance : Analyse des Ressources

| Commande | Action |
| --- | --- |
| `df -h` | Vérifier l'espace disque |
| `iotop` | Surveiller l'utilisation des E/S |
| `free -h` | Vérifier l'utilisation de la mémoire |
| `top` | Identifier l'utilisation du CPU |
| `lsof` | Lister les fichiers ouverts |

## Liens Pertinents

- [Feuille de triche Shell](./shell.md)
- [Aide-mémoire tmux](./tmux.md)
- [Feuille de triche Red Hat Enterprise Linux](./rhel.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Cybersécurité](./cybersecurity.md)
- [Aide-mémoire OpenSSL](./openssl.md)
