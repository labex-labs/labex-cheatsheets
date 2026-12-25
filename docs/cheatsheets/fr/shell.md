---
reference: commands
title: 'Aide-mémoire des commandes Bash | LabEx'
description: 'Changez de répertoire et cherchez des fichiers par nom ou par contenu. Combinez les commandes Bash avec des tubes et des redirections.'
pdfUrl: '/cheatsheets/pdf/shell-cheatsheet.pdf'
---

# Aide-mémoire des commandes Bash

> [Pratiquer les commandes Bash avec des labs](https://labex.io/fr/learn/shell)
>
> Utilisez cet aide-mémoire des commandes Bash comme référence rapide pour le shell : fichiers et dossiers, navigation, permissions, recherche, traitement de texte, pipes, redirection, processus, historique, alias, variables, boucles, fonctions et automatisation.

## Opérations sur Fichiers et Répertoires

### Lister les Fichiers : `ls`

<!-- quick: ls -la -->

| Commande | Action |
| --- | --- |
| `ls` | Lister les fichiers dans le répertoire courant |
| `ls -l` | Lister avec des informations détaillées |
| `ls -a` | Afficher les fichiers cachés |
| `ls -lh` | Lister avec des tailles de fichiers lisibles par l'homme |
| `ls -lt` | Trier par heure de modification |

### Créer des Fichiers : `touch`

| Commande | Action |
| --- | --- |
| `touch nouveau_fichier.txt` | Créer un nouveau fichier |
| `touch fichier1.txt fichier2.txt fichier3.txt` | Créer plusieurs fichiers |
| `touch fichier_existant.txt` | Mettre à jour l'horodatage du fichier existant |

### Créer des Répertoires : `mkdir`

| Commande | Action |
| --- | --- |
| `mkdir mon_repertoire` | Créer un répertoire |
| `mkdir -p parent/enfant/petit-enfant` | Créer des répertoires imbriqués |
| `mkdir dir1 dir2 dir3` | Créer plusieurs répertoires |

### Copier des Fichiers : `cp`

| Commande | Action |
| --- | --- |
| `cp source.txt destination.txt` | Copier un fichier |
| `cp -r repertoire_source dest_repertoire` | Copier un répertoire récursivement |
| `cp -i fichier1.txt fichier2.txt` | Copier avec demande de confirmation |
| `cp -p original.txt copie.txt` | Préserver les attributs du fichier |

### Déplacer/Renommer : `mv`

| Commande | Action |
| --- | --- |
| `mv ancien_nom.txt nouveau_nom.txt` | Renommer un fichier |
| `mv fichier.txt /chemin/vers/repertoire/` | Déplacer un fichier vers un répertoire |
| `mv fichier1 fichier2 fichier3 repertoire_cible/` | Déplacer plusieurs fichiers |

### Supprimer des Fichiers : `rm`

| Commande | Action |
| --- | --- |
| `rm fichier.txt` | Supprimer un fichier |
| `rm -r repertoire/` | Supprimer un répertoire et son contenu |
| `rm -f fichier.txt` | Supprimer sans confirmation (force) |
| `rm -i *.txt` | Suppression interactive (confirmer chaque élément) |

## Navigation et Gestion des Chemins

### Répertoire Courant : `pwd`

<!-- quick: pwd -->

| Commande | Action |
| --- | --- |
| `pwd` | Afficher le chemin du répertoire de travail actuel. |

```bash
# Afficher le répertoire courant
pwd
# Exemple de sortie :
/home/utilisateur/documents
```

### Changer de Répertoire : `cd`

<!-- quick: cd - -->

| Commande | Action |
| --- | --- |
| `cd ~` | Aller au répertoire personnel |
| `cd ..` | Aller au répertoire parent |
| `cd -` | Aller au répertoire précédent |
| `cd /chemin/vers/repertoire` | Aller à un répertoire spécifique |

:::quiz shell-cd-1
Que fait `cd ~` ?

- [x] Change pour le répertoire personnel
- [ ] Change pour le répertoire racine
- [ ] Change pour le répertoire parent
- [ ] Crée un nouveau répertoire

Le symbole `~` est un raccourci pour le répertoire personnel. `cd ~` navigue vers votre répertoire personnel, ce qui est équivalent à `cd $HOME` ou `cd /home/nom_utilisateur`.
:::

### Arborescence des Répertoires : `tree`

| Commande | Action |
| --- | --- |
| `tree` | Afficher l'arborescence du répertoire |
| `tree -L 2` | Limiter la profondeur à 2 niveaux |
| `tree -d` | Afficher uniquement les répertoires |

## Traitement de Texte et Recherche

### Visualiser des Fichiers : `cat` / `less` / `head` / `tail`

<!-- quick: head -n 10 README.md -->

| Commande | Action |
| --- | --- |
| `cat fichier.txt` | Afficher le fichier entier |
| `less fichier.txt` | Visualiser le fichier page par page |
| `head fichier.txt` | Afficher les 10 premières lignes |
| `tail fichier.txt` | Afficher les 10 dernières lignes |
| `tail -n 20 fichier.txt` | Afficher les 20 dernières lignes |
| `tail -f logfile.txt` | Suivre les changements dans le fichier (utile pour les logs) |

### Rechercher dans les Fichiers : `grep`

<!-- quick: grep -n 'TODO' README.md -->

| Commande | Action |
| --- | --- |
| `grep "motif" fichier.txt` | Rechercher un motif dans un fichier |
| `grep -i "motif" fichier.txt` | Recherche insensible à la casse |
| `grep -r "motif" repertoire/` | Recherche récursive dans les répertoires |
| `grep -n "motif" fichier.txt` | Afficher les numéros de ligne |
| `grep -c "motif" fichier.txt` | Compter les lignes correspondantes |

:::quiz shell-grep-1
Que fait `grep -r "motif" repertoire/` ?

- [ ] Recherche uniquement dans le fichier courant
- [x] Recherche récursivement dans tous les fichiers du répertoire
- [ ] Remplace le motif dans les fichiers
- [ ] Supprime les fichiers contenant le motif

Le drapeau `-r` fait que grep recherche récursivement dans tous les fichiers et sous-répertoires. Ceci est utile pour trouver des motifs de texte dans l'ensemble de l'arborescence d'un répertoire.
:::

### Trouver des Fichiers : `find`

<!-- quick: find . -type f -name '*.sh' -->

| Commande | Action |
| --- | --- |
| `find . -name "*.txt"` | Trouver des fichiers par nom |
| `find . -type f -name "config*"` | Trouver des fichiers par type |
| `find . -type d -name "backup"` | Trouver des répertoires |
| `find . -mtime -7` | Trouver des fichiers modifiés dans les 7 derniers jours |
| `find . -name "*.log" -delete` | Trouver et exécuter une commande |

### Manipulation de Texte : `sed` / `awk` / `sort`

| Commande | Action |
| --- | --- |
| `sed 's/ancien/nouveau/g' fichier.txt` | Remplacer du texte dans un fichier |
| `awk '{print $1, $3}' fichier.txt` | Extraire des colonnes spécifiques |
| `sort fichier.txt` | Trier le contenu du fichier |
| `sort fichier.txt \| uniq` | Supprimer les lignes dupliquées |
| `cat fichier.txt \| tr ' ' '\n' \| sort \| uniq -c` | Compter la fréquence des mots |

## Permissions et Propriété des Fichiers

### Voir les Permissions : `ls -l`

| Commande | Action |
| --- | --- |
| `ls -l` | Afficher les permissions détaillées et la propriété des fichiers. |

```bash
# Afficher les informations détaillées du fichier
ls -l
# Exemple de sortie :
# -rw-r--r-- 1 utilisateur groupe 1024 Jan 1 12:00 fichier.txt
# d = répertoire, r = lecture, w = écriture, x = exécution
```

### Changer les Permissions : `chmod`

| Commande | Action |
| --- | --- |
| `chmod +x script.sh` | Donner la permission d'exécution au propriétaire |
| `chmod 755 fichier.txt` | Définir des permissions spécifiques (755) |
| `chmod go-w fichier.txt` | Supprimer la permission d'écriture pour le groupe/autres |
| `chmod -R 644 repertoire/` | Changement de permission récursif |

:::quiz shell-chmod-1
Que définit `chmod 755 fichier.txt` ?

- [ ] Lecture, écriture, exécution pour tous les utilisateurs
- [ ] Lecture et écriture pour le propriétaire, lecture pour les autres
- [x] Lecture, écriture, exécution pour le propriétaire ; lecture, exécution pour le groupe et les autres
- [ ] Lecture seule pour tous les utilisateurs

`chmod 755` définit les permissions comme suit : propriétaire = 7 (rwx), groupe = 5 (r-x), autres = 5 (r-x). C'est un ensemble de permissions courant pour les fichiers exécutables et les répertoires.
:::

### Changer la Propriété : `chown` / `chgrp`

| Commande | Action |
| --- | --- |
| `chown nouveau_proprietaire fichier.txt` | Changer le propriétaire |
| `chown nouveau_proprietaire:nouveau_groupe fichier.txt` | Changer le propriétaire et le groupe |
| `chgrp nouveau_groupe fichier.txt` | Changer uniquement le groupe |
| `chown -R utilisateur:groupe repertoire/` | Changement de propriété récursif |

### Nombres de Permissions

| Commande | Action |
| --- | --- |
| `755 = rwxr-xr-x` | Comprendre la notation numérique des permissions. |

```text
# Calcul des permissions :
# 4 = lecture (r), 2 = écriture (w), 1 = exécution (x)
# 755 = rwxr-xr-x (propriétaire: rwx, groupe: r-x, autres: r-x)
# 644 = rw-r--r-- (propriétaire: rw-, groupe: r--, autres: r--)
# 777 = rwxrwxrwx (toutes les permissions pour tous)
# 600 = rw------- (propriétaire: rw-, groupe: ---, autres: ---)
```

## Gestion des Processus

### Voir les Processus : `ps` / `top` / `htop`

| Commande | Action |
| --- | --- |
| `ps` | Afficher les processus pour l'utilisateur courant |
| `ps aux` | Afficher tous les processus avec détails |
| `ps -ef --forest` | Afficher les processus en format arborescent |
| `top` | Visionneuse de processus interactive |
| `htop` | Visionneuse de processus améliorée (si disponible) |

### Tâches en Arrière-plan : `&` / `jobs` / `fg` / `bg`

| Commande | Action |
| --- | --- |
| `commande &` | Exécuter une commande en arrière-plan |
| `jobs` | Lister les tâches actives |
| `fg %1` | Ramener une tâche au premier plan |
| `bg %1` | Envoyer une tâche à l'arrière-plan |
| `Ctrl+Z` | Suspendre le processus courant |

### Tuer les Processus : `kill` / `killall`

| Commande | Action |
| --- | --- |
| `kill 1234` | Tuer un processus par PID |
| `kill -9 1234` | Tuer un processus de force |
| `killall firefox` | Tuer tous les processus portant le nom |
| `kill -TERM 1234` | Envoyer un signal spécifique |

### Surveillance du Système : `free` / `df` / `du`

| Commande | Action |
| --- | --- |
| `free -h` | Afficher l'utilisation de la mémoire |
| `df -h` | Afficher l'espace disque |
| `du -sh repertoire/` | Afficher la taille d'un répertoire |
| `du -h --max-depth=1 \| sort -hr` | Afficher les plus grands répertoires |

## Redirection d'Entrée/Sortie

### Redirection : `>` / `>>` / `<`

| Commande | Action |
| --- | --- |
| `commande > sortie.txt` | Rediriger la sortie vers un fichier (écraser) |
| `commande >> sortie.txt` | Ajouter la sortie à un fichier |
| `commande > sortie.txt 2>&1` | Rediriger la sortie et les erreurs |
| `commande > /dev/null` | Jeter la sortie |

```bash
# Rediriger la sortie vers un fichier (écraser)
commande > sortie.txt
# Ajouter la sortie à un fichier
commande >> sortie.txt
# Rediriger l'entrée depuis un fichier
commande < entree.txt
# Rediriger la sortie et les erreurs
commande > sortie.txt 2>&1
# Jeter la sortie
commande > /dev/null
```

:::quiz shell-redirect-1
Quelle est la différence entre `>` et `>>` dans la redirection shell ?

- [ ] `>` ajoute, `>>` écrase
- [x] `>` écrase le fichier, `>>` ajoute au fichier
- [ ] `>` redirige stdout, `>>` redirige stderr
- [ ] Il n'y a pas de différence

L'opérateur `>` écrase le fichier cible s'il existe, tandis que `>>` ajoute la sortie à la fin du fichier. Utilisez `>>` lorsque vous souhaitez conserver le contenu existant.
:::

### Pipes : `|`

| Commande | Action |
| --- | --- |
| `commande1 \| commande2` | Utilisation de base du pipe |
| `cat fichier.txt \| grep "motif" \| sort \| uniq` | Multiples pipes |
| `ps aux \| wc -l` | Compter les lignes de la sortie |
| `ls -la \| less` | Paginer à travers une longue sortie |

### Tee : `tee`

| Commande | Action |
| --- | --- |
| `commande \| tee sortie.txt` | Sauvegarder la sortie et l'afficher |
| `commande \| tee -a sortie.txt` | Ajouter au fichier |
| `commande \| tee fichier1.txt fichier2.txt` | Sorties multiples |

### Here Documents : `<<`

Fournir une entrée multiligne aux commandes.

```bash
# Créer un fichier avec here document
cat << EOF > fichier.txt
Ligne 1
Ligne 2
Ligne 3
EOF
# Envoyer un email avec here document
mail utilisateur@exemple.com << EOF
Sujet : Test
Ceci est un message de test.
EOF
```

## Variables et Environnement

### Variables : Affectation et Utilisation

| Commande | Action |
| --- | --- |
| `name="Alice"` | Créer et utiliser des variables shell. |

```bash
# Affecter des variables (pas d'espaces autour de =)
nom="John"
compte=42
# Utiliser des variables
echo $nom
echo "Bonjour, $nom"
echo "Compte : ${count}"
# Substitution de commande
repertoire_courant=$(pwd)
date_aujourdhui=$(date +%Y-%m-%d)
```

### Variables d'Environnement : `export` / `env`

| Commande | Action |
| --- | --- |
| `env` | Afficher toutes les variables d'environnement |
| `unset MA_VAR` | Supprimer une variable |

```bash
# Exporter une variable vers l'environnement
export PATH="/nouveau/chemin:$PATH"
export MA_VAR="valeur"
# Afficher toutes les variables d'environnement
env
# Afficher une variable spécifique
echo $HOME
echo $PATH
# Supprimer une variable
unset MA_VAR
```

### Variables Spéciales

| Commande | Action |
| --- | --- |
| `$0` | Nom du script |
| `$1, $2, $3...` | Premier, deuxième, troisième argument |
| `$#` | Nombre d'arguments |
| `$@` | Tous les arguments comme mots séparés |
| `$*` | Tous les arguments comme un seul mot |
| `$?` | Statut de sortie de la dernière commande |
| `$$` | PID du shell courant |
| `$!` | PID du dernier processus en arrière-plan |

### Expansion de Paramètres

| Commande | Action |
| --- | --- |
| `${name:-Guest}` | Techniques avancées de manipulation de variables. |

```bash
# Valeurs par défaut
${var:-valeur_par_defaut}  # Utiliser la valeur par défaut si var est vide
${var:=valeur_par_defaut}  # Définir var à la valeur par défaut si vide
# Manipulation de chaînes
${var#motif}   # Supprimer la correspondance la plus courte depuis le début
${var##motif}  # Supprimer la correspondance la plus longue depuis le début
${var%motif}   # Supprimer la correspondance la plus courte depuis la fin
${var%%motif}  # Supprimer la correspondance la plus longue depuis la fin
```

## Bases du Scripting

### Structure du Script

| Commande | Action |
| --- | --- |
| `chmod +x script.sh` | Rendre le script exécutable |
| `./script.sh` | Exécuter le script |

```bash
#!/bin/bash
# Ceci est un commentaire
# Variables
salutation="Bonjour, Monde !"
utilisateur=$(whoami)
# Sortie
echo $salutation
echo "Utilisateur courant : $utilisateur"
# Rendre le script exécutable :
chmod +x script.sh
# Exécuter le script :
./script.sh
```

### Instructions Conditionnelles : `if`

| Commande | Action |
| --- | --- |
| `if [ -f file.txt ]; then echo "Found"; fi` | Contrôler le flux d'exécution du script avec des conditions. |

```bash
#!/bin/bash
if [ -f "fichier.txt" ]; then
    echo "Le fichier existe"
elif [ -d "repertoire" ]; then
    echo "Le répertoire existe"
else
    echo "Ni l'un ni l'autre n'existe"
fi
# Comparaison de chaînes
if [ "$USER" = "root" ]; then
    echo "Exécution en tant que root"
fi
# Comparaison numérique
if [ $compte -gt 10 ]; then
    echo "Le compte est supérieur à 10"
fi
```

### Boucles : `for` / `while`

| Commande | Action |
| --- | --- |
| `for f in *.txt; do echo "$f"; done` | Répéter des commandes à l'aide de boucles. |

```bash
#!/bin/bash
# Boucle for avec une plage
for i in {1..5}; do
    echo "Nombre : $i"
done
# Boucle for avec des fichiers
for fichier in *.txt; do
    echo "Traitement de : $fichier"
done
# Boucle while
compte=1
while [ $compte -le 5 ]; do
    echo "Compte : $compte"
    count=$((count + 1))
done
```

### Fonctions

| Commande | Action |
| --- | --- |
| `greet() { echo "Hello, $1"; }` | Créer des blocs de code réutilisables. |

```bash
#!/bin/bash
# Définir une fonction
saluer() {
    local nom=$1
    echo "Bonjour, $nom !"
}
# Fonction avec valeur de retour
additionner_nombres() {
    local somme=$(($1 + $2))
    echo $somme
}
# Appeler des fonctions
saluer "Alice"
resultat=$(additionner_nombres 5 3)
echo "Somme : $resultat"
```

## Commandes Réseau et Système

### Commandes Réseau

| Commande | Action |
| --- | --- |
| `ping -c 4 google.com` | Envoyer seulement 4 paquets |
| `dig google.com` | Configuration réseau |
| `ip addr show` | Afficher les adresses IP |
| `ip route show` | Afficher la table de routage |

```bash
# Tester la connectivité réseau
ping google.com
ping -c 4 google.com  # Envoyer seulement 4 paquets
# Recherche DNS
nslookup google.com
dig google.com
# Configuration réseau
ip addr show  # Afficher les adresses IP
ip route show # Afficher la table de routage
# Télécharger des fichiers
wget https://example.com/file.txt
curl -O https://example.com/file.txt
```

### Informations Système : `uname` / `whoami` / `date`

| Commande | Action |
| --- | --- |
| `uname -a` | Toutes les infos système |
| `uname -r` | Version du noyau |
| `hostname` | Nom de l'ordinateur |
| `whoami` | Nom d'utilisateur courant |
| `id` | ID utilisateur et groupes |
| `date` | Date/heure actuelle |
| `date +%Y-%m-%d` | Format personnalisé |
| `uptime` | Temps de fonctionnement du système |

### Archive et Compression : `tar` / `zip`

| Commande | Action |
| --- | --- |
| `tar -czf archive.tar.gz repertoire/` | Créer une archive tar |
| `tar -xzf archive.tar.gz` | Extraire une archive tar |
| `zip -r archive.zip repertoire/` | Créer une archive zip |
| `unzip archive.zip` | Extraire une archive zip |

```bash
# Créer une archive tar
tar -czf archive.tar.gz repertoire/
# Extraire une archive tar
tar -xzf archive.tar.gz
# Créer une archive zip
zip -r archive.zip repertoire/
# Extraire une archive zip
unzip archive.zip
# Voir le contenu de l'archive
tar -tzf archive.tar.gz
unzip -l archive.zip
```

### Transfert de Fichiers : `scp` / `rsync`

| Commande | Action |
| --- | --- |
| `scp fichier.txt utilisateur@serveur:/chemin/vers/destination` | Copier un fichier vers un serveur distant |
| `scp utilisateur@serveur:/chemin/vers/fichier.txt .` | Copier depuis un serveur distant |
| `rsync -avz repertoire_local/ utilisateur@serveur:/repertoire_distant/` | Synchroniser des répertoires (local vers distant) |
| `rsync -avz --delete repertoire_local/ utilisateur@serveur:/repertoire_distant/` | Synchroniser avec suppression (miroir) |

## Historique des Commandes et Raccourcis

### Historique des Commandes : `history`

| Commande | Action |
| --- | --- |
| `history` | Afficher l'historique des commandes |
| `history 10` | Afficher les 10 dernières commandes |
| `!!` | Exécuter la commande précédente |
| `!123` | Exécuter une commande par son numéro |
| `!ls` | Exécuter la dernière commande commençant par 'ls' |
| `Ctrl+R` | Rechercher dans l'historique interactivement |

### Expansion de l'Historique

| Commande | Action |
| --- | --- |
| `!$` | Dernier argument de la commande précédente |
| `!^` | Premier argument de la commande précédente |
| `!*` | Tous les arguments de la commande précédente |
| `cd !$` | Va à /chemin/très/long/vers/fichier.txt |

```bash
# Arguments de la dernière commande
!$    # Dernier argument de la commande précédente
!^    # Premier argument de la commande précédente
!*    # Tous les arguments de la commande précédente
# Exemple d'utilisation :
ls /chemin/très/long/vers/fichier.txt
cd !$  # Va à /chemin/très/long/vers/fichier.txt
```

### Raccourcis Clavier

| Commande | Action |
| --- | --- |
| `Ctrl+A` | Aller au début de la ligne |
| `Ctrl+E` | Aller à la fin de la ligne |
| `Ctrl+F` | Avancer d'un caractère |
| `Ctrl+B` | Reculer d'un caractère |
| `Alt+F` | Avancer d'un mot |
| `Alt+B` | Reculer d'un mot |
| `Ctrl+U` | Effacer la ligne avant le curseur |
| `Ctrl+K` | Effacer la ligne après le curseur |
| `Ctrl+W` | Supprimer le mot avant le curseur |
| `Ctrl+Y` | Coller le dernier texte supprimé |
| `Ctrl+C` | Interrompre la commande courante |
| `Ctrl+Z` | Suspendre la commande courante |
| `Ctrl+D` | Quitter le shell ou EOF |

## Combinaisons et Astuces de Commandes

### Combinaisons de Commandes Utiles

| Commande | Action |
| --- | --- |
| `find . -name "*.txt" -exec sed -i 's/ancien/nouveau/g' {} \;` | Trouver et remplacer du texte dans plusieurs fichiers |
| `du -ah . \| sort -rh \| head -10` | Trouver les plus grands fichiers dans le répertoire courant |
| `tail -f /var/log/syslog \| grep "ERREUR"` | Surveiller un fichier journal pour un motif spécifique |
| `ls -1 \| wc -l` | Compter les fichiers dans un répertoire |
| `cp fichier.txt fichier.txt.sauvegarde.$(date +%Y%m%d-%H%M%S)` | Créer une sauvegarde avec horodatage |

### Alias et Fonctions

| Commande | Action |
| --- | --- |
| `alias ll='ls -la'` | Créer des raccourcis pour les commandes fréquemment utilisées. |

```bash
# Créer des alias (ajouter à ~/.bashrc)
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
alias ..='cd ..'
alias ...='cd ../..'
# Afficher tous les alias
alias
# Créer des alias persistants dans ~/.bashrc :
echo "alias ma_commande='longue commande ici'" >>
~/.bashrc
source ~/.bashrc
```

### Contrôle des Tâches et Sessions Screen

| Commande | Action |
| --- | --- |
| `nohup longue_commande_en_cours &` | Démarrer une commande en arrière-plan |
| `screen -S ma_session` | Démarrer une session screen |
| `screen -r ma_session` | Rattaché à screen |
| `screen -ls` | Lister les sessions screen |
| `tmux new -s ma_session` | Alternative : tmux |

```bash
# Démarrer une commande en arrière-plan
nohup longue_commande_en_cours &
# Démarrer une session screen
screen -S ma_session
# Détacher de screen : Ctrl+A puis D
# Rattaché à screen
screen -r ma_session
# Lister les sessions screen
screen -ls
# Alternative : tmux
tmux new -s ma_session
# Détacher : Ctrl+B puis D
tmux attach -t ma_session
```

### Maintenance du Système

| Commande | Action |
| --- | --- |
| `sudo apt update && sudo apt upgrade` | Mettre à jour les listes de paquets (Ubuntu/Debian) |
| `dpkg -l \| grep nom_paquet` | Rechercher les paquets installés |

```bash
# Vérifier l'utilisation du disque
df -h
du -sh /*
# Vérifier l'utilisation de la mémoire
free -h
cat /proc/meminfo
# Vérifier les services en cours d'exécution
systemctl status nom_service
systemctl list-units --type=service
# Mettre à jour les listes de paquets (Ubuntu/Debian)
sudo apt update && sudo apt upgrade
# Rechercher les paquets installés
dpkg -l | grep nom_paquet
```

## Liens Pertinents

- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Aide-mémoire tmux](./tmux.md)
- [Feuille de triche Red Hat Enterprise Linux](./rhel.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
- [Aide-mémoire des commandes PowerShell](./powershell.md)
- [Aide-mémoire jq](./jq.md)
