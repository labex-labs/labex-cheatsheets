---
reference: commands
title: 'Aide-mémoire des commandes Git | LabEx'
description: 'Vérifiez vos modifications avant un commit, comparez les branches et consultez l’historique. Retirez un fichier de l’index sans perdre vos modifications.'
pdfUrl: '/cheatsheets/pdf/git-cheatsheet.pdf'
---

# Aide-mémoire des commandes Git

> [Pratiquer les commandes Git avec des labs](https://labex.io/fr/learn/git)
>
> Utilisez cet aide-mémoire des commandes Git comme référence rapide pour les tâches courantes de contrôle de version. Il couvre la configuration de dépôt, le staging, les commits, les branches, les merges, les rebases, les remotes, les stashes, l’historique, les commandes d’annulation et les workflows GitHub.

## Configuration et Initialisation du Dépôt

### Initialiser le Dépôt : `git init`

| Commande | Action |
| --- | --- |
| `git init` | Initialiser un nouveau dépôt |
| `git init project-name` | Initialiser dans un nouveau répertoire |
| `git init --bare` | Initialiser un dépôt "bare" (sans répertoire de travail) |
| `git init --template=path` | Utiliser un répertoire de modèles personnalisé |

### Cloner un Dépôt : `git clone`

| Commande | Action |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Cloner via HTTPS |
| `git clone git@github.com:user/repo.git` | Cloner via SSH |
| `git clone repo.git local-name` | Cloner avec un nom personnalisé |
| `git clone --depth 1 repo.git` | Clonage superficiel (dernier commit seulement) |

### Configuration Globale : `git config`

| Commande | Action |
| --- | --- |
| `git config --global user.name "Your Name"` | Nom de l’auteur |
| `git config --global user.email "your.email@example.com"` | E-mail de l’auteur |
| `git config --global init.defaultBranch main` | Branche par défaut |
| `git config --list` | Afficher tous les paramètres de configuration |

### Configuration Locale : `git config --local`

| Commande | Action |
| --- | --- |
| `git config user.name "Project Name"` | Définir pour le dépôt courant seulement |
| `git config user.email "project@example.com"` | Email spécifique au projet |

### Gestion des Distants : `git remote`

| Commande | Action |
| --- | --- |
| `git remote add origin https://github.com/user/repo.git` | Ajouter un distant |
| `git remote -v` | Lister tous les distants avec URLs |
| `git remote show origin` | Afficher les informations détaillées du distant |
| `git remote rename origin upstream` | Renommer un distant |
| `git remote remove upstream` | Supprimer un distant |

### Stockage des Identifiants : `git config credential`

| Commande | Action |
| --- | --- |
| `git config --global credential.helper cache` | Mettre en cache pendant 15 minutes |
| `git config --global credential.helper store` | Stockage en clair |
| `git config --global credential.helper 'cache --timeout=3600'` | Mettre en cache pendant 1 heure |

## Informations et Statut du Dépôt

### Vérifier le Statut : `git status`

<!-- quick: git status -sb -->

| Commande | Action |
| --- | --- |
| `git status` | Informations de statut complètes |
| `git status -s` | Format de statut court |
| `git status --porcelain` | Format lisible par machine |
| `git status --ignored` | Afficher également les fichiers ignorés |

### Voir les Différences : `git diff`

<!-- quick: git diff -->

| Commande | Action |
| --- | --- |
| `git diff` | Changements dans le répertoire de travail vs staging |
| `git diff --staged` | Changements dans staging vs dernier commit |
| `git diff HEAD` | Tous les changements non validés |
| `git diff file.txt` | Changements dans un fichier spécifique |

### Voir l'Historique : `git log`

<!-- quick: git log --oneline -10 -->

| Commande | Action |
| --- | --- |
| `git log` | Historique complet des commits |
| `git log --oneline` | Format condensé sur une seule ligne |
| `git log -5` | Afficher les 5 derniers commits |
| `git log --graph --all` | Graphique visuel des branches |

## Mise en Staging et Validation (Commit)

### Mettre en Staging les Fichiers : `git add`

| Commande | Action |
| --- | --- |
| `git add file.txt` | Mettre en staging un fichier spécifique |
| `git add .` | Mettre en staging tous les changements dans le répertoire courant |
| `git add -A` | Mettre en staging tous les changements (y compris les suppressions) |
| `git add *.js` | Mettre en staging tous les fichiers JavaScript |
| `git add -p` | Staging interactif (mode patch) |

### Valider les Changements : `git commit`

| Commande | Action |
| --- | --- |
| `git commit -m "Add user authentication"` | Commit avec message |
| `git commit -a -m "Update docs"` | Mettre en staging et valider les fichiers modifiés |
| `git commit --amend` | Modifier le dernier commit |
| `git commit --no-edit --amend` | Modifier sans changer le message |

:::quiz git-commit-1
Que fait `git commit -m "message"` ?

- [x] Crée un nouveau commit avec le message spécifié
- [ ] Met en staging tous les changements dans le répertoire de travail
- [ ] Pousse les changements vers le dépôt distant
- [ ] Crée une nouvelle branche

La commande `git commit -m` crée un nouveau commit avec les changements mis en staging et les sauvegarde dans l'historique du dépôt avec le message fourni. Elle ne pousse pas vers le distant et ne crée pas de branches.
:::

### Retirer du Staging : `git reset`

<!-- quick: git restore --staged README.md -->

| Commande | Action |
| --- | --- |
| `git reset file.txt` | Retirer du staging un fichier spécifique |
| `git reset` | Retirer du staging tous les fichiers |
| `git reset --soft HEAD~1` | Annuler le dernier commit, garder les changements en staging |
| `git reset --hard HEAD~1` | Annuler le dernier commit, jeter les changements |

### Jeter les Changements : `git checkout` / `git restore`

| Commande | Action |
| --- | --- |
| `git checkout -- file.txt` | Jeter les changements dans un fichier (ancienne syntaxe) |
| `git restore file.txt` | Jeter les changements dans un fichier (nouvelle syntaxe) |
| `git restore --staged file.txt` | Retirer du staging un fichier (nouvelle syntaxe) |
| `git checkout .` | Jeter tous les changements non validés |

## Opérations sur les Branches

### Lister les Branches : `git branch`

<!-- quick: git branch -a -->

| Commande | Action |
| --- | --- |
| `git branch` | Lister les branches locales |
| `git branch -a` | Lister toutes les branches (locales et distantes) |
| `git branch -r` | Lister uniquement les branches distantes |
| `git branch -v` | Afficher le dernier commit sur chaque branche |

### Créer et Changer : `git checkout` / `git switch`

<!-- quick: git switch -c feature/login -->

| Commande | Action |
| --- | --- |
| `git checkout -b feature-branch` | Créer et basculer vers une nouvelle branche |
| `git switch -c feature-branch` | Créer et basculer (nouvelle syntaxe) |
| `git checkout main` | Basculer vers une branche existante |
| `git switch main` | Basculer vers une branche existante (nouvelle syntaxe) |

:::quiz git-branch-1
Que fait `git checkout -b feature-branch` ?

- [ ] Supprime la branche feature-branch
- [x] Crée une nouvelle branche appelée feature-branch et bascule dessus
- [ ] Fusionne feature-branch dans la branche courante
- [ ] Affiche l'historique des commits de feature-branch

Le drapeau `-b` crée une nouvelle branche, et `checkout` bascule dessus. Cette commande combine les deux opérations : créer la branche et basculer immédiatement dessus.
:::

### Fusionner les Branches : `git merge`

| Commande | Action |
| --- | --- |
| `git merge feature-branch` | Fusionner feature-branch dans la branche courante |
| `git merge --no-ff feature-branch` | Fusion forcée (sans fast-forward) |
| `git merge --squash feature-branch` | Compacter les commits avant la fusion |

### Supprimer les Branches : `git branch -d`

| Commande | Action |
| --- | --- |
| `git branch -d feature-branch` | Supprimer une branche fusionnée |
| `git branch -D feature-branch` | Supprimer de force une branche non fusionnée |
| `git push origin --delete feature-branch` | Supprimer une branche distante |

## Opérations sur les Dépôts Distants

### Récupérer les Mises à Jour : `git fetch`

<!-- quick: git fetch origin -->

| Commande | Action |
| --- | --- |
| `git fetch` | Récupérer depuis le distant par défaut |
| `git fetch origin` | Récupérer depuis un distant spécifique |
| `git fetch --all` | Récupérer depuis tous les distants |
| `git fetch origin main` | Récupérer une branche spécifique |

### Tirer les Changements : `git pull`

| Commande | Action |
| --- | --- |
| `git pull` | Tirer depuis la branche de suivi |
| `git pull origin main` | Tirer depuis une branche distante spécifique |
| `git pull --rebase` | Tirer avec rebase au lieu de merge |
| `git pull --ff-only` | Fast-forward seulement, pas de commits de fusion |

:::quiz git-pull-1
Quelle est la différence entre `git fetch` et `git pull` ?

- [ ] Il n'y a pas de différence ; ils font la même chose
- [ ] git fetch pousse les changements, git pull télécharge les changements
- [x] git fetch télécharge les changements sans fusionner, git pull télécharge et fusionne les changements
- [ ] git fetch fonctionne avec les dépôts locaux, git pull fonctionne avec les dépôts distants

`git fetch` télécharge les changements depuis le dépôt distant mais ne les fusionne pas dans votre branche courante. `git pull` effectue les deux opérations : il récupère les changements puis les fusionne dans votre branche courante.
:::

### Pousser les Changements : `git push`

| Commande | Action |
| --- | --- |
| `git push` | Pousser vers la branche de suivi |
| `git push origin main` | Pousser vers une branche distante spécifique |
| `git push -u origin feature` | Pousser et définir le suivi amont (upstream) |
| `git push --force-with-lease` | Pousser de force en toute sécurité |

:::quiz git-push-1
Que fait `git push -u origin feature` ?

- [ ] Supprime la branche feature du distant
- [ ] Tire les changements depuis la branche feature
- [ ] Fusionne la branche feature dans main
- [x] Pousse la branche feature vers origin et configure le suivi

Le drapeau `-u` (ou `--set-upstream`) pousse la branche vers le dépôt distant et configure le suivi, afin que les futures commandes `git push` et `git pull` sachent quelle branche distante utiliser.
:::

### Suivre les Branches Distantes : `git branch --track`

| Commande | Action |
| --- | --- |
| `git branch --set-upstream-to=origin/main main` | Configurer le suivi |
| `git checkout -b local-branch origin/remote-branch` | Suivre une branche distante |

## Stashing et Stockage Temporaire

### Stasher les Changements : `git stash`

| Commande | Action |
| --- | --- |
| `git stash` | Stasher les changements courants |
| `git stash save "Work in progress on feature X"` | Stasher avec un message |
| `git stash -u` | Inclure les fichiers non suivis |
| `git stash --keep-index` | Stasher uniquement les changements non mis en staging |

### Lister les Stashes : `git stash list`

<!-- quick: git stash list -->

| Commande | Action |
| --- | --- |
| `git stash list` | Afficher tous les stashes |
| `git stash show` | Afficher les changements dans le dernier stash |
| `git stash show stash@{1}` | Afficher les changements dans un stash spécifique |

### Appliquer les Stashes : `git stash apply`

| Commande | Action |
| --- | --- |
| `git stash apply` | Appliquer le dernier stash |
| `git stash apply stash@{1}` | Appliquer un stash spécifique |
| `git stash pop` | Appliquer et supprimer le dernier stash |
| `git stash drop` | Supprimer le dernier stash |
| `git stash branch new-branch stash@{1}` | Créer une branche à partir d'un stash |
| `git stash clear` | Supprimer tous les stashes |

:::quiz git-stash-1
Quelle est la différence entre `git stash apply` et `git stash pop` ?

- [ ] git stash apply supprime le stash, git stash pop le conserve
- [x] git stash apply conserve le stash, git stash pop le supprime après application
- [ ] git stash apply fonctionne avec les dépôts distants, git stash pop fonctionne localement
- [ ] Il n'y a pas de différence ; ils font la même chose

`git stash apply` restaure les changements stashés mais conserve le stash dans la liste. `git stash pop` applique le stash puis le supprime de la liste des stashes, ce qui est utile lorsque vous n'avez plus besoin du stash.
:::

## Analyse de l'Historique et du Log

### Voir l'Historique des Commits : `git log`

| Commande | Action |
| --- | --- |
| `git log --oneline --graph --all` | Historique visuel des branches |
| `git log --author="John Doe"` | Commits par un auteur spécifique |
| `git log --since="2 weeks ago"` | Commits récents |
| `git log --grep="bug fix"` | Rechercher dans les messages de commit |

### Blâme et Annotation : `git blame`

| Commande | Action |
| --- | --- |
| `git blame file.txt` | Afficher l'auteur ligne par ligne |
| `git blame -L 10,20 file.txt` | Blâmer des lignes spécifiques |
| `git annotate file.txt` | Alternative à blame |

### Rechercher dans le Dépôt : `git grep`

| Commande | Action |
| --- | --- |
| `git grep "function"` | Rechercher du texte dans les fichiers suivis |
| `git grep -n "TODO"` | Rechercher avec les numéros de ligne |
| `git grep --cached "bug"` | Rechercher dans les fichiers en staging |

### Détails du Commit : `git show`

| Commande | Action |
| --- | --- |
| `git show` | Afficher les détails du dernier commit |
| `git show HEAD~1` | Afficher le commit précédent |
| `git show abc123` | Afficher un commit spécifique par hash |
| `git show --stat` | Afficher le commit avec les statistiques de fichiers |

## Annuler les Changements et Éditer l'Historique

### Revert des Commits : `git revert`

| Commande | Action |
| --- | --- |
| `git revert HEAD` | Revert du dernier commit |
| `git revert abc123` | Revert d'un commit spécifique |
| `git revert HEAD~3..HEAD` | Revert d'une plage de commits |
| `git revert --no-commit abc123` | Revert sans commit automatique |

### Réinitialiser l'Historique : `git reset`

| Commande | Action |
| --- | --- |
| `git reset --soft HEAD~1` | Annuler le commit, garder les changements en staging |
| `git reset --mixed HEAD~1` | Annuler le commit et le staging |
| `git reset --hard HEAD~1` | Annuler le commit, le staging et le répertoire de travail |

### Rebase Interactif : `git rebase -i`

| Commande | Action |
| --- | --- |
| `git rebase -i HEAD~3` | Rebase interactif des 3 derniers commits |
| `git rebase -i main` | Rebase de la branche courante sur main |
| `git rebase --continue` | Continuer après résolution des conflits |
| `git rebase --abort` | Annuler l'opération de rebase |

### Cherry-pick : `git cherry-pick`

| Commande | Action |
| --- | --- |
| `git cherry-pick abc123` | Appliquer un commit spécifique à la branche courante |
| `git cherry-pick abc123..def456` | Appliquer une plage de commits |
| `git cherry-pick -n abc123` | Cherry-pick sans valider |

## Résolution des Conflits

### Conflits de Fusion : Processus de Résolution

| Commande | Action |
| --- | --- |
| `git status` | Vérifier les fichiers en conflit |
| `git add resolved-file.txt` | Marquer le conflit comme résolu |
| `git commit` | Terminer la fusion |
| `git merge --abort` | Annuler la fusion et revenir à l'état précédent |

### Outils de Fusion : `git mergetool`

| Commande | Action |
| --- | --- |
| `git mergetool` | Lancer l'outil de fusion par défaut |
| `git config --global merge.tool vimdiff` | Définir l'outil de fusion par défaut |
| `git mergetool --tool=meld` | Utiliser un outil spécifique pour cette fusion |

### Marqueurs de Conflit : Comprendre le Format

Interpréter les marqueurs de conflit de Git dans les fichiers.

```text
<<<<<<< HEAD
Contenu de la branche courante
=======
Contenu de la branche entrante
>>>>>>> feature-branch
```

Après avoir édité le fichier pour résoudre :

```bash
git add conflicted-file.txt
git commit
```

### Outils de Diff : `git difftool`

| Commande | Action |
| --- | --- |
| `git difftool` | Lancer l'outil de diff pour les changements |
| `git config --global diff.tool vimdiff` | Définir l'outil de diff par défaut |

## Étiquetage et Versions (Tagging)

### Créer des Étiquettes : `git tag`

| Commande | Action |
| --- | --- |
| `git tag v1.0` | Créer une étiquette légère (lightweight) |
| `git tag -a v1.0 -m "Version 1.0 release"` | Créer une étiquette annotée |
| `git tag -a v1.0 abc123` | Étiqueter un commit spécifique |
| `git tag -s v1.0` | Créer une étiquette signée |

### Lister et Afficher les Étiquettes : `git tag -l`

| Commande | Action |
| --- | --- |
| `git tag` | Lister toutes les étiquettes |
| `git tag -l "v1.*"` | Lister les étiquettes correspondant à un motif |
| `git show v1.0` | Afficher les détails de l'étiquette |

### Pousser les Étiquettes : `git push --tags`

| Commande | Action |
| --- | --- |
| `git push origin v1.0` | Pousser une étiquette spécifique |
| `git push --tags` | Pousser toutes les étiquettes |
| `git push origin --tags` | Pousser toutes les étiquettes vers un distant spécifique |

### Supprimer les Étiquettes : `git tag -d`

| Commande | Action |
| --- | --- |
| `git tag -d v1.0` | Supprimer l'étiquette locale |
| `git push origin --delete tag v1.0` | Supprimer l'étiquette distante |
| `git push origin :refs/tags/v1.0` | Syntaxe de suppression alternative |

## Configuration et Alias Git

### Afficher la Configuration : `git config --list`

| Commande | Action |
| --- | --- |
| `git config --list` | Afficher tous les paramètres de configuration |
| `git config --global --list` | Afficher uniquement les paramètres globaux |
| `git config --local --list` | Afficher les paramètres spécifiques au dépôt |
| `git config user.name` | Afficher un paramètre spécifique |

### Créer des Alias : `git config alias`

| Commande | Action |
| --- | --- |
| `git config --global alias.st status` | git st = git status |
| `git config --global alias.co checkout` | git co = git checkout |
| `git config --global alias.br branch` | git br = git branch |
| `git config --global alias.ci commit` | git ci = git commit |

### Alias Avancés : Commandes Complexes

| Commande | Action |
| --- | --- |
| `git config --global alias.lg "log --oneline --graph --all"` | git lg |
| `git config --global alias.unstage "reset HEAD --"` | git unstage |
| `git config --global alias.last "log -1 HEAD"` | git last |
| `git config --global alias.visual "!gitk"` | git visual |

### Configuration de l'Éditeur : `git config core.editor`

| Commande | Action |
| --- | --- |
| `git config --global core.editor "code --wait"` | VS Code |
| `git config --global core.editor "vim"` | Vim |
| `git config --global core.editor "nano"` | Nano |

## Performance et Optimisation

### Maintenance du Dépôt : `git gc`

| Commande | Action |
| --- | --- |
| `git gc` | Collecte des déchets standard |
| `git gc --aggressive` | Optimisation plus approfondie |
| `git gc --auto` | Exécuter seulement si nécessaire |
| `git fsck` | Vérifier l'intégrité du dépôt |

### Gestion des Fichiers Volumineux : `git lfs`

| Commande | Action |
| --- | --- |
| `git lfs install` | Installer LFS dans le dépôt |
| `git lfs track "*.pdf"` | Suivre les fichiers PDF avec LFS |
| `git lfs ls-files` | Lister les fichiers suivis par LFS |
| `git lfs migrate import --include="*.zip"` | Migrer les fichiers existants |

### Clonages Superficiels : Réduire la Taille du Dépôt

| Commande | Action |
| --- | --- |
| `git clone --depth 1 https://github.com/user/repo.git` | Dernier commit seulement |
| `git clone --depth 10 repo.git` | 10 derniers commits |
| `git fetch --unshallow` | Convertir un clone superficiel en clone complet |

### Checkout Épars : Travailler avec des Sous-répertoires

Ne récupérer que certaines parties des dépôts volumineux.

```bash
git config core.sparseCheckout true
echo "src/*" > .git/info/sparse-checkout
# Appliquer le checkout éparse
git read-tree -m -u HEAD
```

## Installation et Configuration de Git

### Gestionnaires de Paquets : `apt`, `yum`, `brew`

| Commande | Action |
| --- | --- |
| `sudo apt install git` | Ubuntu/Debian |
| `sudo yum install git` | CentOS/RHEL |
| `brew install git` | macOS avec Homebrew |
| `winget install Git.Git` | Windows avec winget |

### Téléchargement et Installation : Installateurs Officiels

| Commande | Action |
| --- | --- |
| `git --version` | Vérifier l'installation |
| `which git` | Afficher le chemin de l'exécutable git |

Télécharger depuis [git-scm.com](https://git-scm.com/downloads)

### Configuration Initiale : Configuration Utilisateur

| Commande | Action |
| --- | --- |
| `git config --global user.name "Your Full Name"` | Nom de l’auteur |
| `git config --global user.email "your.email@example.com"` | E-mail de l’auteur |
| `git config --global init.defaultBranch main` | Branche par défaut |
| `git config --global pull.rebase false` | Définir le comportement de pull |

## Flux de Travail Git et Bonnes Pratiques

### Flux de Travail des Branches de Fonctionnalités (Feature Branch Workflow)

| Commande | Action |
| --- | --- |
| `git checkout main` | Commencer depuis la branche main |
| `git pull origin main` | Obtenir les derniers changements |
| `git checkout -b feature/user-auth` | Créer la branche de fonctionnalité |
| `git push -u origin feature/user-auth` | Pousser la branche de fonctionnalité |

### Git Flow : Modèle de Branchement Structuré

| Commande | Action |
| --- | --- |
| `git flow init` | Initialiser Git Flow |
| `git flow feature start new-feature` | Démarrer une fonctionnalité |
| `git flow feature finish new-feature` | Terminer une fonctionnalité |
| `git flow release start 1.0.0` | Démarrer une branche de version |

### Conventions de Messages de Commit

| Commande | Action |
| --- | --- |
| `git commit -m "feat(auth): add user login functionality"` | feat |
| `git commit -m "fix(api): resolve null pointer exception"` | fix |
| `git commit -m "docs(readme): update installation instructions"` | docs |
| `git commit -m "refactor(utils): simplify date formatting"` | refactor |

`<type>(<scope>): <subject>`

### Commits Atomiques : Meilleures Pratiques

| Commande | Action |
| --- | --- |
| `git add -p` | Stager interactivement |
| `git commit -m "Add validation to email field"` | Changement spécifique |

```bash
# À éviter : git commit -m "Fix stuff" # Trop vague
# Bon :  git commit -m "Fix email validation regex pattern"
```

## Dépannage et Récupération

### Reflog : Outil de Récupération

| Commande | Action |
| --- | --- |
| `git reflog` | Afficher le journal de référence |
| `git reflog show HEAD` | Afficher les mouvements de HEAD |
| `git checkout abc123` | Récupérer un commit perdu |
| `git branch recovery-branch abc123` | Créer une branche à partir d'un commit perdu |

### Dépôt Corrompu : Réparation

| Commande | Action |
| --- | --- |
| `git fsck --full` | Vérifier l'intégrité du dépôt |
| `git fsck --unreachable` | Chercher les objets inaccessibles |
| `git ls-files --stage` | Examiner l’index |

### Problèmes d'Authentification

| Commande | Action |
| --- | --- |
| `git remote set-url origin https://github.com/user/repo.git` | Définir l’URL HTTPS du dépôt distant |
| `ssh-add ~/.ssh/id_rsa` | Ajouter la clé SSH à l'agent |
| `git config --global credential.helper manager-core` | Gestionnaire d'identifiants Windows |

### Problèmes de Performance : Débogage

| Commande | Action |
| --- | --- |
| `git count-objects -vH` | Afficher la taille du dépôt |
| `git log --oneline \| wc -l` | Compter le nombre total de commits |
| `git for-each-ref --format='%(refname:short)' \| wc -l` | Compter le nombre de branches |

## Liens Pertinents

- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Trombinoscope Shell](./shell.md)
- [Trombinoscope DevOps](./devops.md)
- [Trombinoscope Docker](./docker.md)
- [Trombinoscope Kubernetes](./kubernetes.md)
- [Trombinoscope Ansible](./ansible.md)
- [Trombinoscope Python](https://labex.io/pythoncheatsheet/fr)
- [Trombinoscope JavaScript](./javascript.md)
- [Aide-mémoire Markdown](./markdown.md)
- [Aide-mémoire Claude Code](./claude-code.md)
