---
reference: commands
title: 'Mémento Jenkins | LabEx'
description: "Apprenez l'intégration et le déploiement continus (CI/CD) avec Jenkins grâce à ce mémento complet. Référence rapide pour les pipelines, les tâches, les plugins, l'automatisation, l'intégration continue et les flux de travail DevOps de Jenkins."
pdfUrl: '/cheatsheets/pdf/jenkins-cheatsheet.pdf'
---

# Feuille de triche Jenkins

> [Apprenez Jenkins avec des Labs Pratiques](https://labex.io/fr/learn/jenkins)
>
> Apprenez l'automatisation CI/CD de Jenkins grâce à des laboratoires pratiques et des scénarios réels. LabEx propose des cours complets sur Jenkins couvrant les opérations essentielles, la création de pipelines, la gestion des plugins, l'automatisation des builds et les techniques avancées. Maîtrisez Jenkins pour construire des pipelines d'intégration et de déploiement continus efficaces pour le développement logiciel moderne.

## Installation et Configuration

### Installation sous Linux

| Commande | Action |
| --- | --- |
| `systemctl status jenkins` | Installer Jenkins sur les systèmes Ubuntu/Debian. |

```bash
# Mettre à jour le gestionnaire de paquets et installer Java
sudo apt update
sudo apt install fontconfig openjdk-21-jre
java -version
# Ajouter la clé GPG de Jenkins
sudo wget -O /usr/share/keyrings/jenkins-keyring.asc \
https://pkg.jenkins.io/debian-stable/jenkins.io-2023.key
# Ajouter le dépôt Jenkins
echo "deb [signed-by=/usr/share/keyrings/jenkins-keyring.asc]" \
https://pkg.jenkins.io/debian-stable binary/ | sudo tee \
/etc/apt/sources.list.d/jenkins.list > /dev/null
# Installer Jenkins
sudo apt update && sudo apt install jenkins
# Démarrer le service Jenkins
sudo systemctl start jenkins
sudo systemctl enable jenkins
```

### Windows et macOS

| Commande | Action |
| --- | --- |
| `choco install jenkins` | Ou utiliser Chocolatey |
| `brew install jenkins-lts` | macOS : Utiliser Homebrew |
| `brew services start jenkins-lts` | Démarrer le service Jenkins |

```bash
# Windows : Télécharger l'installateur Jenkins depuis jenkins.io
# Ou utiliser Chocolatey
choco install jenkins
# macOS : Utiliser Homebrew
brew install jenkins-lts
# Ou télécharger directement depuis :
# https://www.jenkins.io/download/
# Démarrer le service Jenkins
brew services start jenkins-lts
```

### Configuration Post-Installation

| Commande | Action |
| --- | --- |
| `sudo cat /var/lib/jenkins/secrets/initialAdminPassword` | Obtenir le mot de passe administrateur initial |
| `docker exec jenkins_container cat /var/jenkins_home/secrets/initialAdminPassword` | Ou pour les installations Docker |

```bash
# Obtenir le mot de passe administrateur initial
sudo cat /var/lib/jenkins/secrets/initialAdminPassword
# Ou pour les installations Docker
docker exec jenkins_container cat /var/jenkins_home/secrets/initialAdminPassword
# Accéder à l'interface web de Jenkins
# Naviguer vers http://localhost:8080
# Entrer le mot de passe administrateur initial
# Installer les plugins suggérés ou sélectionner des plugins personnalisés
```

### Configuration Initiale

| Commande | Action |
| --- | --- |
| `sudo systemctl status jenkins` | Vérifier que Jenkins fonctionne |
| `sudo journalctl -u jenkins.service` | Consulter les logs de Jenkins si nécessaire |

```bash
# Après avoir déverrouillé Jenkins :
# 1. Installer les plugins suggérés (recommandé)
# 2. Créer le premier utilisateur administrateur
# 3. Configurer l'URL de Jenkins
# 4. Commencer à utiliser Jenkins
# Vérifier que Jenkins fonctionne
sudo systemctl status jenkins
# Consulter les logs de Jenkins si nécessaire
sudo journalctl -u jenkins.service
```

## Opérations Jenkins de Base

### Accès à Jenkins : Interface Web et Configuration CLI

<!-- quick: http://localhost:8080 -->

| Commande | Action |
| --- | --- |
| `http://localhost:8080` | Accéder à l'interface web de Jenkins |
| `wget http://localhost:8080/jnlpJars/jenkins-cli.jar` | Télécharger le CLI de Jenkins |
| `java -jar jenkins-cli.jar -s http://localhost:8080 help` | Tester la connexion CLI |
| `java -jar jenkins-cli.jar -s http://localhost:8080 help` | Lister les commandes disponibles |

### Création de Job : `create-job` / Interface Web

Créer de nouveaux jobs de build en utilisant la CLI ou l'interface web.

```bash
# Créer un job à partir d'une configuration XML
java -jar jenkins-cli.jar -auth user:token create-job my-job < job-config.xml
# Créer un job freestyle simple via l'interface web :
# 1. Cliquer sur "Nouveau Projet"
# 2. Entrer le nom du job
# 3. Sélectionner "Projet Freestyle"
# 4. Configurer les étapes de build
# 5. Sauvegarder la configuration
```

### Lister les Jobs : `list-jobs`

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token list-jobs` | Lister tous les jobs |
| `java -jar jenkins-cli.jar -auth user:token list-jobs "*test*"` | Lister les jobs correspondant à un motif |
| `java -jar jenkins-cli.jar -auth user:token get-job my-job > job-config.xml` | Obtenir la configuration du job |

## Gestion des Jobs

### Builder les Jobs : `build`

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token build my-job` | Builder un job |
| `java -jar jenkins-cli.jar -auth user:token build my-job -p PARAM=value` | Builder avec des paramètres |
| `java -jar jenkins-cli.jar -auth user:token build my-job -s -v` | Builder et attendre la complétion |
| `java -jar jenkins-cli.jar -auth user:token build my-job -f` | Builder et suivre la sortie console |

:::quiz jenkins-build-1
Que fait le drapeau `-s` dans `jenkins-cli.jar build my-job -s` ?

- [ ] Ignore le build
- [x] Attend que le build se termine (synchrone)
- [ ] Affiche le statut du build
- [ ] Arrête le build

Le drapeau `-s` rend la commande de build synchrone, ce qui signifie qu'elle attend que le build se termine avant de retourner. Sans lui, la commande retourne immédiatement après avoir déclenché le build.
:::

### Contrôle des Jobs : `enable-job` / `disable-job`

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token enable-job my-job` | Activer un job |
| `java -jar jenkins-cli.jar -auth user:token disable-job my-job` | Désactiver un job |

```bash
# Activer un job
java -jar jenkins-cli.jar -auth user:token enable-job my-job
# Désactiver un job
java -jar jenkins-cli.jar -auth user:token disable-job my-job
# Vérifier le statut du job dans l'interface web
# Naviguer vers le tableau de bord du job
# Chercher le bouton "Désactiver/Activer"
```

:::quiz jenkins-job-control-1
Que se passe-t-il lorsque vous désactivez un job Jenkins ?

- [ ] Le job est supprimé définitivement
- [x] La configuration du job est conservée mais il ne s'exécutera plus automatiquement
- [ ] Le job est déplacé vers un autre dossier
- [ ] Toute l'historique des builds est supprimé

Désactiver un job l'empêche de s'exécuter automatiquement (builds planifiés, déclencheurs, etc.) mais préserve la configuration du job et l'historique des builds. Vous pouvez le réactiver plus tard.
:::

### Suppression de Job : `delete-job`

Supprimer des jobs de Jenkins.

```bash
# Supprimer un job
java -jar jenkins-cli.jar -auth user:token delete-job my-job
# Suppression en masse de jobs (avec prudence)
for job in job1 job2 job3; do
  java -jar jenkins-cli.jar -auth user:token delete-job $job
done
```

### Sortie Console : `console`

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token console my-job` | Voir la sortie console du dernier build |
| `java -jar jenkins-cli.jar -auth user:token console my-job 15` | Voir un numéro de build spécifique |
| `java -jar jenkins-cli.jar -auth user:token console my-job -f` | Suivre la sortie console en temps réel |

:::quiz jenkins-console-1
Que fait le drapeau `-f` dans `jenkins-cli.jar console my-job -f` ?

- [ ] Force l'arrêt du build
- [ ] Affiche uniquement les builds échoués
- [x] Suit la sortie console en temps réel
- [ ] Formate la sortie en JSON

Le drapeau `-f` suit la sortie console en temps réel, similaire à `tail -f` sous Linux. Ceci est utile pour surveiller les builds pendant leur exécution.
:::

## Gestion des Pipelines

### Création de Pipeline

| Commande | Action |
| --- | --- |
| `Jenkinsfile` | Créer et configurer des pipelines Jenkins. |

```groovy
// Jenkinsfile de base (Pipeline Déclaratif)
pipeline {
    agent any

    stages {
        stage('Build') {
            steps {
                echo 'Building application...'
                sh 'make build'
            }
        }

        stage('Test') {
            steps {
                echo 'Running tests...'
                sh 'make test'
            }
        }

        stage('Deploy') {
            steps {
                echo 'Deploying application...'
                sh 'make deploy'
            }
        }
    }
}
```

### Syntaxe de Pipeline

<!-- quick: agent any -->

| Commande | Action |
| --- | --- |
| `agent any` | Syntaxe et directives courantes de pipeline. |

```groovy
// Syntaxe de Pipeline Scripté
node {
    stage('Checkout') {
        checkout scm
    }

    stage('Build') {
        sh 'make build'
    }

    stage('Test') {
        sh 'make test'
        junit 'target/test-results/*.xml'
    }
}
// Exécution parallèle
stages {
    stage('Parallel Tests') {
        parallel {
            stage('Unit Tests') {
                steps {
                    sh 'make unit-test'
                }
            }
            stage('Integration Tests') {
                steps {
                    sh 'make integration-test'
                }
            }
        }
    }
}
```

### Configuration de Pipeline

| Commande | Action |
| --- | --- |
| `Jenkinsfile` | Configuration avancée et options de pipeline. |

```groovy
// Pipeline avec actions post-build
pipeline {
    agent any

    stages {
        stage('Build') {
            steps {
                sh 'make build'
            }
        }
    }

    post {
        always {
            echo 'Ceci s\'exécute toujours'
        }
        success {
            echo 'Build réussi'
        }
        failure {
            echo 'Build échoué'
            emailext subject: 'Build Échoué',
                     body: 'Le build a échoué',
                     to: 'team@company.com'
        }
    }
}
```

### Déclencheurs de Pipeline

<!-- quick: triggers { cron('H 2 * * *') } -->

| Commande | Action |
| --- | --- |
| `triggers { cron('H 2 * * *') }` | Configurer les déclencheurs automatiques de pipeline. |

```groovy
// Pipeline avec déclencheurs
pipeline {
    agent any

    triggers {
        // Interroger SCM toutes les 5 minutes
        pollSCM('H/5 * * * *')

        // Planification de type Cron
        cron('H 2 * * *')  // Quotidiennement à 2h du matin

        // Déclenchement par job amont
        upstream(upstreamProjects: 'upstream-job',
                threshold: hudson.model.Result.SUCCESS)
    }

    stages {
        stage('Build') {
            steps {
                sh 'make build'
            }
        }
    }
}
```

## Gestion des Plugins

### Installation de Plugin : CLI

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token install-plugin git` | Installer un plugin via CLI (nécessite un redémarrage) |
| `java -jar jenkins-cli.jar -auth user:token list-plugins` | Lister les plugins installés |
| `jenkins-plugin-cli --plugins git maven-plugin docker-plugin` | Utiliser l'outil jenkins-plugin-cli |

```bash
# Installer un plugin via CLI (nécessite un redémarrage)
java -jar jenkins-cli.jar -auth user:token install-plugin git
# Installer plusieurs plugins
java -jar jenkins-cli.jar -auth user:token install-plugin \
  git maven-plugin docker-plugin
# Installer depuis un fichier .hpi
java -jar jenkins-cli.jar -auth user:token install-plugin \
  /path/to/plugin.hpi
# Lister les plugins installés
java -jar jenkins-cli.jar -auth user:token list-plugins
# Installation de plugin via plugins.txt (pour Docker)
# Créer un fichier plugins.txt :
git:latest
maven-plugin:latest
docker-plugin:latest
pipeline-stage-view:latest
# Utiliser l'outil jenkins-plugin-cli
jenkins-plugin-cli --plugins git maven-plugin docker-plugin
```

### Plugins Essentiels

| Commande | Action |
| --- | --- |
| `Pipeline` | Plugins couramment utilisés pour différentes tâches. |

```bash
# Plugins de Build et SCM
git                    # Intégration Git
github                 # Intégration GitHub
maven-plugin          # Support de build Maven
gradle                # Support de build Gradle
# Plugins de Pipeline
workflow-aggregator   # Suite de plugins Pipeline
pipeline-stage-view   # Vue des étapes de pipeline
blue-ocean           # UI moderne pour les pipelines
# Déploiement et Intégration
docker-plugin        # Intégration Docker
kubernetes           # Déploiement Kubernetes
ansible              # Automatisation Ansible
# Qualité et Tests
junit                # Rapports de tests JUnit
jacoco              # Couverture de code
sonarqube           # Analyse de qualité de code
```

### Interface Web de Gestion des Plugins

Gérer les plugins via l'interface web de Jenkins.

```notes
# Accéder au Gestionnaire de Plugins
1. Naviguer vers Gérer Jenkins
2. Cliquer sur "Gérer les Plugins"
3. Utiliser les onglets Disponible/Installé/Mises à jour
4. Rechercher des plugins
5. Sélectionner et installer
6. Redémarrer Jenkins si nécessaire
# Processus de mise à jour des plugins
1. Vérifier l'onglet "Mises à jour"
2. Sélectionner les plugins à mettre à jour
3. Cliquer sur "Télécharger maintenant et installer après redémarrage"
```

## Gestion des Utilisateurs et Sécurité

### Gestion des Utilisateurs

Créer et gérer les utilisateurs Jenkins.

```notes
# Activer la sécurité Jenkins
1. Gérer Jenkins → Configurer la Sécurité Globale
2. Activer la "Base de données des utilisateurs de Jenkins"
3. Autoriser l'inscription (configuration initiale)
4. Définir la stratégie d'autorisation
# Les utilisateurs sont généralement créés via l'interface web
1. Gérer Jenkins → Gérer les Utilisateurs
2. Cliquer sur "Créer un Utilisateur"
3. Remplir les détails de l'utilisateur
4. Assigner des rôles/permissions
```

### Authentification et Autorisation

Configurer les domaines de sécurité et les stratégies d'autorisation.

```notes
# 1. Domaine de Sécurité (comment les utilisateurs s'authentifient)
- Base de données des utilisateurs de Jenkins
- LDAP
- Active Directory
- Sécurité basée sur matrice
- Autorisation basée sur les rôles
# 2. Stratégie d'Autorisation
- Tout le monde peut tout faire
- Mode hérité (Legacy)
- Les utilisateurs connectés peuvent tout faire
- Sécurité basée sur matrice
- Autorisation par Matrice basée sur les Projets
```

### Jetons API (API Tokens)

Générer et gérer les jetons API pour l'accès CLI.

```bash
# Générer un jeton API :
# 1. Cliquer sur le nom d'utilisateur → Configurer
# 2. Section Jeton API
# 3. Cliquer sur "Ajouter un nouveau Jeton"
# 4. Entrer le nom du jeton
# 5. Générer et copier le jeton
# Utiliser le jeton API avec le CLI
java -jar jenkins-cli.jar -auth username:api-token \
  -s http://localhost:8080 list-jobs
# Stocker les identifiants de manière sécurisée
echo "username:api-token" > ~/.jenkins-cli-auth
chmod 600 ~/.jenkins-cli-auth
```

### Gestion des Identifiants (Credentials)

Gérer les identifiants stockés pour les jobs et les pipelines.

```bash
# Gérer les identifiants via CLI
java -jar jenkins-cli.jar -auth user:token \
  list-credentials system::system::jenkins
# Créer des identifiants XML et importer
java -jar jenkins-cli.jar -auth user:token \
  create-credentials-by-xml system::system::jenkins \
  < credential.xml
```

```groovy
// Accéder aux identifiants dans les pipelines
withCredentials([usernamePassword(
  credentialsId: 'my-credentials',
  usernameVariable: 'USERNAME',
  passwordVariable: 'PASSWORD'
)]) {
  sh 'docker login -u $USERNAME -p $PASSWORD'
}
```

## Surveillance et Dépannage des Builds

### Statut du Build et Logs

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token console my-job` | Vérifier le statut du build |
| `java -jar jenkins-cli.jar -auth user:token get-job my-job` | Obtenir les informations du job |

```bash
# Vérifier le statut du build
java -jar jenkins-cli.jar -auth user:token console my-job
# Obtenir les informations du job
java -jar jenkins-cli.jar -auth user:token get-job my-job
# Surveiller la file d'attente des builds
# Interface Web : Tableau de bord Jenkins → File d'attente des builds
# Affiche les builds en attente et leur statut
# Accès à l'historique des builds
# Interface Web : Job → Historique des Builds
# Affiche tous les builds précédents avec leur statut
```

### Informations Système

| Commande | Action |
| --- | --- |
| `java -jar jenkins-cli.jar -auth user:token version` | Informations système |
| `java -jar jenkins-cli.jar -auth user:token list-computers` | Informations sur les nœuds |

```bash
# Informations système
java -jar jenkins-cli.jar -auth user:token version
# Informations sur les nœuds
java -jar jenkins-cli.jar -auth user:token list-computers
# Console Groovy (admin uniquement)
# Gérer Jenkins → Console de Script
# Exécuter des scripts Groovy pour obtenir des infos système :
println Jenkins.instance.version
println Jenkins.instance.getRootDir()
println System.getProperty("java.version")
```

### Analyse des Logs

| Commande | Action |
| --- | --- |
| `journalctl -u jenkins -n 50` | Accéder et analyser les logs système de Jenkins. |

```bash
# Emplacement des logs système
# Linux : /var/log/jenkins/jenkins.log
# Windows : C:\Program Files\Jenkins\jenkins.out.log
# Voir les logs
tail -f /var/log/jenkins/jenkins.log
# Configuration des niveaux de log
# Gérer Jenkins → Log Système
# Ajouter un nouvel enregistreur de log pour des composants spécifiques
# Emplacements de logs courants :
sudo journalctl -u jenkins.service     # Logs Systemd
sudo cat /var/lib/jenkins/jenkins.log  # Fichier log Jenkins
```

### Surveillance des Performances

Surveiller les performances et l'utilisation des ressources de Jenkins.

```notes
# Surveillance intégrée
Gérer Jenkins → Statistiques de Charge
Affiche l'utilisation des exécuteurs au fil du temps
# Surveillance JVM
Gérer Jenkins → Gérer les Nœuds → Maître
Affiche la mémoire, l'utilisation du CPU et les propriétés système
# Tendances des builds
Installer le plugin "Build History Metrics"
Visualiser les tendances de durée des builds et les taux de succès
# Surveillance de l'utilisation du disque
Installer le plugin "Disk Usage"
Surveiller l'espace de travail et le stockage des artefacts de build
```

## Configuration et Paramètres Jenkins

### Configuration Globale

Configurer les paramètres globaux de Jenkins et les outils.

```notes
# Configuration Globale des Outils
Gérer Jenkins → Configuration Globale des Outils
Configurer :
- Installations JDK
- Installations Git
- Installations Maven
- Installations Docker
# Configuration du Système
Gérer Jenkins → Configurer le Système
Définir :
- URL de Jenkins
- Message système
- # d'exécuteurs
- Période de silence (Quiet period)
- Limites de sondage SCM
```

### Variables d'Environnement

<!-- quick: echo "${env.BUILD_NUMBER}" -->

| Commande | Action |
| --- | --- |
| `echo "${env.BUILD_NUMBER}"` | Configurer les variables d'environnement et les propriétés système de Jenkins. |

```bash
# Variables d'environnement intégrées
BUILD_NUMBER          # Numéro de build
BUILD_ID              # ID du build
JOB_NAME             # Nom du job
WORKSPACE            # Chemin de l'espace de travail du job
JENKINS_URL          # URL de Jenkins
NODE_NAME            # Nom du nœud
# Variables d'environnement personnalisées
# Gérer Jenkins → Configurer le Système
# Propriétés globales → Variables d'environnement
# Ajouter des paires clé-valeur pour un accès global
```

### Configuration de Jenkins en tant que Code

| Commande | Action |
| --- | --- |
| `jenkins.yaml` | Gérer la configuration de Jenkins en utilisant le plugin JCasC. |

```yaml
# Fichier de configuration JCasC (jenkins.yaml)
jenkins:
  systemMessage: "Jenkins configuré en tant que code"
  numExecutors: 4
  securityRealm:
    local:
      allowsSignup: false
      users:
       - id: "admin"
         password: "admin123"
# Appliquer la configuration
# Définir la variable d'environnement CASC_JENKINS_CONFIG
export CASC_JENKINS_CONFIG=/path/to/jenkins.yaml
```

## Bonnes Pratiques

### Bonnes Pratiques de Sécurité

Maintenir votre instance Jenkins sécurisée et prête pour la production.

```notes
# Recommandations de sécurité
1. Activer la sécurité et l'authentification
2. Utiliser l'autorisation basée sur matrice
3. Mises à jour de sécurité régulières
4. Limiter les permissions des utilisateurs
5. Utiliser des jetons API au lieu de mots de passe
# Sécuriser la configuration Jenkins
- Désactiver le CLI sur le remoting
- Utiliser HTTPS avec des certificats valides
- Sauvegarde régulière de JENKINS_HOME
- Surveiller les avis de sécurité
- Utiliser des plugins d'identifiants pour les secrets
```

### Optimisation des Performances

Optimiser Jenkins pour de meilleures performances et évolutivité.

```notes
# Conseils de performance
1. Utiliser des builds distribués avec des agents
2. Optimiser les scripts de build et les dépendances
3. Nettoyer automatiquement les anciens builds
4. Utiliser des bibliothèques de pipeline pour la réutilisabilité
5. Surveiller l'espace disque et l'utilisation de la mémoire
# Optimisation du build
- Utiliser des builds incrémentiels si possible
- Exécution parallèle des étapes
- Mise en cache des artefacts
- Nettoyage de l'espace de travail
- Réglage de l'allocation des ressources
```

## Liens Pertinents

- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche Git](./git.md)
- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
