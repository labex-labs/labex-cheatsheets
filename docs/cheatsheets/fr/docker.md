---
reference: commands
title: 'Aide-mémoire des commandes Docker | LabEx'
description: 'Listez les conteneurs, ouvrez un shell et lisez les 50 dernières lignes du journal. Remplacez web par le nom ou l’identifiant de votre conteneur.'
pdfUrl: '/cheatsheets/pdf/docker-cheatsheet.pdf'
---

# Aide-mémoire des commandes Docker

> [Pratiquer les commandes Docker avec des labs](https://labex.io/fr/learn/docker)
>
> Utilisez cet aide-mémoire des commandes Docker comme référence rapide pour installer Docker, exécuter des conteneurs, gérer les images, lire les logs, exécuter des commandes, créer des Dockerfiles, configurer volumes et réseaux, utiliser Docker Compose et nettoyer les ressources locales.

## Installation et Configuration

### Installation sous Linux

| Commande | Action |
| --- | --- |
| `sudo apt update` | Mettre à jour le gestionnaire de paquets |
| `sudo apt update && sudo apt install docker-ce` | Installer Docker |

```bash
# Mettre à jour le gestionnaire de paquets
sudo apt update
# Installer les prérequis
sudo apt install apt-transport-https ca-certificates curl software-properties-common
# Ajouter la clé GPG officielle de Docker
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo apt-key add -
# Ajouter le dépôt Docker
sudo add-apt-repository "deb [arch=amd64] https://download.docker.com/linux/ubuntu bionic stable"
# Installer Docker
sudo apt update && sudo apt install docker-ce
# Démarrer le service Docker
sudo systemctl start docker
sudo systemctl enable docker
```

### Windows et macOS

| Commande | Action |
| --- | --- |
| `brew install --cask docker` | Installer Docker Desktop pour une gestion basée sur une interface graphique. |

```bash
# Windows : Télécharger Docker Desktop depuis docker.com
# macOS : Utiliser Homebrew ou télécharger depuis docker.com
brew install --cask docker
# Ou télécharger directement depuis :
# https://www.docker.com/products/docker-desktop
```

### Configuration Post-Installation

| Commande | Action |
| --- | --- |
| `docker run hello-world` | Configurer Docker pour une utilisation sans privilèges root et vérifier l'installation. |

```bash
# Ajouter l'utilisateur au groupe docker (Linux)
sudo usermod -aG docker $USER
# Se déconnecter et se reconnecter pour que les changements de groupe prennent effet
# Vérifier l'installation de Docker
docker --version
docker run hello-world
```

### Installation de Docker Compose

| Commande | Action |
| --- | --- |
| `docker compose version` | Installer Docker Compose pour les applications multi-conteneurs. |

```bash
# Linux : Installer via curl
sudo curl -L
"https://github.com/docker/compose/releases/download
/v2.24.0/docker-compose-$(uname -s)-$(uname -m)" -o
/usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
# Vérifier l'installation
docker-compose --version
# Note : Docker Desktop inclut Compose
```

## Commandes Docker de Base

### Informations Système : `docker version` / `docker system info`

<!-- quick: docker info -->

| Commande | Action |
| --- | --- |
| `docker info` | Vérifier les détails de l'installation et de l'environnement Docker. |

```bash
# Afficher les informations de version de Docker
docker version
# Afficher les informations système Docker
information
docker system info
# Afficher l'aide pour les commandes Docker
docker help
docker <commande> --help
```

### Exécution de Conteneurs : `docker run`

| Commande | Action |
| --- | --- |
| `docker run -it ubuntu:latest bash` | Exécuter un conteneur de manière interactive |
| `docker run -p 8080:80 nginx` | Exécuter avec mappage de port |
| `docker run --rm hello-world` | Exécuter avec suppression automatique après l'arrêt |

```bash
# Exécuter un conteneur de manière interactive
docker run -it ubuntu:latest bash
# Exécuter le conteneur en arrière-plan
(detached)
docker run -d --name my-container
nginx
# Exécuter avec mappage de port
docker run -p 8080:80 nginx
# Exécuter avec suppression automatique après l'arrêt
docker run --rm hello-world
```

:::quiz docker-run-1
Que fait `docker run -d` ?

- [ ] Exécute le conteneur en mode débogage
- [ ] Supprime le conteneur après son arrêt
- [x] Exécute le conteneur en mode détaché (arrière-plan)
- [ ] Exécute le conteneur avec les paramètres par défaut

Le drapeau `-d` exécute le conteneur en mode détaché, ce qui signifie qu'il s'exécute en arrière-plan et rend immédiatement le contrôle au terminal. Ceci est utile pour les services de longue durée.
:::

### Lister les Conteneurs : `docker ps`

<!-- quick: docker ps -a -->

| Commande | Action |
| --- | --- |
| `docker ps` | Lister les conteneurs en cours d'exécution |
| `docker ps -q` | Lister uniquement les IDs des conteneurs |
| `docker ps -l` | Afficher le conteneur créé le plus récemment |

```bash
# Lister les conteneurs en cours d'exécution
docker ps
# Lister tous les conteneurs (y compris les
arrêtés)
docker ps -a
# Lister uniquement les IDs des conteneurs
docker ps -q
# Afficher le conteneur créé le plus récemment
docker ps -l
```

## Gestion des Conteneurs

### Cycle de Vie du Conteneur : `start` / `stop` / `restart`

| Commande | Action |
| --- | --- |
| `docker stop nom_conteneur` | Arrêter un conteneur en cours d'exécution |
| `docker start nom_conteneur` | Démarrer un conteneur arrêté |
| `docker restart nom_conteneur` | Redémarrer un conteneur |

```bash
# Arrêter un conteneur en cours d'exécution
docker stop nom_conteneur
# Démarrer un conteneur arrêté
docker start nom_conteneur
# Redémarrer un conteneur
docker restart nom_conteneur
# Mettre en pause/reprendre les processus du conteneur
docker pause nom_conteneur
docker unpause nom_conteneur
```

### Exécuter des Commandes : `docker exec`

<!-- quick: docker exec -it web sh -->

| Commande | Action |
| --- | --- |
| `docker exec -it nom_conteneur bash` | Exécuter un shell bash interactif |
| `docker exec nom_conteneur ls -la` | Exécuter une seule commande |
| `docker exec -u root nom_conteneur whoami` | Exécuter en tant qu'utilisateur différent |
| `docker exec -w /app nom_conteneur pwd` | Exécuter dans un répertoire spécifique |

### Suppression de Conteneurs : `docker rm`

| Commande | Action |
| --- | --- |
| `docker rm nom_conteneur` | Supprimer un conteneur arrêté |
| `docker rm -f nom_conteneur` | Supprimer de force un conteneur en cours d'exécution |
| `docker rm conteneur1 conteneur2` | Supprimer plusieurs conteneurs |
| `docker container prune` | Supprimer tous les conteneurs arrêtés |

### Journaux des Conteneurs : `docker logs`

<!-- quick: docker logs --tail 50 web -->

| Commande | Action |
| --- | --- |
| `docker logs nom_conteneur` | Voir les journaux du conteneur |
| `docker logs -f nom_conteneur` | Suivre les journaux en temps réel |
| `docker logs --tail 50 nom_conteneur` | Afficher uniquement les journaux récents |
| `docker logs -t nom_conteneur` | Afficher les journaux avec horodatages |

## Gestion des Images

### Construction d'Images : `docker build`

| Commande | Action |
| --- | --- |
| `docker build .` | Construire l'image depuis le répertoire courant |
| `docker build -t monapp:latest .` | Construire et étiqueter une image |
| `docker build --build-arg VERSION=1.0 -t monapp .` | Construire avec des arguments de construction |
| `docker build --no-cache -t monapp .` | Construire sans utiliser le cache |

:::quiz docker-build-1
Que fait `docker build -t monapp:latest .` ?

- [x] Construit une image Docker avec l'étiquette "monapp:latest" à partir du répertoire courant
- [ ] Exécute un conteneur nommé "monapp"
- [ ] Tire l'image "monapp:latest" depuis Docker Hub
- [ ] Supprime l'image "monapp:latest"

Le drapeau `-t` étiquette l'image avec le nom "monapp:latest", et le `.` spécifie le contexte de construction (répertoire courant). Cette commande construit une nouvelle image à partir d'un Dockerfile dans le répertoire courant.
:::

### Inspection d'Image : `docker images` / `docker inspect`

<!-- quick: docker image ls -->

| Commande | Action |
| --- | --- |
| `docker images` | Lister toutes les images locales |
| `docker images nginx` | Lister les images avec des filtres spécifiques |
| `docker inspect nom_image` | Afficher les détails de l'image |
| `docker history nom_image` | Voir l'historique de construction de l'image |

### Opérations de Registre : `docker pull` / `docker push`

| Commande | Action |
| --- | --- |
| `docker pull nginx:latest` | Tirer l'image depuis Docker Hub |
| `docker pull ubuntu:20.04` | Tirer une version spécifique |
| `docker push monutilisateur/monapp:latest` | Pousser l'image vers un registre |
| `docker tag monapp:latest monutilisateur/monapp:v1.0` | Étiqueter l'image avant de pousser |

### Nettoyage d'Image : `docker rmi` / `docker image prune`

| Commande | Action |
| --- | --- |
| `docker rmi nom_image` | Supprimer une image spécifique |
| `docker image prune` | Supprimer les images inutilisées |
| `docker image prune -a` | Supprimer toutes les images inutilisées (pas seulement les pendantes) |
| `docker rmi -f nom_image` | Supprimer de force l'image |

## Bases du Dockerfile

### Instructions Essentielles

| Commande | Action |
| --- | --- |
| `FROM node:22` | Commandes Dockerfile fondamentales pour la construction d'images. |

```dockerfile
# Image de base
FROM ubuntu:20.04
# Définir les informations du mainteneur
LABEL maintainer="user@example.com"
# Installer des paquets
RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    && rm -rf /var/lib/apt/lists/*
# Copier des fichiers de l'hôte vers le conteneur
COPY app.py /app/
# Définir le répertoire de travail
WORKDIR /app
# Exposer le port
EXPOSE 8000
```

:::quiz dockerfile-1
Quel est le but de l'instruction `FROM` dans un Dockerfile ?

- [ ] Elle copie des fichiers de l'hôte vers le conteneur
- [x] Elle spécifie l'image de base sur laquelle construire
- [ ] Elle définit des variables d'environnement
- [ ] Elle définit la commande à exécuter lorsque le conteneur démarre

L'instruction `FROM` doit être la première instruction non commentée dans un Dockerfile. Elle spécifie l'image de base sur laquelle votre image sera construite, fournissant la fondation pour votre conteneur.
:::

### Configuration d'Exécution

| Commande | Action |
| --- | --- |
| `CMD ["node", "server.js"]` | Configurer la manière dont le conteneur s'exécute. |

```dockerfile
# Définir les variables d'environnement
ENV PYTHON_ENV=production
ENV PORT=8000
# Créer un utilisateur pour la sécurité
RUN useradd -m appuser
USER appuser
# Définir la commande de démarrage
CMD ["python3", "app.py"]
# Ou utiliser ENTRYPOINT pour des commandes fixes
ENTRYPOINT ["python3"]
CMD ["app.py"]
# Définir la vérification de santé
HEALTHCHECK --interval=30s --timeout=3s \
  CMD curl -f http://localhost:8000/ || exit 1
```

## Docker Compose

### Commandes Compose de Base : `docker-compose up` / `docker-compose down`

<!-- quick: docker compose ps -->

| Commande | Action |
| --- | --- |
| `docker-compose up` | Démarrer les services au premier plan |
| `docker-compose up -d` | Démarrer les services en arrière-plan |
| `docker-compose up --build` | Construire et démarrer les services |
| `docker-compose down` | Arrêter et supprimer les services |
| `docker-compose down -v` | Arrêter et supprimer avec les volumes |

:::quiz docker-compose-1
Que fait `docker-compose up -d` ?

- [ ] Arrête tous les conteneurs en cours d'exécution
- [ ] Construit les images sans démarrer les conteneurs
- [ ] Affiche les journaux de tous les services
- [x] Démarre tous les services définis dans docker-compose.yml en mode détaché

Le drapeau `-d` exécute les conteneurs en mode détaché (arrière-plan). `docker-compose up` lit le fichier docker-compose.yml et démarre tous les services définis, ce qui facilite la gestion des applications multi-conteneurs.
:::

### Gestion des Services

| Commande | Action |
| --- | --- |
| `docker-compose ps` | Lister les services en cours d'exécution |
| `docker-compose logs nom_service` | Voir les journaux d'un service |
| `docker-compose logs -f` | Suivre les journaux pour tous les services |
| `docker-compose restart nom_service` | Redémarrer un service spécifique |

### Exemple docker-compose.yml

| Commande | Action |
| --- | --- |
| `docker compose config` | Configuration d'exemple pour une application multi-services. |

```yaml
version: '3.8'
services:
  web:
    build: .
    ports:
      - "8000:8000"
    environment:
      -
DATABASE_URL=postgresql://user:pass@db:5432/myapp
    depends_on:
      - db
    volumes:
      - .:/app

  db:
    image: postgres:13
    environment:
      POSTGRES_DB: myapp
      POSTGRES_USER: user
      POSTGRES_PASSWORD: pass
    volumes:
      - db_data:/var/lib/postgresql/data
volumes:
  db_data:
```

## Réseau et Volumes

### Réseau de Conteneurs

| Commande | Action |
| --- | --- |
| `docker network ls` | Lister les réseaux |
| `docker network create monreseau` | Créer un réseau personnalisé |
| `docker run --network monreseau nginx` | Exécuter un conteneur sur un réseau spécifique |
| `docker network connect monreseau nom_conteneur` | Connecter un conteneur en cours d'exécution au réseau |
| `docker network inspect monreseau` | Inspecter les détails du réseau |

### Mappage de Ports

| Commande | Action |
| --- | --- |
| `docker run -p 8080:80 nginx` | Mapper un seul port |
| `docker run -p 8080:80 -p 8443:443 nginx` | Mapper plusieurs ports |
| `docker run -p 127.0.0.1:8080:80 nginx` | Mapper à une interface hôte spécifique |
| `docker run -P nginx` | Exposer tous les ports définis dans l'image |

:::quiz docker-port-1
Dans `docker run -p 8080:80 nginx`, que signifient les numéros de port ?

- [x] 8080 est le port hôte, 80 est le port conteneur
- [ ] 80 est le port hôte, 8080 est le port conteneur
- [ ] Les deux ports sont des ports conteneur
- [ ] Les deux ports sont des ports hôte

Le format est `-p port_hote:port_conteneur`. Le port 8080 sur votre machine hôte est mappé au port 80 à l'intérieur du conteneur, vous permettant d'accéder au serveur web nginx s'exécutant dans le conteneur via localhost:8080.
:::

### Volumes de Données : `docker volume`

<!-- quick: docker volume ls -->

| Commande | Action |
| --- | --- |
| `docker volume create monvolume` | Créer un volume nommé |
| `docker volume ls` | Lister tous les volumes |
| `docker volume inspect monvolume` | Inspecter les détails du volume |
| `docker volume rm monvolume` | Supprimer un volume |
| `docker volume prune` | Supprimer les volumes inutilisés |

### Montage de Volumes

| Commande | Action |
| --- | --- |
| `docker run -v monvolume:/data nginx` | Monter un volume nommé |
| `docker run -v /chemin/hote:/chemin/conteneur nginx` | Monter un répertoire hôte (bind mount) |
| `docker run -v $(pwd):/app nginx` | Monter le répertoire courant |
| `docker run -v /chemin/hote:/chemin/conteneur:ro nginx` | Montage en lecture seule |

## Inspection et Débogage de Conteneurs

### Détails du Conteneur : `docker inspect`

| Commande | Action |
| --- | --- |
| `docker inspect nom_conteneur` | Inspecter la configuration du conteneur |
| `docker inspect --format='{{.Mounts}}' nom_conteneur` | Obtenir les volumes montés |

```bash
# Inspecter la configuration du conteneur
docker inspect nom_conteneur
# Obtenir des informations spécifiques en utilisant le format
docker inspect --format='{{.State.Status}}'
nom_conteneur
# Obtenir l'adresse IP
docker inspect --format='{{.NetworkSettings.IPAddress}}'
nom_conteneur
# Obtenir les volumes montés
docker inspect --format='{{.Mounts}}' nom_conteneur
```

### Surveillance des Ressources

<!-- quick: docker stats --no-stream -->

| Commande | Action |
| --- | --- |
| `docker top nom_conteneur` | Afficher les processus en cours d'exécution dans le conteneur |
| `docker stats` | Afficher les statistiques d'utilisation des ressources en direct |
| `docker stats nom_conteneur` | Afficher les statistiques pour un conteneur spécifique |
| `docker events` | Surveiller les événements en temps réel |

### Opérations de Fichiers : `docker cp`

| Commande | Action |
| --- | --- |
| `docker cp nom_conteneur:/chemin/vers/fichier ./` | Copier un fichier du conteneur vers l'hôte |
| `docker cp ./fichier nom_conteneur:/chemin/vers/destination` | Copier un fichier de l'hôte vers le conteneur |
| `docker cp -a ./repertoire nom_conteneur:/chemin/` | Copier avec le mode archive pour préserver les permissions |

```bash
# Copier un fichier du conteneur vers l'hôte
docker cp nom_conteneur:/chemin/vers/fichier ./
# Copier un fichier de l'hôte vers le conteneur
docker cp ./fichier nom_conteneur:/chemin/vers/destination
# Copier un répertoire
docker cp ./repertoire
nom_conteneur:/chemin/vers/destination/
# Copier avec le mode archive pour préserver les permissions
docker cp -a ./repertoire nom_conteneur:/chemin/
```

### Dépannage

| Commande | Action |
| --- | --- |
| `docker exec nom_conteneur ps aux` | Voir les processus du conteneur |
| `docker exec nom_conteneur ping google.com` | Tester la connectivité réseau |
| `docker exec nom_conteneur df -h` | Vérifier l'utilisation du disque |

```bash
# Vérifier le code de sortie du conteneur
docker inspect --format='{{.State.ExitCode}}'
nom_conteneur
# Voir les processus du conteneur
docker exec nom_conteneur ps aux
# Tester la connectivité réseau
docker exec nom_conteneur ping google.com
# Vérifier l'utilisation du disque
docker exec nom_conteneur df -h
```

## Registre et Authentification

### Opérations Docker Hub : `docker login` / `docker search`

| Commande | Action |
| --- | --- |
| `docker login` | Se connecter à Docker Hub |
| `docker login registry.example.com` | Se connecter à un registre spécifique |
| `docker search nginx` | Rechercher des images sur Docker Hub |
| `docker search --filter stars=100 nginx` | Rechercher avec un filtre |

### Étiquetage et Publication d'Images

| Commande | Action |
| --- | --- |
| `docker push nomutilisateur/monapp:v1.0` | Pousser vers Docker Hub |
| `docker push registry.example.com/monapp:latest` | Pousser vers un registre privé |

```bash
# Étiqueter l'image pour le registre
docker tag monapp:latest nomutilisateur/monapp:v1.0
docker tag monapp:latest
registry.example.com/monapp:latest
# Pousser vers Docker Hub
docker push nomutilisateur/monapp:v1.0
# Pousser vers un registre privé
docker push registry.example.com/monapp:latest
```

### Registre Privé

| Commande | Action |
| --- | --- |
| `docker pull registry.company.com/monapp:latest` | Tirer depuis un registre privé |
| `docker run -d -p 5000:5000 --name registry registry:2` | Exécuter un registre local |

```bash
# Tirer depuis un registre privé
docker pull registry.company.com/monapp:latest
# Exécuter un registre local
docker run -d -p 5000:5000 --name registry registry:2
# Pousser vers le registre local
docker tag monapp localhost:5000/monapp
docker push localhost:5000/monapp
```

### Sécurité des Images

| Commande | Action |
| --- | --- |
| `export DOCKER_CONTENT_TRUST=1` | Activer la confiance de contenu Docker |
| `docker push nomutilisateur/monapp:signed` | Signer et pousser l'image |
| `docker trust inspect nomutilisateur/monapp:signed` | Vérifier les signatures d'image |
| `docker scan monapp:latest` | Scanner les images pour les vulnérabilités |

## Nettoyage et Maintenance du Système

### Nettoyage du Système : `docker system prune`

| Commande | Action |
| --- | --- |
| `docker system prune` | Supprimer les conteneurs, réseaux, images inutilisés |
| `docker system prune -a --volumes` | Inclure les volumes inutilisés dans le nettoyage |
| `docker system prune -a -f` | Supprimer tout (à utiliser avec prudence) |
| `docker system df` | Afficher l'utilisation de l'espace |

### Nettoyage Ciblé

| Commande | Action |
| --- | --- |
| `docker container prune` | Supprimer les conteneurs arrêtés |
| `docker image prune -a` | Supprimer les images inutilisées |
| `docker volume prune` | Supprimer les volumes inutilisés |
| `docker network prune` | Supprimer les réseaux inutilisés |

### Opérations en Masse

| Commande | Action |
| --- | --- |
| `docker stop $(docker ps -q)` | Arrêter tous les conteneurs en cours d'exécution |
| `docker rm $(docker ps -aq)` | Supprimer tous les conteneurs |
| `docker rmi $(docker images -q)` | Supprimer toutes les images |
| `docker rmi $(docker images -f "dangling=true" -q)` | Supprimer uniquement les images pendantes |

### Limites de Ressources

| Commande | Action |
| --- | --- |
| `docker run --memory=512m nginx` | Limiter l'utilisation de la mémoire |
| `docker run --cpus="1.5" nginx` | Limiter l'utilisation du CPU |
| `docker run --memory=1g --cpus="2.0" nginx` | Limiter le CPU et la mémoire |
| `docker run --restart=always nginx` | Définir la politique de redémarrage |

## Configuration et Paramètres Docker

### Configuration du Démon

| Commande | Action |
| --- | --- |
| `docker info` | Configurer le démon Docker pour une utilisation en production. |

```bash
# Modifier la configuration du démon
sudo nano
/etc/docker/daemon.json
# Configuration exemple :
{
  "log-driver": "json-file",
  "log-opts": {
    "max-size": "10m",
    "max-file": "3"
  },
  "storage-driver": "overlay2"
}
# Redémarrer le service Docker
sudo systemctl restart docker
```

### Variables d'Environnement

| Commande | Action |
| --- | --- |
| `printenv DOCKER_HOST` | Configurer le comportement du client Docker avec des variables d'environnement. |

```bash
# Définir l'hôte Docker
export
DOCKER_HOST=tcp://remote-docker:2376
# Activer la vérification TLS
export DOCKER_TLS_VERIFY=1
export
DOCKER_CERT_PATH=/chemin/vers/cert
s
# Définir le registre par défaut
export
DOCKER_REGISTRY=registry.co
mpany.com
# Sortie de débogage
export DOCKER_BUILDKIT=1
```

### Optimisation des Performances

| Commande | Action |
| --- | --- |
| `docker stats --no-stream` | Optimiser Docker pour une meilleure performance. |

```bash
# Activer les fonctionnalités expérimentales
echo '{"experimental": true}' |
sudo tee
/etc/docker/daemon.json
# Options du pilote de stockage
{
  "storage-driver": "overlay2",
  "storage-opts": [

"overlay2.override_kernel_check
=true"
  ]
}
# Configurer la journalisation
{
  "log-driver": "syslog",
  "log-opts": {"syslog-address":
"udp://logs.company.com:514"}
}
```

## Bonnes Pratiques

### Bonnes Pratiques de Sécurité

| Commande | Action |
| --- | --- |
| `docker run --read-only --rm alpine echo hello` | Gardez vos conteneurs sécurisés et prêts pour la production. |

```dockerfile
# Exécuter en tant qu'utilisateur non-root dans le Dockerfile
RUN groupadd -r appuser && useradd -r -g appuser
appuser
USER appuser
# Utiliser des étiquettes d'image spécifiques, pas 'latest'
FROM node:16.20.0-alpine
# Utiliser des systèmes de fichiers en lecture seule si possible
docker run --read-only nginx
```

### Optimisation des Performances

| Commande | Action |
| --- | --- |
| `docker system df` | Optimiser les conteneurs pour la vitesse et l'efficacité des ressources. |

```dockerfile
# Utiliser des constructions multi-étapes pour réduire la taille de l'image
FROM node:16 AS builder
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
FROM node:16-alpine
WORKDIR /app
COPY --from=builder /app/node_modules
./node_modules
COPY . .
CMD ["node", "server.js"]
```

## Liens Pertinents

- [Feuille de triche Kubernetes](./kubernetes.md)
- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche DevOps](./devops.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Red Hat Enterprise Linux](./rhel.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
