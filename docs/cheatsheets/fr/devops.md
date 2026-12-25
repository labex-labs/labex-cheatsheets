---
reference: commands
title: 'Cheat Sheet DevOps | LabEx'
description: "Apprenez les pratiques DevOps avec cette antisèche complète. Référence rapide pour l'intégration continue/déploiement continu (CI/CD), l'automatisation, l'infrastructure as code, la surveillance et la conteneurisation."
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# Feuille de triche DevOps

> [Apprenez le DevOps avec des Labs Pratiques](https://labex.io/fr/learn/devops)
>
> Apprenez les pratiques DevOps grâce à des laboratoires pratiques et des scénarios du monde réel. LabEx propose des cours DevOps complets couvrant les opérations essentielles, la gestion de l'infrastructure, les pipelines CI/CD, la conteneurisation, la surveillance et l'automatisation. Apprenez à déployer des applications, à gérer l'infrastructure en tant que code, à automatiser les flux de travail et à mettre en œuvre des pratiques DevOps modernes pour une livraison logicielle efficace.

## Infrastructure as Code (IaC)

### Terraform: Provisionnement d'Infrastructure

<!-- quick: terraform validate -->

| Commande | Action |
| --- | --- |
| `terraform init` | Initialiser Terraform |
| `terraform plan` | Planifier les changements d'infrastructure |
| `terraform apply` | Appliquer les changements d'infrastructure |
| `terraform destroy` | Détruire l'infrastructure |
| `terraform fmt` | Formater les fichiers de configuration |
| `terraform validate` | Valider la configuration |

:::quiz devops-terraform-1
Que fait `terraform plan` ?

- [ ] Applique les changements d'infrastructure immédiatement
- [x] Montre les changements qui seront effectués sans les appliquer
- [ ] Détruit toute l'infrastructure
- [ ] Initialise Terraform

`terraform plan` crée un plan d'exécution montrant ce que Terraform fera lorsque vous exécutez `terraform apply`. C'est un essai à blanc qui vous aide à examiner les changements avant de les appliquer.
:::

### Ansible: Gestion de Configuration

<!-- quick: ansible --version -->

| Commande | Action |
| --- | --- |
| `ansible-playbook site.yml` | Exécuter le playbook |
| `ansible-playbook -i inventory site.yml` | Exécuter le playbook sur des hôtes spécifiques |
| `ansible-playbook --syntax-check site.yml` | Vérifier la syntaxe |
| `ansible-playbook -u ubuntu site.yml` | Exécuter avec un utilisateur spécifique |

### CloudFormation: IaC Natif AWS

| Commande | Action |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Créer une pile |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Mettre à jour la pile |
| `aws cloudformation delete-stack --stack-name mystack` | Supprimer la pile |

## Gestion des Conteneurs

### Docker: Conteneurisation

<!-- quick: docker compose config --services -->

| Commande | Action |
| --- | --- |
| `docker build -t myapp:latest .` | Construire l'image |
| `docker run -d -p 8080:80 myapp:latest` | Exécuter le conteneur |
| `docker ps` | Lister les conteneurs en cours d'exécution |
| `docker stop container_id` | Arrêter le conteneur |
| `docker rm container_id` | Supprimer le conteneur |

### Kubernetes: Orchestration de Conteneurs

<!-- quick: kubectl config get-contexts -->

| Commande | Action |
| --- | --- |
| `kubectl apply -f deployment.yml` | Appliquer la configuration |
| `kubectl get pods` | Obtenir les pods |
| `kubectl scale deployment myapp --replicas=5` | Mettre à l'échelle le déploiement |
| `kubectl logs pod_name` | Voir les logs |
| `kubectl delete -f deployment.yml` | Supprimer les ressources |

:::quiz devops-k8s-1
Que fait `kubectl apply -f deployment.yml` ?

- [x] Crée ou met à jour les ressources définies dans le fichier YAML
- [ ] Supprime toutes les ressources du cluster
- [ ] Crée uniquement de nouvelles ressources
- [ ] Montre ce qui serait créé sans appliquer

`kubectl apply` est une commande déclarative qui crée des ressources si elles n'existent pas ou les met à jour si elles existent. Elle est idempotente, ce qui signifie que vous pouvez l'exécuter plusieurs fois en toute sécurité.
:::

### Helm: Gestionnaire de Paquets Kubernetes

<!-- quick: helm list -->

| Commande | Action |
| --- | --- |
| `helm install myrelease stable/nginx` | Installer un chart |
| `helm upgrade myrelease stable/nginx` | Mettre à jour la release |
| `helm list` | Lister les releases |
| `helm uninstall myrelease` | Désinstaller la release |

## Gestion des Pipelines CI/CD

### Jenkins: Automatisation de Construction

| Commande | Action |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | Configurer et gérer des pipelines d'intégration continue. |

```groovy
// Exemple Jenkinsfile
pipeline {
    agent any
    stages {
        stage('Build') {
            steps {
                sh 'mvn clean compile'
            }
        }
        stage('Test') {
            steps {
                sh 'mvn test'
            }
        }
        stage('Deploy') {
            steps {
                sh './deploy.sh'
            }
        }
    }
}
```

### GitHub Actions: CI/CD Cloud

| Commande | Action |
| --- | --- |
| `runs-on: ubuntu-latest` | Automatisez les flux de travail directement depuis les dépôts GitHub. |

```yaml
# .github/workflows/ci.yml
name: CI
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
      - name: Setup Node
        uses: actions/setup-node@v2
        with:
          node-version: '14'
      - run: npm install
      - run: npm test
```

### GitLab CI: DevOps Intégré

| Commande | Action |
| --- | --- |
| `stages: [build, test, deploy]` | Utilisez les capacités CI/CD intégrées de GitLab pour des flux de travail DevOps complets. |

```yaml
# .gitlab-ci.yml
stages:
  - build
  - test
  - deploy
build_job:
  stage: build
  script:
    - echo "Building the app"
test_job:
  stage: test
  script:
    - echo "Running tests"
```

## Contrôle de Version et Collaboration

### Git: Système de Contrôle de Version

<!-- quick: git status -sb -->

| Commande | Action |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Cloner le dépôt |
| `git status` | Vérifier le statut |
| `git add .` | Ajouter les changements |
| `git commit -m "Add feature"` | Commiter les changements |
| `git push origin main` | Pousser vers le distant |
| `git pull origin main` | Tirer les derniers changements |

:::quiz devops-git-1
Quelle est la différence entre `git pull` et `git fetch` ?

- [ ] Il n'y a pas de différence
- [ ] git pull pousse les changements, git fetch tire les changements
- [ ] git pull fonctionne localement, git fetch fonctionne à distance
- [x] git fetch télécharge les changements sans fusionner, git pull télécharge et fusionne les changements

`git fetch` télécharge les changements depuis le dépôt distant mais ne les fusionne pas dans votre branche actuelle. `git pull` effectue les deux opérations : il récupère puis fusionne les changements.
:::

### Gestion des Branches

| Commande | Action |
| --- | --- |
| `git checkout -b feature-branch` | Créer une branche |
| `git merge feature-branch` | Fusionner une branche |
| `git branch -a` | Lister les branches |
| `git checkout main` | Changer de branche |
| `git branch -d feature-branch` | Supprimer une branche |
| `git reset --hard HEAD~1` | Revenir à un commit précédent |
| `git log --oneline` | Voir l'historique des commits |

### GitHub: Hébergement de Code et Collaboration

| Commande | Action |
| --- | --- |
| `gh pr list` | Héberger des dépôts et gérer le développement collaboratif. |

```bash
# Commandes GitHub CLI
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# Créer une pull request
git push -u origin feature-branch
# Puis créer une PR sur GitHub/GitLab
```

### Revue de Code et Qualité

| Commande | Action |
| --- | --- |
| `gh pr diff` | Assurer la qualité du code par la revue par les pairs et les vérifications automatisées. |

```bash
# Exemple de hooks pre-commit
#!/bin/sh
# Exécuter les tests avant le commit
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## Surveillance et Observabilité

### Prometheus: Collecte de Métriques

| Commande | Action |
| --- | --- |
| `rate(http_requests_total[5m])` | Surveiller les métriques système et applicatives avec des données de séries temporelles. |

```promql
# Utilisation du CPU
cpu_usage_percent{instance="server1"}
# Utilisation de la mémoire
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# Taux de requêtes HTTP
rate(http_requests_total[5m])
# Exemple de règles d'alerte
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Tableau de Bord de Visualisation

| Commande | Action |
| --- | --- |
| `grafana-server -v` | Créer des tableaux de bord et des visualisations pour les données de surveillance. |

```bash
# Créer un tableau de bord
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Obtenir un tableau de bord
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### Pile ELK: Gestion des Logs

| Commande | Action |
| --- | --- |
| `GET /_cluster/health` | Collecter, rechercher et analyser les données de logs à travers l'infrastructure. |

```json
# Requêtes Elasticsearch
# Rechercher des logs
GET /logs/_search
{
  "query": {
    "match": {
      "message": "error"
    }
  }
}
```

```ruby
# Configuration Logstash
input {
  file {
    path => "/var/log/app.log"
  }
}
filter {
  grok {
    match => { "message" => "%{TIMESTAMP_ISO8601:timestamp}" }
  }
}
output {
  elasticsearch {
    hosts => ["localhost:9200"]
  }
}
```

### Surveillance des Performances Applicatives

Suivre les performances des applications et les métriques d'expérience utilisateur.

```ruby
# Configuration de l'agent New Relic
# Ajouter à l'application
require 'newrelic_rpm'
```

```python
# Métriques Datadog
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Gestion des Plateformes Cloud

### AWS CLI: Amazon Web Services

| Commande | Action |
| --- | --- |
| `aws configure` | Configurer AWS CLI |
| `aws ec2 describe-instances` | Lister les instances EC2 |
| `aws s3 mb s3://my-bucket-name` | Créer un bucket S3 |
| `aws ecs list-services --cluster my-cluster` | Lister les services en cours d'exécution |

```bash
# Configurer AWS CLI
aws configure
# Lister les instances EC2
aws ec2 describe-instances
# Créer un bucket S3
aws s3 mb s3://my-bucket-name
# Déployer une fonction Lambda
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# Lister les services en cours d'exécution
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Commande | Action |
| --- | --- |
| `az login` | Se connecter à Azure |
| `az group create --name myResourceGroup --location eastus` | Créer un groupe de ressources |
| `az webapp list` | Lister les applications web |

```bash
# Se connecter à Azure
az login
# Créer un groupe de ressources
az group create --name myResourceGroup --location eastus
# Créer une machine virtuelle
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Lister les applications web
az webapp list
```

### Google Cloud: GCP

| Commande | Action |
| --- | --- |
| `gcloud auth login` | S'authentifier auprès de GCP |
| `gcloud config set project my-project-id` | Définir le projet |
| `gcloud app deploy` | Déployer l'application App Engine |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Créer une instance Compute Engine |
| `gcloud container clusters create my-cluster --num-nodes=3` | Gérer le cluster Kubernetes |

### Gestion Multi-Cloud

| Commande | Action |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | Créer un bucket S3 AWS |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | Créer un bucket de stockage GCP |

```python
# Pulumi (IaC multi-cloud)
import pulumi_aws as aws
import pulumi_gcp as gcp
# Créer un bucket S3 AWS
bucket = aws.s3.Bucket("my-bucket")
# Créer un bucket de stockage GCP
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Gestion de la Sécurité et des Secrets

### HashiCorp Vault: Gestion des Secrets

| Commande | Action |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Écrire un secret |
| `vault kv get secret/myapp/config` | Lire un secret |
| `vault kv delete secret/myapp/config` | Supprimer un secret |
| `vault auth enable kubernetes` | Activer la méthode d'authentification |
| `vault policy write myapp-policy myapp-policy.hcl` | Créer une politique |

### Analyse de Sécurité: Trivy & SonarQube

| Commande | Action |
| --- | --- |
| `trivy image nginx:latest` | Analyse de conteneur Trivy |
| `trivy fs /path/to/project` | Analyser le système de fichiers |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | Analyse SonarQube |

### Gestion des Certificats SSL/TLS

| Commande | Action |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt avec Certbot |
| `certbot renew` | Renouveler les certificats |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Vérifier l'expiration du certificat |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Générer un certificat auto-signé |

### Sécurité des Conteneurs

| Commande | Action |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Exécuter le conteneur en tant qu'utilisateur non-root |
| `docker scan myapp:latest` | Analyser l'image pour les vulnérabilités |

```bash
# Exécuter le conteneur en tant qu'utilisateur non-root
docker run --user 1000:1000 myapp
# Analyser l'image pour les vulnérabilités
docker scan myapp:latest
```

```dockerfile
# Utiliser des images distroless
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Optimisation des Performances

### Surveillance des Performances Système

| Commande | Action |
| --- | --- |
| `htop` | Utilisation du CPU et de la mémoire |
| `df -h` | Utilisation du disque |
| `netstat -tulpn` | Connexions réseau |
| `ps aux \| grep process_name` | Surveillance des processus |
| `uptime` | Charge système |
| `free -h` | Détails de la mémoire |

### Optimisation des Performances Applicatives

| Commande | Action |
| --- | --- |
| `jstat -gc -t PID 1s` | Surveillance des performances JVM |
| `node --inspect app.js` | Performance Node.js |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Optimisation des requêtes de base de données |
| `nginx -t && nginx -s reload` | Optimisation Nginx |

### Tests de Charge et Benchmarking

| Commande | Action |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP benchmarking |
| `artillery run load-test.yml` | Test de charge Artillery |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Autoscaler horizontal de pods Kubernetes |

### Performances des Bases de Données

| Commande | Action |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Surveiller et optimiser les performances et les requêtes des bases de données. |

```sql
# Performances MySQL
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# Surveillance PostgreSQL
SELECT * FROM pg_stat_activity;
```

```bash
# Surveillance Redis
redis-cli --latency
redis-cli info memory
```

## Installation d'Outils DevOps

### Gestionnaires de Paquets

| Commande | Action |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Installation du Runtime de Conteneurs

| Commande | Action |
| --- | --- |
| `docker info` | Configurer Docker et les outils d'orchestration de conteneurs. |

```bash
# Installer Docker
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Installer Docker Compose
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Outils CLI Cloud

| Commande | Action |
| --- | --- |
| `curl -sL https://aka.ms/InstallAzureCLIDeb \| bash` | Azure CLI |
| `curl https://sdk.cloud.google.com \| bash` | SDK Google Cloud |

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && ./aws/install
# Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | bash
# SDK Google Cloud
curl https://sdk.cloud.google.com | bash
```

## Configuration de l'Environnement

### Gestion des Variables d'Environnement

| Commande | Action |
| --- | --- |
| `export $(cat .env \| xargs)` | Charger les variables d'environnement |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Variables d'environnement Docker |
| `kubectl create configmap app-config --from-env-file=.env` | ConfigMap Kubernetes |

```bash
# Exemple de fichier .env
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Charger les variables d'environnement
export $(cat .env | xargs)
# Variables d'environnement Docker
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# ConfigMap Kubernetes
kubectl create configmap app-config --from-env-file=.env
```

### Découverte de Services et Configuration

| Commande | Action |
| --- | --- |
| `consul services register myservice.json` | Enregistrement de service Consul |
| `consul health service web` | Obtenir l'état de santé du service |

```bash
# Enregistrement de service Consul
consul services register myservice.json
# Obtenir l'état de santé du service
consul health service web
# Magasin clé-valeur Etcd
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Configuration de l'Environnement de Développement

| Commande | Action |
| --- | --- |
| `docker compose up -d` | Configurer des environnements de développement cohérents à l'aide de conteneurs. |

```dockerfile
# Dockerfile de Développement
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose pour le développement
version: '3.8'
services:
  app:
    build: .
    ports:
      - '3000:3000'
    volumes:
      - .:/app
      - /app/node_modules
  database:
    image: postgres:13
    environment:
      POSTGRES_DB: myapp
```

### Durcissement de l'Environnement de Production

| Commande | Action |
| --- | --- |
| `After=network.target` | Sécuriser et optimiser les environnements de production. |

```ini
# Configuration de service Systemd
[Unit]
Description=My Application
After=network.target
[Service]
Type=simple
User=myapp
WorkingDirectory=/opt/myapp
ExecStart=/opt/myapp/bin/start
Restart=always
RestartSec=5
[Install]
WantedBy=multi-user.target
```

## Automatisation et Orchestration

### Automatisation d'Infrastructure avec Ansible

| Commande | Action |
| --- | --- |
| `terraform plan` | Automatiser le provisionnement d'infrastructure et la gestion de configuration. |

```yaml
# Exemple de playbook Ansible
---
- hosts: webservers
  become: yes
  tasks:
    - name: Install nginx
      apt:
        name: nginx
        state: present
    - name: Start nginx
      service:
        name: nginx
        state: started
        enabled: yes
    - name: Deploy application
      copy:
        src: /local/app
        dest: /var/www/html
```

### Orchestration de Flux de Travail

| Commande | Action |
| --- | --- |
| `airflow dags list` | Orchestrer des flux de travail complexes et des pipelines de données. |

```python
# Exemple DAG Apache Airflow
from airflow import DAG
from airflow.operators.bash_operator import BashOperator
from datetime import datetime

dag = DAG('data_pipeline',
          start_date=datetime(2023, 1, 1),
          schedule_interval='@daily')

extract = BashOperator(task_id='extract_data',
                       bash_command='extract.sh',
                       dag=dag)
transform = BashOperator(task_id='transform_data',
                         bash_command='transform.sh',
                         dag=dag)
extract >> transform
```

### Automatisation Pilotée par les Événements

| Commande | Action |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Déclencher l'automatisation en fonction des événements système et des webhooks. |

```bash
# Gestionnaire de webhook GitHub
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Webhook Prometheus alertmanager
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### Intégration ChatOps

| Commande | Action |
| --- | --- |
| `/status` | Intégrer les opérations DevOps avec des plateformes de chat pour une automatisation collaborative. |

```bash
# Exemple de commande de bot Slack
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Webhook Microsoft Teams
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## Liens Pertinents

- [Aide-mémoire des commandes Linux](https://linux-commands.labex.io/fr)
- [Feuille de triche Shell](./shell.md)
- [Feuille de triche Git](./git.md)
- [Feuille de triche Docker](./docker.md)
- [Feuille de triche Kubernetes](./kubernetes.md)
- [Feuille de triche Ansible](./ansible.md)
- [Feuille de triche Jenkins](./jenkins.md)
- [Feuille de triche Python](https://labex.io/pythoncheatsheet/fr)
