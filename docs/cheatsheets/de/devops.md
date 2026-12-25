---
reference: commands
title: 'DevOps Spickzettel | LabEx'
description: 'Erlernen Sie DevOps-Praktiken mit diesem umfassenden Spickzettel. Schnelle Referenz für CI/CD, Automatisierung, Infrastructure as Code, Monitoring, Containerisierung und moderne Softwarebereitstellungs-Workflows.'
pdfUrl: '/cheatsheets/pdf/devops-cheatsheet.pdf'
---

# DevOps Spickzettel

> [DevOps mit Hands-On Labs lernen](https://labex.io/de/learn/devops)
>
> Lernen Sie DevOps-Praktiken durch praktische Labs und reale Szenarien. LabEx bietet umfassende DevOps-Kurse, die wesentliche Operationen, Infrastrukturmanagement, CI/CD-Pipelines, Containerisierung, Überwachung und Automatisierung abdecken. Lernen Sie, Anwendungen bereitzustellen, Infrastruktur als Code zu verwalten, Workflows zu automatisieren und moderne DevOps-Praktiken für eine effiziente Softwarebereitstellung zu implementieren.

## Infrastructure as Code (IaC)

### Terraform: Infrastrukturbereitstellung

<!-- quick: terraform validate -->

| Befehl | Aufgabe |
| --- | --- |
| `terraform init` | Terraform initialisieren |
| `terraform plan` | Infrastrukturänderungen planen |
| `terraform apply` | Infrastrukturänderungen anwenden |
| `terraform destroy` | Infrastruktur zerstören |
| `terraform fmt` | Konfigurationsdateien formatieren |
| `terraform validate` | Konfiguration validieren |

:::quiz devops-terraform-1
Was bewirkt `terraform plan`?

- [ ] Wendet Infrastrukturänderungen sofort an
- [x] Zeigt an, welche Änderungen vorgenommen werden, ohne sie anzuwenden
- [ ] Zerstört die gesamte Infrastruktur
- [ ] Initialisiert Terraform

`terraform plan` erstellt einen Ausführungsplan, der zeigt, was Terraform tun wird, wenn Sie `terraform apply` ausführen. Es ist ein Trockenlauf, der Ihnen hilft, Änderungen zu überprüfen, bevor Sie sie anwenden.
:::

### Ansible: Konfigurationsmanagement

<!-- quick: ansible --version -->

| Befehl | Aufgabe |
| --- | --- |
| `ansible-playbook site.yml` | Playbook ausführen |
| `ansible-playbook -i inventory site.yml` | Playbook auf bestimmten Hosts ausführen |
| `ansible-playbook --syntax-check site.yml` | Syntax prüfen |
| `ansible-playbook -u ubuntu site.yml` | Mit spezifischem Benutzer ausführen |

### CloudFormation: AWS Native IaC

| Befehl | Aufgabe |
| --- | --- |
| `aws cloudformation create-stack --stack-name mystack --template-body file://template.yml` | Stack erstellen |
| `aws cloudformation update-stack --stack-name mystack --template-body file://template.yml` | Stack aktualisieren |
| `aws cloudformation delete-stack --stack-name mystack` | Stack löschen |

## Container-Verwaltung

### Docker: Containerisierung

<!-- quick: docker compose config --services -->

| Befehl | Aufgabe |
| --- | --- |
| `docker build -t myapp:latest .` | Image erstellen |
| `docker run -d -p 8080:80 myapp:latest` | Container ausführen |
| `docker ps` | Laufende Container auflisten |
| `docker stop container_id` | Container stoppen |
| `docker rm container_id` | Container entfernen |

### Kubernetes: Container-Orchestrierung

<!-- quick: kubectl config get-contexts -->

| Befehl | Aufgabe |
| --- | --- |
| `kubectl apply -f deployment.yml` | Konfiguration anwenden |
| `kubectl get pods` | Pods abrufen |
| `kubectl scale deployment myapp --replicas=5` | Deployment skalieren |
| `kubectl logs pod_name` | Logs anzeigen |
| `kubectl delete -f deployment.yml` | Ressourcen löschen |

:::quiz devops-k8s-1
Was bewirkt `kubectl apply -f deployment.yml`?

- [x] Erstellt oder aktualisiert Ressourcen, die in der YAML-Datei definiert sind
- [ ] Löscht alle Ressourcen im Cluster
- [ ] Erstellt nur neue Ressourcen
- [ ] Zeigt an, was erstellt würde, ohne es anzuwenden

`kubectl apply` ist ein deklarativer Befehl, der Ressourcen erstellt, falls sie nicht existieren, oder sie aktualisiert, falls sie existieren. Er ist idempotent, was bedeutet, dass Sie ihn mehrmals sicher ausführen können.
:::

### Helm: Kubernetes Paketmanager

<!-- quick: helm list -->

| Befehl | Aufgabe |
| --- | --- |
| `helm install myrelease stable/nginx` | Chart installieren |
| `helm upgrade myrelease stable/nginx` | Release aktualisieren |
| `helm list` | Releases auflisten |
| `helm uninstall myrelease` | Release deinstallieren |

## CI/CD-Pipeline-Verwaltung

### Jenkins: Build-Automatisierung

| Befehl | Aufgabe |
| --- | --- |
| `pipeline { agent any; stages { stage("Build") { steps { echo "Build" } } } }` | CI-Pipelines einrichten und verwalten. |

```groovy
// Jenkinsfile Beispiel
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

### GitHub Actions: Cloud CI/CD

| Befehl | Aufgabe |
| --- | --- |
| `runs-on: ubuntu-latest` | Workflows direkt aus GitHub-Repositories automatisieren. |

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

### GitLab CI: Integriertes DevOps

| Befehl | Aufgabe |
| --- | --- |
| `stages: [build, test, deploy]` | Die integrierten CI/CD-Funktionen von GitLab für vollständige DevOps-Workflows nutzen. |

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

## Versionskontrolle & Zusammenarbeit

### Git: Versionskontrollsystem

<!-- quick: git status -sb -->

| Befehl | Aufgabe |
| --- | --- |
| `git clone https://github.com/user/repo.git` | Repository klonen |
| `git status` | Status prüfen |
| `git add .` | Änderungen hinzufügen |
| `git commit -m "Add feature"` | Änderungen committen |
| `git push origin main` | Auf Remote pushen |
| `git pull origin main` | Neueste Änderungen ziehen |

:::quiz devops-git-1
Was ist der Unterschied zwischen `git pull` und `git fetch`?

- [ ] Es gibt keinen Unterschied
- [ ] git pull pusht Änderungen, git fetch zieht Änderungen
- [ ] git pull funktioniert lokal, git fetch funktioniert remote
- [x] git fetch lädt Änderungen ohne Mergen herunter, git pull lädt herunter und merged Änderungen

`git fetch` lädt Änderungen aus dem Remote-Repository herunter, merged sie aber nicht in Ihren aktuellen Branch. `git pull` führt beide Operationen aus: es fetched und merged dann die Änderungen.
:::

### Branch-Verwaltung

| Befehl | Aufgabe |
| --- | --- |
| `git checkout -b feature-branch` | Branch erstellen |
| `git merge feature-branch` | Branch mergen |
| `git branch -a` | Branches auflisten |
| `git checkout main` | Branch wechseln |
| `git branch -d feature-branch` | Branch löschen |
| `git reset --hard HEAD~1` | Auf vorherigen Commit zurücksetzen |
| `git log --oneline` | Commit-Historie anzeigen |

### GitHub: Code-Hosting & Zusammenarbeit

| Befehl | Aufgabe |
| --- | --- |
| `gh pr list` | Repositories hosten und die kollaborative Entwicklung verwalten. |

```bash
# GitHub CLI Befehle
gh repo create myrepo
gh repo clone user/repo
gh pr create --title "New feature"
gh pr list
gh pr merge 123
gh issue create --title "Bug report"
gh release create v1.0.0
# Pull Request erstellen
git push -u origin feature-branch
# Dann PR auf GitHub/GitLab erstellen
```

### Code Review & Qualität

| Befehl | Aufgabe |
| --- | --- |
| `gh pr diff` | Codequalität durch Peer-Reviews und automatisierte Prüfungen sicherstellen. |

```bash
# Beispiel für Pre-commit Hooks
#!/bin/sh
# Tests vor dem Commit ausführen
npm test
if [ $? -ne 0 ]; then
  echo "Tests failed"
  exit 1
fi
```

## Überwachung & Beobachtbarkeit

### Prometheus: Metriksammlung

| Befehl | Aufgabe |
| --- | --- |
| `rate(http_requests_total[5m])` | System- und Anwendungsmetriken mit Zeitreihendaten überwachen. |

```promql
# CPU-Auslastung
cpu_usage_percent{instance="server1"}
# Speichernutzung
(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes) / node_memory_MemTotal_bytes * 100
# HTTP-Anforderungsrate
rate(http_requests_total[5m])
# Alarmregel Beispiel
ALERT HighCPUUsage
  IF cpu_usage_percent > 80
  FOR 5m
```

### Grafana: Visualisierungs-Dashboard

| Befehl | Aufgabe |
| --- | --- |
| `grafana-server -v` | Dashboards und Visualisierungen für Überwachungsdaten erstellen. |

```bash
# Dashboard erstellen
curl -X POST http://admin:admin@localhost:3000/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @dashboard.json
# Dashboard abrufen
curl http://admin:admin@localhost:3000/api/dashboards/uid/dashboard-uid
```

### ELK Stack: Protokollverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `GET /_cluster/health` | Protokolldaten über die Infrastruktur hinweg sammeln, suchen und analysieren. |

```json
# Elasticsearch Abfragen
# Protokolle suchen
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
# Logstash Konfiguration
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

### Application Performance Monitoring

Anwendungsleistung und Benutzererfahrung Metriken verfolgen.

```ruby
# New Relic Agent Einrichtung
# Zur Anwendung hinzufügen
require 'newrelic_rpm'
```

```python
# Datadog Metriken
from datadog import DogStatsdClient
statsd = DogStatsdClient('localhost', 8125)
statsd.increment('web.requests')
statsd.histogram('web.response_time', 0.75)
```

## Cloud-Plattform-Verwaltung

### AWS CLI: Amazon Web Services

| Befehl | Aufgabe |
| --- | --- |
| `aws configure` | AWS CLI konfigurieren |
| `aws ec2 describe-instances` | EC2-Instanzen auflisten |
| `aws s3 mb s3://my-bucket-name` | S3 Bucket erstellen |
| `aws ecs list-services --cluster my-cluster` | Laufende Dienste auflisten |

```bash
# AWS CLI konfigurieren
aws configure
# EC2-Instanzen auflisten
aws ec2 describe-instances
# S3 Bucket erstellen
aws s3 mb s3://my-bucket-name
# Lambda-Funktion bereitstellen
aws lambda create-function --function-name myfunction --runtime python3.8 --role arn:aws:iam::123456789:role/lambda-role --handler lambda_function.lambda_handler --zip-file fileb://function.zip
# Laufende Dienste auflisten
aws ecs list-services --cluster my-cluster
```

### Azure CLI: Microsoft Azure

| Befehl | Aufgabe |
| --- | --- |
| `az login` | Bei Azure anmelden |
| `az group create --name myResourceGroup --location eastus` | Ressourcengruppe erstellen |
| `az webapp list` | Web-Apps auflisten |

```bash
# Bei Azure anmelden
az login
# Ressourcengruppe erstellen
az group create --name myResourceGroup --location eastus
# Virtuelle Maschine erstellen
az vm create --resource-group myResourceGroup --name myVM --image Ubuntu2204 --admin-username azureuser --generate-ssh-keys
# Web-Apps auflisten
az webapp list
```

### Google Cloud: GCP

| Befehl | Aufgabe |
| --- | --- |
| `gcloud auth login` | Bei GCP authentifizieren |
| `gcloud config set project my-project-id` | Projekt festlegen |
| `gcloud app deploy` | App Engine Anwendung bereitstellen |
| `gcloud compute instances create my-instance --zone=us-central1-a` | Compute Engine Instanz erstellen |
| `gcloud container clusters create my-cluster --num-nodes=3` | Kubernetes Cluster verwalten |

### Multi-Cloud-Verwaltung

| Befehl | Aufgabe |
| --- | --- |
| `bucket = aws.s3.Bucket("my-bucket")` | AWS S3 Bucket erstellen |
| `gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")` | GCP Storage Bucket erstellen |

```python
# Pulumi (Multi-Cloud IaC)
import pulumi_aws as aws
import pulumi_gcp as gcp
# AWS S3 Bucket erstellen
bucket = aws.s3.Bucket("my-bucket")
# GCP Storage Bucket erstellen
gcp_bucket = gcp.storage.Bucket("my-gcp-bucket")
```

## Sicherheits- & Geheimnisverwaltung

### HashiCorp Vault: Geheimnisverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `vault kv put secret/myapp/config username=myuser password=mypassword` | Ein Geheimnis schreiben |
| `vault kv get secret/myapp/config` | Ein Geheimnis lesen |
| `vault kv delete secret/myapp/config` | Ein Geheimnis löschen |
| `vault auth enable kubernetes` | Authentifizierungsmethode aktivieren |
| `vault policy write myapp-policy myapp-policy.hcl` | Richtlinie erstellen |

### Sicherheitsprüfung: Trivy & SonarQube

| Befehl | Aufgabe |
| --- | --- |
| `trivy image nginx:latest` | Trivy Container-Scan |
| `trivy fs /path/to/project` | Dateisystem scannen |
| `sonar-scanner -Dsonar.projectKey=myproject -Dsonar.sources=. -Dsonar.host.url=http://localhost:9000` | SonarQube Analyse |

### SSL/TLS-Zertifikatsverwaltung

| Befehl | Aufgabe |
| --- | --- |
| `certbot --nginx -d example.com` | Let's Encrypt mit Certbot |
| `certbot renew` | Zertifikate erneuern |
| `openssl x509 -in cert.pem -text -noout \| grep "Not After"` | Zertifikatablauf prüfen |
| `openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365` | Selbstsigniertes Zertifikat generieren |

### Containersicherheit

| Befehl | Aufgabe |
| --- | --- |
| `docker run --user 1000:1000 myapp` | Container als Nicht-Root-Benutzer ausführen |
| `docker scan myapp:latest` | Image auf Schwachstellen prüfen |

```bash
# Container als Nicht-Root-Benutzer ausführen
docker run --user 1000:1000 myapp
# Image auf Schwachstellen prüfen
docker scan myapp:latest
```

```dockerfile
# Distroless Images verwenden
FROM gcr.io/distroless/java:11
COPY app.jar /app.jar
ENTRYPOINT ["java", "-jar", "/app.jar"]
```

## Leistungsoptimierung

### Systemleistungsüberwachung

| Befehl | Aufgabe |
| --- | --- |
| `htop` | CPU- und Speichernutzung |
| `df -h` | Festplattennutzung |
| `netstat -tulpn` | Netzwerkverbindungen |
| `ps aux \| grep process_name` | Prozessüberwachung |
| `uptime` | Systemlast |
| `free -h` | Speicherdetails |

### Anwendungsleistungsabstimmung

| Befehl | Aufgabe |
| --- | --- |
| `jstat -gc -t PID 1s` | JVM Leistungsüberwachung |
| `node --inspect app.js` | Node.js Leistung |
| `EXPLAIN ANALYZE SELECT * FROM table WHERE condition;` | Datenbankabfrageoptimierung |
| `nginx -t && nginx -s reload` | Nginx Leistungsabstimmung |

### Lasttests & Benchmarking

| Befehl | Aufgabe |
| --- | --- |
| `ab -n 1000 -c 10 http://example.com/` | Apache Bench |
| `wrk -t12 -c400 -d30s http://example.com/` | wrk HTTP-Benchmarking |
| `artillery run load-test.yml` | Artillery Lasttest |
| `kubectl autoscale deployment myapp --cpu-percent=70 --min=1 --max=10` | Kubernetes Horizontal Pod Autoscaler |

### Datenbankleistung

| Befehl | Aufgabe |
| --- | --- |
| `EXPLAIN SELECT * FROM users WHERE id = 1;` | Datenbankleistung und Abfragen überwachen und optimieren. |

```sql
# MySQL Leistung
SHOW PROCESSLIST;
SHOW STATUS LIKE 'Threads_connected';
```

```sql
# PostgreSQL Überwachung
SELECT * FROM pg_stat_activity;
```

```bash
# Redis Überwachung
redis-cli --latency
redis-cli info memory
```

## Tool-Installation

### Paketmanager

| Befehl | Aufgabe |
| --- | --- |
| `apt update && apt install -y docker.io kubectl terraform` | Ubuntu/Debian |
| `yum install -y docker kubernetes-client terraform` | CentOS/RHEL |
| `brew install docker kubectl terraform ansible` | macOS Homebrew |

### Container-Laufzeitinstallation

| Befehl | Aufgabe |
| --- | --- |
| `docker info` | Docker und Container-Orchestrierungstools einrichten. |

```bash
# Docker installieren
curl -fsSL https://get.docker.com | sh
systemctl start docker
systemctl enable docker
# Docker Compose installieren
curl -L "https://github.com/docker/compose/releases/latest/download/docker-compose-$(uname -s)-$(uname -m)" -o /usr/local/bin/docker-compose
chmod +x /usr/local/bin/docker-compose
```

### Cloud CLI Tools

| Befehl | Aufgabe |
| --- | --- |
| `curl -sL https://aka.ms/InstallAzureCLIDeb \| bash` | Azure CLI |
| `curl https://sdk.cloud.google.com \| bash` | Google Cloud SDK |

```bash
# AWS CLI
curl "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o "awscliv2.zip"
unzip awscliv2.zip && ./aws/install
# Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | bash
# Google Cloud SDK
curl https://sdk.cloud.google.com | bash
```

## Umgebungskonfiguration

### Verwaltung von Umgebungsvariablen

| Befehl | Aufgabe |
| --- | --- |
| `export $(cat .env \| xargs)` | Umgebungsvariablen laden |
| `docker run -e NODE_ENV=production -e API_KEY=secret myapp` | Docker Umgebungsvariablen |
| `kubectl create configmap app-config --from-env-file=.env` | Kubernetes ConfigMap |

```bash
# .env Datei Beispiel
DATABASE_URL=postgresql://user:pass@localhost/db
API_KEY=your-api-key-here
ENVIRONMENT=production
# Umgebungsvariablen laden
export $(cat .env | xargs)
# Docker Umgebungsvariablen
docker run -e NODE_ENV=production -e API_KEY=secret myapp
# Kubernetes ConfigMap
kubectl create configmap app-config --from-env-file=.env
```

### Service Discovery & Konfiguration

| Befehl | Aufgabe |
| --- | --- |
| `consul services register myservice.json` | Consul Service Registrierung |
| `consul health service web` | Service-Zustand abrufen |

```bash
# Consul Service Registrierung
consul services register myservice.json
# Service-Zustand abrufen
consul health service web
# Etcd Schlüssel-Wert-Speicher
etcdctl put /config/database/host localhost
etcdctl get /config/database/host
```

### Entwicklungsumgebungs-Setup

| Befehl | Aufgabe |
| --- | --- |
| `docker compose up -d` | Konsistente Entwicklungsumgebungen mithilfe von Containern einrichten. |

```dockerfile
# Entwicklung Dockerfile
FROM node:16-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["npm", "run", "dev"]
```

```yaml
# Docker Compose für die Entwicklung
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

### Härtung der Produktionsumgebung

| Befehl | Aufgabe |
| --- | --- |
| `After=network.target` | Produktionsumgebungen absichern und optimieren. |

```ini
# Systemd Service Konfiguration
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

## Automatisierung & Orchestrierung

### Infrastrukturautomatisierung mit Ansible

| Befehl | Aufgabe |
| --- | --- |
| `terraform plan` | Infrastrukturbereitstellung und Konfigurationsmanagement automatisieren. |

```yaml
# Ansible Playbook Beispiel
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

### Workflow-Orchestrierung

| Befehl | Aufgabe |
| --- | --- |
| `airflow dags list` | Komplexe Workflows und Datenpipelines orchestrieren. |

```python
# Apache Airflow DAG Beispiel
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

### Ereignisgesteuerte Automatisierung

| Befehl | Aufgabe |
| --- | --- |
| `if [ "$1" = "push" ]; then echo "Push received"; fi` | Automatisierung basierend auf Systemereignissen und Webhooks auslösen. |

```bash
# GitHub Webhook Handler
#!/bin/bash
if [ "$1" == "push" ]; then
  git pull origin main
  docker build -t myapp .
  docker run -d --name myapp-$(date +%s) myapp
fi
# Prometheus Alertmanager Webhook
curl -X POST http://webhook-handler/deploy \
  -H "Content-Type: application/json" \
  -d '{"service": "myapp", "action": "restart"}'
```

### ChatOps-Integration

| Befehl | Aufgabe |
| --- | --- |
| `/status` | DevOps-Operationen in Chat-Plattformen für kollaborative Automatisierung integrieren. |

```bash
# Slack Bot Befehl Beispiel
/deploy myapp to production
/rollback myapp to v1.2.3
/scale myapp replicas=5
/status infrastructure
# Microsoft Teams Webhook
curl -H "Content-Type: application/json" \
  -d '{"text": "Deployment completed successfully"}' \
  $TEAMS_WEBHOOK_URL
```

## Relevante Links

- [Linux-Befehle im Überblick](https://linux-commands.labex.io/de)
- [Shell Spickzettel](./shell.md)
- [Git Spickzettel](./git.md)
- [Docker Spickzettel](./docker.md)
- [Kubernetes Spickzettel](./kubernetes.md)
- [Ansible Spickzettel](./ansible.md)
- [Jenkins Spickzettel](./jenkins.md)
- [Python Spickzettel](https://labex.io/pythoncheatsheet/de)
